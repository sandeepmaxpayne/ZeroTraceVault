package com.zerotrace.vault.data.drive

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.ClearTokenRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import kotlin.coroutines.resume

sealed interface DriveAuthOutcome {
    data class Authorized(val accessToken: String) : DriveAuthOutcome
    data class ResolutionRequired(val pendingIntent: PendingIntent) : DriveAuthOutcome
    data class Failed(val message: String) : DriveAuthOutcome
}

/**
 * Manages short-lived Google Drive OAuth2 access tokens strictly using the least-privilege,
 * non-sensitive `drive.file` scope via Google Identity `AuthorizationClient`.
 *
 * - Never stores OAuth access tokens on disk (RAM cache only, ~50 min TTL).
 * - Never requests broad `drive` or `drive.readonly` scopes.
 * - Zero hardcoded client secrets; relies on Android OAuth 2.0 Client ID registered for
 *   `com.zerotrace.vault` in Google Cloud Console.
 */
class GoogleDriveAuthManager(
    context: Context,
    private val cloudStore: CloudVaultStore
) {
    private val appContext = context.applicationContext

    @Volatile
    private var cachedToken: String? = null

    @Volatile
    private var cachedExpiresAtMs: Long = 0L

    fun peekCachedToken(): String? {
        val tok = cachedToken ?: return null
        return if (System.currentTimeMillis() < cachedExpiresAtMs) tok else null
    }

    /**
     * Attempts silent authorization using `AuthorizationClient.authorize()`.
     * Returns [DriveAuthOutcome.ResolutionRequired] if user consent UI must be launched.
     */
    suspend fun authorize(activityContext: Context = appContext): DriveAuthOutcome {
        peekCachedToken()?.let { return DriveAuthOutcome.Authorized(it) }

        val request = AuthorizationRequest.builder()
            .setRequestedScopes(listOf(Scope(DRIVE_FILE_SCOPE)))
            .build()

        return suspendCancellableCoroutine { cont ->
            Identity.getAuthorizationClient(activityContext)
                .authorize(request)
                .addOnSuccessListener { result ->
                    if (!cont.isActive) return@addOnSuccessListener
                    val pi = result.pendingIntent
                    if (result.hasResolution() && pi != null) {
                        cont.resume(DriveAuthOutcome.ResolutionRequired(pi))
                    } else {
                        val token = result.accessToken
                        if (!token.isNullOrBlank()) {
                            cacheToken(token)
                            cont.resume(DriveAuthOutcome.Authorized(token))
                        } else {
                            cont.resume(DriveAuthOutcome.Failed("Google returned an empty access token."))
                        }
                    }
                }
                .addOnFailureListener { e ->
                    if (!cont.isActive) return@addOnFailureListener
                    cont.resume(DriveAuthOutcome.Failed(friendlyAuthError(e)))
                }
        }
    }

    /**
     * Extracts the OAuth2 access token from the ActivityResult returned by launching
     * [DriveAuthOutcome.ResolutionRequired.pendingIntent].
     */
    suspend fun handleConsentResult(
        activityContext: Context,
        resultCode: Int,
        data: Intent?
    ): DriveAuthOutcome {
        if (data == null) {
            return if (resultCode == Activity.RESULT_CANCELED) {
                DriveAuthOutcome.Failed("Google Drive connection canceled (code $resultCode).")
            } else {
                DriveAuthOutcome.Failed("Unable to connect Google Drive (code $resultCode). Please try again.")
            }
        }
        return try {
            val result = Identity.getAuthorizationClient(activityContext)
                .getAuthorizationResultFromIntent(data)
            val token = result.accessToken
            if (!token.isNullOrBlank()) {
                cacheToken(token)
                cloudStore.update { it.copy(driveConnected = true) }
                DriveAuthOutcome.Authorized(token)
            } else {
                DriveAuthOutcome.Failed("Unable to connect Google Drive (code $resultCode). Please try again.")
            }
        } catch (t: Throwable) {
            DriveAuthOutcome.Failed("${friendlyAuthError(t)} (code $resultCode)")
        }
    }

    suspend fun getValidAccessTokenOrNull(): String? {
        peekCachedToken()?.let { return it }
        if (!cloudStore.getConfig().driveConnected) return null
        return when (val out = authorize(appContext)) {
            is DriveAuthOutcome.Authorized -> out.accessToken
            else -> null
        }
    }

    suspend fun clearInvalidToken() {
        val tok = cachedToken
        cachedToken = null
        cachedExpiresAtMs = 0L
        if (!tok.isNullOrBlank()) {
            runCatching {
                Identity.getAuthorizationClient(appContext)
                    .clearToken(ClearTokenRequest.builder().setToken(tok).build())
            }
        }
    }

    suspend fun disconnect(): Boolean {
        val tok = cachedToken
        cachedToken = null
        cachedExpiresAtMs = 0L
        if (!tok.isNullOrBlank()) {
            runCatching {
                Identity.getAuthorizationClient(appContext)
                    .clearToken(ClearTokenRequest.builder().setToken(tok).build())
            }
            withContext(Dispatchers.IO) {
                runCatching {
                    val body = "token=${URLEncoder.encode(tok, "UTF-8")}".toByteArray(Charsets.UTF_8)
                    val conn = (URL("https://oauth2.googleapis.com/revoke").openConnection() as HttpURLConnection).apply {
                        requestMethod = "POST"
                        doOutput = true
                        setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                        connectTimeout = 8_000
                        readTimeout = 8_000
                    }
                    try {
                        conn.outputStream.use { it.write(body) }
                        conn.responseCode
                    } finally {
                        conn.disconnect()
                    }
                }
            }
        }
        cloudStore.clearDrive()
        return true
    }

    private fun cacheToken(token: String) {
        cachedToken = token
        cachedExpiresAtMs = System.currentTimeMillis() + TOKEN_TTL_MS
    }

    private fun friendlyAuthError(t: Throwable): String {
        if (t is ApiException) {
            val code = t.statusCode
            val codeName = CommonStatusCodes.getStatusCodeString(code)
            return when {
                code == 16 || code == 12501 ->
                    "Google Drive connection canceled [$code $codeName]."
                else ->
                    "Google Drive connection failed [$code $codeName]. Please try again."
            }
        }
        return "Unable to connect Google Drive. Please try again."
    }

    companion object {
        const val DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file"
        private const val TOKEN_TTL_MS = 50L * 60L * 1000L // Refresh 10 min before 1 hr expiry
    }
}
