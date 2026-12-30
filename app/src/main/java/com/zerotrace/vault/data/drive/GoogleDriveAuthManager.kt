package com.zerotrace.vault.data.drive

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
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
import java.security.MessageDigest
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
     * Always inspects [data] even when [resultCode] != RESULT_OK so Google Play Services
     * error codes (e.g. UNREGISTERED_ON_API_CONSOLE / 10 DEVELOPER_ERROR) are surfaced accurately.
     */
    suspend fun handleConsentResult(
        activityContext: Context,
        resultCode: Int,
        data: Intent?
    ): DriveAuthOutcome {
        val sha1 = getInstalledSigningSha1()
        if (data == null) {
            return DriveAuthOutcome.Failed(
                "Consent returned code=$resultCode (no data). " +
                    "If no popup stayed open, verify Android OAuth SHA-1 matches:\n$sha1"
            )
        }
        return try {
            val result = Identity.getAuthorizationClient(activityContext)
                .getAuthorizationResultFromIntent(data)
            val token = result.accessToken
            if (resultCode == Activity.RESULT_OK && !token.isNullOrBlank()) {
                cacheToken(token)
                cloudStore.update { it.copy(driveConnected = true) }
                DriveAuthOutcome.Authorized(token)
            } else if (!token.isNullOrBlank()) {
                cacheToken(token)
                cloudStore.update { it.copy(driveConnected = true) }
                DriveAuthOutcome.Authorized(token)
            } else {
                DriveAuthOutcome.Failed(
                    "Authorization returned code=$resultCode with no access token. " +
                        "Extras: ${describeSafeExtras(data)}\nApp SHA-1: $sha1"
                )
            }
        } catch (t: Throwable) {
            DriveAuthOutcome.Failed(
                "${friendlyAuthError(t)} (resultCode=$resultCode)\nApp SHA-1: $sha1"
            )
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

    fun getInstalledSigningSha1(): String = runCatching {
        val pm = appContext.packageManager
        val certBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(appContext.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val signingInfo = info.signingInfo
            val sigs = if (signingInfo?.hasMultipleSigners() == true) {
                signingInfo.apkContentsSigners
            } else {
                signingInfo?.signingCertificateHistory
            }
            sigs?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            val info = pm.getPackageInfo(appContext.packageName, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()?.toByteArray()
        } ?: return@runCatching "unavailable"
        val digest = MessageDigest.getInstance("SHA-1").digest(certBytes)
        digest.joinToString(":") { "%02X".format(it) }
    }.getOrDefault("unavailable")

    private fun describeSafeExtras(intent: Intent): String = runCatching {
        val extras = intent.extras ?: return@runCatching "none"
        val keys = extras.keySet().filterNot { k ->
            k.contains("token", ignoreCase = true) || k.contains("secret", ignoreCase = true)
        }
        if (keys.isEmpty()) "none" else keys.joinToString(", ") { k ->
            val v = @Suppress("DEPRECATION") extras.get(k)?.toString()?.take(120)
            "$k=$v"
        }
    }.getOrDefault("unreadable")

    private fun cacheToken(token: String) {
        cachedToken = token
        cachedExpiresAtMs = System.currentTimeMillis() + TOKEN_TTL_MS
    }

    private fun friendlyAuthError(t: Throwable): String {
        if (t is ApiException) {
            val code = t.statusCode
            val codeName = CommonStatusCodes.getStatusCodeString(code)
            val detail = t.statusMessage?.takeIf { it.isNotBlank() } ?: t.message.orEmpty()
            return when {
                code == 10 || detail.contains("DEVELOPER_ERROR", ignoreCase = true) ||
                    detail.contains("UNREGISTERED_ON_API_CONSOLE", ignoreCase = true) ->
                    "OAuth mismatch [$code $codeName]: $detail. Match package com.zerotrace.vault + exact App SHA-1 in Google Cloud Console."
                code == 16 || code == 12501 ->
                    "Canceled [$code $codeName]: $detail"
                else ->
                    "Google Drive auth error [$code $codeName]: $detail"
            }
        }
        val msg = t.message.orEmpty()
        return when {
            msg.contains("10:") || msg.contains("DEVELOPER_ERROR", ignoreCase = true) ||
                msg.contains("UNREGISTERED_ON_API_CONSOLE", ignoreCase = true) ->
                "OAuth mismatch: $msg"
            msg.contains("12501") || msg.contains("canceled", ignoreCase = true) ->
                "Google Drive sign-in canceled: $msg"
            msg.isNotBlank() -> "Google Drive auth error: $msg"
            else -> "Google Drive authorization failed (${t::class.simpleName})."
        }
    }

    companion object {
        const val DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file"
        private const val TOKEN_TTL_MS = 50L * 60L * 1000L // Refresh 10 min before 1 hr expiry
    }
}
