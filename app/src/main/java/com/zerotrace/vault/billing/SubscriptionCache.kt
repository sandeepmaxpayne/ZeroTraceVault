package com.zerotrace.vault.billing

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.first
import org.json.JSONObject
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val Context.billingCacheStore by preferencesDataStore(name = "zerotrace_billing_cache")

/**
 * Hardware-backed encrypted 7-day offline entitlement cache using Android Keystore AES-256-GCM
 * + Jetpack DataStore.
 *
 * Upgrade over deprecated `androidx.security:security-crypto` (`EncryptedSharedPreferences`):
 * - Zero deprecated alpha dependencies
 * - Authenticated AES-256-GCM encryption with fresh 12-byte IV on every write
 * - Safe fallback to Free state if Keystore key is invalidated or ciphertext is tampered
 */
class SubscriptionCache(private val context: Context) {

    data class CachedEntitlement(
        val isPro: Boolean,
        val lastVerifiedMs: Long,
        val basePlanId: String?
    ) {
        fun isValidOffline(nowMs: Long = System.currentTimeMillis()): Boolean =
            SubscriptionEntitlements.isOfflineCacheValid(isPro, lastVerifiedMs, nowMs)
    }

    private object Keys {
        val ENCRYPTED_PAYLOAD = stringPreferencesKey("enc_entitlement_v1")
    }

    suspend fun saveVerifiedState(isPro: Boolean, basePlanId: String? = null) {
        val json = JSONObject().apply {
            put("isPro", isPro)
            put("lastVerifiedMs", System.currentTimeMillis())
            if (basePlanId != null) put("basePlanId", basePlanId)
        }
        val plainBytes = json.toString().toByteArray(Charsets.UTF_8)
        runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plainBytes)
            val packed = ByteArray(1 + iv.size + ciphertext.size)
            packed[0] = iv.size.toByte()
            System.arraycopy(iv, 0, packed, 1, iv.size)
            System.arraycopy(ciphertext, 0, packed, 1 + iv.size, ciphertext.size)
            val encoded = Base64.getEncoder().encodeToString(packed)
            context.billingCacheStore.edit { prefs ->
                prefs[Keys.ENCRYPTED_PAYLOAD] = encoded
            }
        }
    }

    suspend fun readCachedEntitlement(): CachedEntitlement? {
        val encoded = runCatching {
            context.billingCacheStore.data.first()[Keys.ENCRYPTED_PAYLOAD]
        }.getOrNull() ?: return null

        return try {
            val packed = Base64.getDecoder().decode(encoded)
            if (packed.size < 14) return null
            val ivLen = packed[0].toInt() and 0xFF
            if (ivLen !in 12..16 || packed.size <= 1 + ivLen + 16) return null
            val iv = packed.copyOfRange(1, 1 + ivLen)
            val ciphertext = packed.copyOfRange(1 + ivLen, packed.size)

            val secretKey = getKeyOrNull() ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val plain = cipher.doFinal(ciphertext)
            val json = JSONObject(String(plain, Charsets.UTF_8))
            CachedEntitlement(
                isPro = json.optBoolean("isPro", false),
                lastVerifiedMs = json.optLong("lastVerifiedMs", 0L),
                basePlanId = json.optString("basePlanId", "").takeIf { it.isNotBlank() }
            )
        } catch (_: Throwable) {
            clear()
            null
        }
    }

    suspend fun clear() {
        runCatching {
            context.billingCacheStore.edit { it.clear() }
        }
    }

    private fun getKeyOrNull(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        ks.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    private fun getOrCreateSecretKey(): SecretKey {
        getKeyOrNull()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "ztv_sub_cache_aes256"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
