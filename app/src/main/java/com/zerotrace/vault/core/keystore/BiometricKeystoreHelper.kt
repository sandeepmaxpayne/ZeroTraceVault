package com.zerotrace.vault.core.keystore

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class HardwareSecurityLevel(val badgeLabel: String) {
    STRONGBOX("StrongBox TEE Active"),
    TEE("Hardware TEE Active"),
    UNAVAILABLE("Password-Only Mode")
}

/**
 * Hardware-backed Android Keystore wrapper for biometric VMK unwrapping (Blueprint v4 Section 5 & 10A).
 * Always enforces BIOMETRIC_STRONG (Class 3) and invalidates key on new biometric enrollment.
 */
object BiometricKeystoreHelper {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    const val PRIMARY_BIO_ALIAS = "zerotrace_vmk_bio_primary_v2"
    const val DECOY_BIO_ALIAS = "zerotrace_vmk_bio_decoy_v2"

    fun checkStrongBiometricStatus(context: Context): Int {
        return BiometricManager.from(context)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    }

    fun detectSecurityLevel(context: Context): HardwareSecurityLevel {
        val status = checkStrongBiometricStatus(context)
        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            return HardwareSecurityLevel.UNAVAILABLE
        }
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        return if (hasStrongBox) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TEE
    }

    fun generateBiometricKey(context: Context, alias: String = PRIMARY_BIO_ALIAS): SecretKey {
        deleteKey(alias)
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        if (hasStrongBox) {
            try {
                return createKeyInternal(alias, useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fall back gracefully to TEE Keymaster
            } catch (_: Throwable) {
                // Some OEMs throw ProviderException on StrongBox keygen
            }
        }
        return createKeyInternal(alias, useStrongBox = false)
    }

    private fun createKeyInternal(alias: String, useStrongBox: Boolean): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    fun getKeyOrNull(alias: String = PRIMARY_BIO_ALIAS): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(alias, null) as? SecretKey
    }

    fun initEncryptCipherOrNull(context: Context, alias: String = PRIMARY_BIO_ALIAS): Cipher? {
        return try {
            val key = getKeyOrNull(alias) ?: generateBiometricKey(context, alias)
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKey(alias)
            try {
                val fresh = generateBiometricKey(context, alias)
                Cipher.getInstance(TRANSFORMATION).apply {
                    init(Cipher.ENCRYPT_MODE, fresh)
                }
            } catch (_: Throwable) {
                null
            }
        } catch (_: Throwable) {
            null
        }
    }

    sealed class DecryptCipherResult {
        data class Ready(val cipher: Cipher) : DecryptCipherResult()
        data object KeyInvalidated : DecryptCipherResult()
        data object MissingOrError : DecryptCipherResult()
    }

    fun initDecryptCipher(iv: ByteArray, alias: String = PRIMARY_BIO_ALIAS): DecryptCipherResult {
        val key = getKeyOrNull(alias) ?: return DecryptCipherResult.MissingOrError
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
            DecryptCipherResult.Ready(cipher)
        } catch (_: KeyPermanentlyInvalidatedException) {
            deleteKey(alias)
            DecryptCipherResult.KeyInvalidated
        } catch (_: Throwable) {
            DecryptCipherResult.MissingOrError
        }
    }

    fun deleteKey(alias: String) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        }
    }
}
