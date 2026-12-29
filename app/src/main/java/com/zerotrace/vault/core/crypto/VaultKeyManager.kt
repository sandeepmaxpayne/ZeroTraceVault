package com.zerotrace.vault.core.crypto

import android.content.Context
import android.util.Base64
import com.zerotrace.vault.core.keystore.BiometricKeystoreHelper
import com.zerotrace.vault.core.security.RamZeroizer
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher

/**
 * Two-tier Vault Master Key (VMK) manager (Blueprint v4 Section 5 & 9B).
 *
 * Stores ONLY wrapped/encrypted VMK blobs inside app-private filesDir/keystore_meta/vault_header.json:
 * - Copy A: Primary VMK wrapped by Argon2id(primaryPassword, salt)
 * - Copy B: Primary VMK wrapped by Android Keystore StrongBox/TEE key (BIOMETRIC_STRONG)
 * - Copy C: Primary VMK wrapped by Argon2id(12-word recovery phrase, recoverySalt)
 * - Decoy Profile (optional): Separate Decoy VMK wrapped by Argon2id(decoyPin, decoySalt)
 *   pointing to an isolated harmless vault directory for plausible deniability.
 */
class VaultKeyManager(private val context: Context) {
    private val metaDir = File(context.filesDir, "keystore_meta").apply { mkdirs() }
    private val vaultFile = File(metaDir, "vault_header.json")
    private val rng = SecureRandom()

    data class SetupResult(
        val vmk: ByteArray,
        val recoveryWords: List<String>
    )

    sealed class UnlockResult {
        data class Unlocked(val vmk: ByteArray, val isDecoy: Boolean) : UnlockResult()
        data object WrongPassword : UnlockResult()
        data object BiometricInvalidated : UnlockResult()
        data class Failed(val reason: String) : UnlockResult()
    }

    fun isVaultInitialized(): Boolean = vaultFile.exists() && vaultFile.length() > 16L

    fun hasBiometricCopy(): Boolean {
        val json = readJson() ?: return false
        return json.has("bioWrappedVmk") && json.has("bioIv") &&
            BiometricKeystoreHelper.getKeyOrNull(BiometricKeystoreHelper.PRIMARY_BIO_ALIAS) != null
    }

    fun hasDecoyConfigured(): Boolean = readJson()?.has("decoyWrappedVmk") == true

    fun getFailedAttempts(): Int = readJson()?.optInt("failedAttempts", 0) ?: 0

    fun getKdfAlgorithmTag(): String = readJson()?.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag)
        ?: Argon2idKdf.Algorithm.ARGON2ID.tag

    /**
     * Creates a fresh Primary Vault with random 256-bit VMK, password wrap, and 12-word recovery wrap.
     */
    fun createVault(passwordChars: CharArray): SetupResult {
        val vmk = ByteArray(32).also(rng::nextBytes)
        val pwSalt = ByteArray(32).also(rng::nextBytes)
        val pwIv = ByteArray(12).also(rng::nextBytes)
        val recoveryWords = RecoveryPhraseGenerator.generate12Words()
        val recChars = RecoveryPhraseGenerator.phraseToChars(recoveryWords)
        val recSalt = ByteArray(32).also(rng::nextBytes)
        val recIv = ByteArray(12).also(rng::nextBytes)

        val pwDerived = Argon2idKdf.derive(passwordChars, pwSalt)
        val recDerived = Argon2idKdf.derive(recChars, recSalt)
        RamZeroizer.zero(recChars)

        val pwWrapped = AesGcmGpuEngine.cpuEncryptGcm(
            pwDerived.key, pwIv, "VMK_PW_PRIMARY".toByteArray(), vmk
        )
        val recWrapped = AesGcmGpuEngine.cpuEncryptGcm(
            recDerived.key, recIv, "VMK_RECOVERY_PRIMARY".toByteArray(), vmk
        )
        RamZeroizer.zero(pwDerived.key)
        RamZeroizer.zero(recDerived.key)

        val json = JSONObject().apply {
            put("version", 2)
            put("kdfAlg", pwDerived.algorithm.tag)
            put("pwSalt", b64(pwSalt))
            put("pwIv", b64(pwIv))
            put("pwWrappedVmk", b64(pwWrapped))
            put("recSalt", b64(recSalt))
            put("recIv", b64(recIv))
            put("recWrappedVmk", b64(recWrapped))
            put("failedAttempts", 0)
        }
        writeJson(json)
        return SetupResult(vmk, recoveryWords)
    }

    /**
     * Saves Copy B of the active Primary VMK wrapped by the biometric-authenticated StrongBox/TEE cipher.
     */
    fun saveBiometricWrappedVmk(vmk: ByteArray, authenticatedEncryptCipher: Cipher): Boolean {
        val json = readJson() ?: return false
        return try {
            val wrapped = authenticatedEncryptCipher.doFinal(vmk)
            val iv = authenticatedEncryptCipher.iv
            json.put("bioWrappedVmk", b64(wrapped))
            json.put("bioIv", b64(iv))
            writeJson(json)
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun getBiometricIvOrNull(): ByteArray? {
        val ivStr = readJson()?.optString("bioIv", "")?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { unb64(ivStr) }.getOrNull()
    }

    fun clearBiometricCopy() {
        val json = readJson() ?: return
        json.remove("bioWrappedVmk")
        json.remove("bioIv")
        writeJson(json)
        BiometricKeystoreHelper.deleteKey(BiometricKeystoreHelper.PRIMARY_BIO_ALIAS)
    }

    fun unlockWithBiometric(authenticatedDecryptCipher: Cipher): UnlockResult {
        val json = readJson() ?: return UnlockResult.Failed("Vault not initialized")
        val wrappedStr = json.optString("bioWrappedVmk", "")
        if (wrappedStr.isBlank()) return UnlockResult.Failed("Biometric unlock not enabled")
        return try {
            val vmk = authenticatedDecryptCipher.doFinal(unb64(wrappedStr))
            resetFailedAttempts()
            UnlockResult.Unlocked(vmk, isDecoy = false)
        } catch (_: AEADBadTagException) {
            clearBiometricCopy()
            UnlockResult.BiometricInvalidated
        } catch (t: Throwable) {
            UnlockResult.Failed(t.message ?: "Biometric decryption failed")
        }
    }

    fun unlockWithPassword(passwordChars: CharArray): UnlockResult {
        val json = readJson() ?: return UnlockResult.Failed("Vault not initialized")
        val algTag = json.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag)

        // 1. Try Primary VMK
        val primaryAttempt = tryUnwrap(
            json, algTag, "pwSalt", "pwIv", "pwWrappedVmk", "VMK_PW_PRIMARY", passwordChars
        )
        if (primaryAttempt != null) {
            resetFailedAttempts()
            return UnlockResult.Unlocked(primaryAttempt, isDecoy = false)
        }

        // 2. Try Decoy/Duress VMK if configured (plausible deniability)
        if (json.has("decoyWrappedVmk")) {
            val decoyAttempt = tryUnwrap(
                json, algTag, "decoySalt", "decoyIv", "decoyWrappedVmk", "VMK_DECOY", passwordChars
            )
            if (decoyAttempt != null) {
                resetFailedAttempts()
                return UnlockResult.Unlocked(decoyAttempt, isDecoy = true)
            }
        }

        incrementFailedAttempts()
        return UnlockResult.WrongPassword
    }

    fun recoverWith12Words(words: List<String>, newPasswordChars: CharArray): UnlockResult {
        val json = readJson() ?: return UnlockResult.Failed("Vault not initialized")
        val recChars = RecoveryPhraseGenerator.phraseToChars(words)
        val algTag = json.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag)
        val vmk = try {
            tryUnwrap(json, algTag, "recSalt", "recIv", "recWrappedVmk", "VMK_RECOVERY_PRIMARY", recChars)
        } finally {
            RamZeroizer.zero(recChars)
        } ?: return UnlockResult.Failed("Recovery phrase does not match this vault")

        // Re-wrap Copy A with the new master password and reset biometric slot safely
        val pwSalt = ByteArray(32).also(rng::nextBytes)
        val pwIv = ByteArray(12).also(rng::nextBytes)
        val pwDerived = Argon2idKdf.derive(newPasswordChars, pwSalt)
        val pwWrapped = AesGcmGpuEngine.cpuEncryptGcm(
            pwDerived.key, pwIv, "VMK_PW_PRIMARY".toByteArray(), vmk
        )
        RamZeroizer.zero(pwDerived.key)

        json.put("kdfAlg", pwDerived.algorithm.tag)
        json.put("pwSalt", b64(pwSalt))
        json.put("pwIv", b64(pwIv))
        json.put("pwWrappedVmk", b64(pwWrapped))
        json.remove("bioWrappedVmk")
        json.remove("bioIv")
        json.put("failedAttempts", 0)
        writeJson(json)
        BiometricKeystoreHelper.deleteKey(BiometricKeystoreHelper.PRIMARY_BIO_ALIAS)
        return UnlockResult.Unlocked(vmk, isDecoy = false)
    }

    fun configureDecoyPin(decoyChars: CharArray): Boolean {
        val json = readJson() ?: return false
        val decoyVmk = ByteArray(32).also(rng::nextBytes)
        val salt = ByteArray(32).also(rng::nextBytes)
        val iv = ByteArray(12).also(rng::nextBytes)
        val algTag = json.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag)
        val key = Argon2idKdf.deriveForAlgorithm(algTag, decoyChars, salt)
        val wrapped = AesGcmGpuEngine.cpuEncryptGcm(key, iv, "VMK_DECOY".toByteArray(), decoyVmk)
        RamZeroizer.zero(key)
        RamZeroizer.zero(decoyVmk)

        json.put("decoySalt", b64(salt))
        json.put("decoyIv", b64(iv))
        json.put("decoyWrappedVmk", b64(wrapped))
        writeJson(json)
        return true
    }

    /**
     * Optional anti-forensic wipe triggered on auto-wipe limit or explicit user confirmation.
     */
    fun destroyLocalVaultKeys() {
        BiometricKeystoreHelper.deleteKey(BiometricKeystoreHelper.PRIMARY_BIO_ALIAS)
        BiometricKeystoreHelper.deleteKey(BiometricKeystoreHelper.DECOY_BIO_ALIAS)
        vaultFile.delete()
    }

    /**
     * Returns portable encrypted key JSON (password + 12-word recovery wrapped VMK only)
     * for embedding inside exported self-contained `.encv` files.
     * Excludes device-bound biometric keys, failed-attempt counts, and decoy profiles.
     */
    fun exportPortableKeyJson(): ByteArray? {
        val json = readJson() ?: return null
        return runCatching {
            com.zerotrace.vault.data.container.EncvKeyFooter.buildPortableKeyJson(json)
        }.getOrNull()
    }

    private fun tryUnwrap(
        json: JSONObject,
        algTag: String,
        saltKey: String,
        ivKey: String,
        blobKey: String,
        aadLabel: String,
        chars: CharArray
    ): ByteArray? {
        if (!json.has(saltKey) || !json.has(ivKey) || !json.has(blobKey)) return null
        val salt = unb64(json.getString(saltKey))
        val iv = unb64(json.getString(ivKey))
        val wrapped = unb64(json.getString(blobKey))
        val kek = Argon2idKdf.deriveForAlgorithm(algTag, chars, salt)
        return try {
            AesGcmGpuEngine.cpuDecryptGcm(kek, iv, aadLabel.toByteArray(), wrapped)
        } catch (_: Throwable) {
            null
        } finally {
            RamZeroizer.zero(kek)
        }
    }

    private fun incrementFailedAttempts() {
        val json = readJson() ?: return
        json.put("failedAttempts", json.optInt("failedAttempts", 0) + 1)
        writeJson(json)
    }

    private fun resetFailedAttempts() {
        val json = readJson() ?: return
        if (json.optInt("failedAttempts", 0) != 0) {
            json.put("failedAttempts", 0)
            writeJson(json)
        }
    }

    private fun readJson(): JSONObject? {
        if (!vaultFile.exists()) return null
        return runCatching { JSONObject(vaultFile.readText(Charsets.UTF_8)) }.getOrNull()
    }

    private fun writeJson(obj: JSONObject) {
        val tmp = File(metaDir, "vault_header.tmp")
        tmp.writeText(obj.toString(), Charsets.UTF_8)
        tmp.renameTo(vaultFile)
    }

    private fun b64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun unb64(str: String): ByteArray = Base64.decode(str, Base64.NO_WRAP)
}
