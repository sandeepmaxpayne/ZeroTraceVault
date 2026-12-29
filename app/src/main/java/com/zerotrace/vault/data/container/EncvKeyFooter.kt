package com.zerotrace.vault.data.container

import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.Argon2idKdf
import com.zerotrace.vault.core.crypto.RecoveryPhraseGenerator
import com.zerotrace.vault.core.security.RamZeroizer
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.util.Base64

/**
 * Self-contained encrypted key footer (`ECKEYF01`) appended to exported `.encv` containers.
 *
 * Layout appended strictly AFTER the final encrypted chunk (so ENCV0002 header offsets and
 * 256 KB random-access Media3 streaming math remain 100% unchanged):
 *
 *   [keyJson UTF-8 bytes] [4 B UInt32 BE keyJsonLen] [8 B ASCII magic "ECKEYF01"]
 *
 * Security notes:
 * - Stores ONLY the encrypted/wrapped Vault Master Key copies (`pwWrappedVmk`, `recWrappedVmk`)
 *   plus their salts, IVs, and KDF algorithm tag.
 * - NEVER stores plaintext passwords, recovery phrases, unwrapped keys, device-bound biometric
 *   keys (`bio*`), or decoy/duress vault data (`decoy*`).
 * - Allows unlimited encrypt -> uninstall -> reinstall -> decrypt cycles across devices using
 *   only the `.encv` file and the password or 12-word recovery phrase used when it was created.
 */
object EncvKeyFooter {
    const val FOOTER_MAGIC = "ECKEYF01"
    val FOOTER_MAGIC_BYTES: ByteArray = FOOTER_MAGIC.toByteArray(Charsets.US_ASCII)
    const val TRAILER_SIZE = 12 // 4 B length + 8 B magic
    const val MAX_FOOTER_JSON_BYTES = 16_384

    /**
     * Builds a sanitized portable JSON blob containing only password-wrapped and recovery-wrapped
     * VMK fields from a full `vault_header.json` object.
     */
    fun buildPortableKeyJson(sourceJson: JSONObject): ByteArray {
        val portable = JSONObject().apply {
            put("version", sourceJson.optInt("version", 2))
            put("kdfAlg", sourceJson.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag))
            put("pwSalt", sourceJson.getString("pwSalt"))
            put("pwIv", sourceJson.getString("pwIv"))
            put("pwWrappedVmk", sourceJson.getString("pwWrappedVmk"))
            if (sourceJson.has("recSalt") && sourceJson.has("recIv") && sourceJson.has("recWrappedVmk")) {
                put("recSalt", sourceJson.getString("recSalt"))
                put("recIv", sourceJson.getString("recIv"))
                put("recWrappedVmk", sourceJson.getString("recWrappedVmk"))
            }
        }
        return portable.toString().toByteArray(Charsets.UTF_8)
    }

    /**
     * Wraps UTF-8 portable key JSON into the binary `[json][len4BE][ECKEYF01]` trailer.
     */
    fun encodeFooterBytes(portableKeyJson: ByteArray): ByteArray {
        require(portableKeyJson.size in 2..MAX_FOOTER_JSON_BYTES) {
            "Invalid portable key footer size: ${portableKeyJson.size}"
        }
        val out = ByteArray(portableKeyJson.size + TRAILER_SIZE)
        val bb = ByteBuffer.wrap(out)
        bb.put(portableKeyJson)
        bb.putInt(portableKeyJson.size)
        bb.put(FOOTER_MAGIC_BYTES)
        return out
    }

    /**
     * Writes the binary trailer onto [outputStream] immediately after encrypted chunks finish.
     */
    fun writeFooter(outputStream: OutputStream, portableKeyJson: ByteArray) {
        outputStream.write(encodeFooterBytes(portableKeyJson))
    }

    /**
     * Copies [sourceFile] to [outputStream] and appends the `ECKEYF01` key footer if [sourceFile]
     * does not already contain one.
     */
    fun copyAsSelfContained(
        sourceFile: File,
        outputStream: OutputStream,
        portableKeyJson: ByteArray?
    ): Boolean {
        val alreadySelfContained = hasFooter(sourceFile)
        FileInputStream(sourceFile).use { input ->
            val buf = ByteArray(128 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                outputStream.write(buf, 0, n)
            }
        }
        if (!alreadySelfContained && portableKeyJson != null) {
            writeFooter(outputStream, portableKeyJson)
            outputStream.flush()
            return true
        }
        outputStream.flush()
        return alreadySelfContained
    }

    fun hasFooter(file: File): Boolean {
        if (!file.exists() || file.length() < TRAILER_SIZE.toLong()) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val len = raf.length()
                raf.seek(len - TRAILER_SIZE.toLong())
                val trailer = ByteArray(TRAILER_SIZE)
                raf.readFully(trailer)
                val magic = trailer.copyOfRange(4, 12)
                if (!magic.contentEquals(FOOTER_MAGIC_BYTES)) return@use false
                val jsonLen = ByteBuffer.wrap(trailer, 0, 4).int
                jsonLen in 2..MAX_FOOTER_JSON_BYTES && len >= (jsonLen + TRAILER_SIZE).toLong()
            }
        }.getOrDefault(false)
    }

    fun readFooterJson(file: File): ByteArray? {
        if (!file.exists() || file.length() < TRAILER_SIZE.toLong()) return null
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val len = raf.length()
                raf.seek(len - TRAILER_SIZE.toLong())
                val trailer = ByteArray(TRAILER_SIZE)
                raf.readFully(trailer)
                val magic = trailer.copyOfRange(4, 12)
                if (!magic.contentEquals(FOOTER_MAGIC_BYTES)) return@use null
                val jsonLen = ByteBuffer.wrap(trailer, 0, 4).int
                if (jsonLen !in 2..MAX_FOOTER_JSON_BYTES || len < (jsonLen + TRAILER_SIZE).toLong()) {
                    return@use null
                }
                val jsonBytes = ByteArray(jsonLen)
                raf.seek(len - TRAILER_SIZE.toLong() - jsonLen.toLong())
                raf.readFully(jsonBytes)
                jsonBytes
            }
        }.getOrNull()
    }

    fun readFooterJsonFromBytes(container: ByteArray): ByteArray? {
        if (container.size < TRAILER_SIZE) return null
        val magic = container.copyOfRange(container.size - 8, container.size)
        if (!magic.contentEquals(FOOTER_MAGIC_BYTES)) return null
        val jsonLen = ByteBuffer.wrap(container, container.size - TRAILER_SIZE, 4).int
        if (jsonLen !in 2..MAX_FOOTER_JSON_BYTES || container.size < jsonLen + TRAILER_SIZE) return null
        val start = container.size - TRAILER_SIZE - jsonLen
        return container.copyOfRange(start, start + jsonLen)
    }

    /**
     * Attempts to unwrap the original 256-bit VMK from a self-contained `.encv` footer using
     * either the file's master password OR its 12-word recovery phrase.
     * Returns null if neither matches or if the footer is malformed.
     */
    fun unwrapVmkFromFooter(footerJsonBytes: ByteArray, passwordOrPhraseChars: CharArray): ByteArray? {
        val json = runCatching { JSONObject(String(footerJsonBytes, Charsets.UTF_8)) }.getOrNull()
            ?: return null
        val algTag = json.optString("kdfAlg", Argon2idKdf.Algorithm.ARGON2ID.tag)

        // 1. Try direct password match
        tryUnwrapSlot(json, algTag, "pwSalt", "pwIv", "pwWrappedVmk", "VMK_PW_PRIMARY", passwordOrPhraseChars)?.let {
            return it
        }

        // 2. Try 12-word recovery phrase (case- and whitespace-normalized)
        if (json.has("recSalt") && json.has("recIv") && json.has("recWrappedVmk")) {
            val rawStr = String(passwordOrPhraseChars)
            val normalizedWords = RecoveryPhraseGenerator.normalizeAndValidate(rawStr)
            if (normalizedWords != null) {
                val recChars = RecoveryPhraseGenerator.phraseToChars(normalizedWords)
                try {
                    tryUnwrapSlot(json, algTag, "recSalt", "recIv", "recWrappedVmk", "VMK_RECOVERY_PRIMARY", recChars)?.let {
                        return it
                    }
                } finally {
                    RamZeroizer.zero(recChars)
                }
            }
            // Fallback raw phrase attempt without rejecting custom word spacing
            tryUnwrapSlot(json, algTag, "recSalt", "recIv", "recWrappedVmk", "VMK_RECOVERY_PRIMARY", passwordOrPhraseChars)?.let {
                return it
            }
        }
        return null
    }

    private fun tryUnwrapSlot(
        json: JSONObject,
        algTag: String,
        saltKey: String,
        ivKey: String,
        blobKey: String,
        aadLabel: String,
        chars: CharArray
    ): ByteArray? {
        if (!json.has(saltKey) || !json.has(ivKey) || !json.has(blobKey)) return null
        val decoder = Base64.getDecoder()
        val salt = runCatching { decoder.decode(json.getString(saltKey)) }.getOrNull() ?: return null
        val iv = runCatching { decoder.decode(json.getString(ivKey)) }.getOrNull() ?: return null
        val wrapped = runCatching { decoder.decode(json.getString(blobKey)) }.getOrNull() ?: return null
        val kek = Argon2idKdf.deriveForAlgorithm(algTag, chars, salt)
        return try {
            AesGcmGpuEngine.cpuDecryptGcm(kek, iv, aadLabel.toByteArray(Charsets.UTF_8), wrapped)
        } catch (_: Throwable) {
            null
        } finally {
            RamZeroizer.zero(kek)
        }
    }
}
