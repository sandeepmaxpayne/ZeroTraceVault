package com.zerotrace.vault.core.crypto

import com.zerotrace.vault.core.security.RamZeroizer
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Per-file and per-chunk cryptographic primitives matching Blueprint v4 Section 4 & 5.
 *
 * Nonce layout inside the 24-byte Base Nonce field of ENCV0002:
 * - Bytes  0..11: chunk nonce base (XORed with 64-bit big-endian chunkIndex at bytes 4..11)
 * - Bytes 12..23: metadata header nonce (domain-separated; never reused for data chunks)
 */
object ChunkCipher {
    const val MAGIC_ASCII = "ENCV0002"
    val MAGIC_BYTES: ByteArray = MAGIC_ASCII.toByteArray(Charsets.US_ASCII)
    const val TAG_BYTES = 16
    const val IV_BYTES = 12

    /**
     * HKDF-SHA256-like domain-separated file key derivation from Vault Master Key (VMK) and file salt.
     */
    fun deriveFileKey(vmk32: ByteArray, fileSalt32: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(vmk32, "HmacSHA256"))
        mac.update(MAGIC_BYTES)
        mac.update(fileSalt32)
        mac.update("ENC_FILE_KEY_V2".toByteArray(Charsets.US_ASCII))
        return mac.doFinal()
    }

    /**
     * Derives a unique 96-bit GCM IV for chunk [chunkIndex] from [baseNonce24].
     */
    fun deriveChunkIv(baseNonce24: ByteArray, chunkIndex: Long): ByteArray {
        require(baseNonce24.size >= 24) { "Base nonce must be 24 bytes" }
        val iv = baseNonce24.copyOfRange(0, IV_BYTES)
        for (i in 0 until 8) {
            val shift = (7 - i) * 8
            iv[4 + i] = (iv[4 + i].toInt() xor ((chunkIndex ushr shift).toInt() and 0xFF)).toByte()
        }
        return iv
    }

    fun headerIv(baseNonce24: ByteArray): ByteArray {
        require(baseNonce24.size >= 24) { "Base nonce must be 24 bytes" }
        return baseNonce24.copyOfRange(12, 24)
    }

    /**
     * Builds chunk AAD binding container magic, exact chunk index, and plaintext byte length
     * to prevent chunk reordering, swapping across files, or truncation attacks.
     */
    fun buildChunkAad(chunkIndex: Long, plainLength: Int): ByteArray {
        val buf = ByteBuffer.allocate(8 + 8 + 4)
        buf.put(MAGIC_BYTES)
        buf.putLong(chunkIndex)
        buf.putInt(plainLength)
        return buf.array()
    }

    fun encryptChunk(
        fileKey32: ByteArray,
        baseNonce24: ByteArray,
        chunkIndex: Long,
        plaintext: ByteArray,
        allowGpu: Boolean = true
    ): AesGcmGpuEngine.CryptOutcome {
        val iv = deriveChunkIv(baseNonce24, chunkIndex)
        val aad = buildChunkAad(chunkIndex, plaintext.size)
        return try {
            AesGcmGpuEngine.encryptGcm(fileKey32, iv, aad, plaintext, allowGpu)
        } finally {
            RamZeroizer.zero(iv)
        }
    }

    fun decryptChunk(
        fileKey32: ByteArray,
        baseNonce24: ByteArray,
        chunkIndex: Long,
        ciphertextWithTag: ByteArray,
        allowGpu: Boolean = true
    ): AesGcmGpuEngine.CryptOutcome {
        require(ciphertextWithTag.size >= TAG_BYTES) { "Encrypted chunk truncated" }
        val plainLen = ciphertextWithTag.size - TAG_BYTES
        val iv = deriveChunkIv(baseNonce24, chunkIndex)
        val aad = buildChunkAad(chunkIndex, plainLen)
        return try {
            AesGcmGpuEngine.decryptGcm(fileKey32, iv, aad, ciphertextWithTag, allowGpu)
        } finally {
            RamZeroizer.zero(iv)
        }
    }
}
