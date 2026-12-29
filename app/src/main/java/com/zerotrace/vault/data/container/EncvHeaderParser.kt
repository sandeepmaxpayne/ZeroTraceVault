package com.zerotrace.vault.data.container

import android.util.Base64
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.security.RamZeroizer
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * Serializes and parses the fixed 16,460-byte ENCV0002 header.
 * Supports remote range-fetching (bytes 0..16459) with zero body download.
 */
object EncvHeaderParser {
    private val rng = SecureRandom()

    fun buildHeaderBytes(
        fileKey32: ByteArray,
        salt32: ByteArray,
        baseNonce24: ByteArray,
        plainChunkSize: Int,
        plainSize: Long,
        metadata: EncvMetadata
    ): ByteArray {
        require(salt32.size == EncvFormat.SALT_SIZE)
        require(baseNonce24.size == EncvFormat.NONCE_SIZE)

        val header = ByteArray(EncvFormat.HEADER_SIZE)
        val bb = ByteBuffer.wrap(header)
        bb.put(ChunkCipher.MAGIC_BYTES) // 0..7
        bb.put(salt32)                  // 8..39
        bb.put(baseNonce24)             // 40..63
        bb.putInt(plainChunkSize)       // 64..67
        bb.putLong(plainSize)           // 68..75

        val aad = header.copyOfRange(0, EncvFormat.METADATA_SLOT_OFFSET)

        // Ensure JSON + thumbnail strictly fits inside 16,364 bytes plaintext
        var jsonBytes = encodeMetadataJson(metadata, includeThumb = true)
        if (jsonBytes.size > EncvFormat.MAX_METADATA_PLAINTEXT_SIZE) {
            jsonBytes = encodeMetadataJson(metadata, includeThumb = false)
        }
        if (jsonBytes.size > EncvFormat.MAX_METADATA_PLAINTEXT_SIZE) {
            val trimmed = metadata.copy(
                originalName = metadata.originalName.take(160),
                previewNames = metadata.previewNames.take(5).map { it.take(48) },
                thumbnailWebp = null
            )
            jsonBytes = encodeMetadataJson(trimmed, includeThumb = false)
        }

        val iv = ChunkCipher.headerIv(baseNonce24)
        val encryptedMeta = try {
            // Header metadata is tiny (<= 16 KB) so CPU BoringSSL AES-GCM avoids GPU dispatch latency
            AesGcmGpuEngine.encryptGcm(fileKey32, iv, aad, jsonBytes, allowGpu = false).bytes
        } finally {
            RamZeroizer.zero(iv)
            RamZeroizer.zero(jsonBytes)
        }

        require(encryptedMeta.size <= EncvFormat.MAX_METADATA_CIPHERTEXT_SIZE) {
            "Encrypted metadata (${encryptedMeta.size} B) exceeds 16 KB header slot"
        }

        // Fill remaining slot with CSPRNG bytes to obscure exact metadata/thumbnail size
        val pad = ByteArray(EncvFormat.METADATA_SLOT_SIZE - EncvFormat.METADATA_LEN_FIELD_SIZE - encryptedMeta.size)
        if (pad.isNotEmpty()) rng.nextBytes(pad)

        bb.putInt(encryptedMeta.size)
        bb.put(encryptedMeta)
        bb.put(pad)
        return header
    }

    /**
     * Parses and authenticates an ENCV0002 header using the Vault Master Key (VMK).
     * Throws IllegalArgumentException on bad magic/corruption, AEADBadTagException on wrong key/tamper.
     */
    fun parseHeader(headerBytes: ByteArray, vmk32: ByteArray): EncvHeader {
        require(headerBytes.size >= EncvFormat.HEADER_SIZE) {
            "Header truncated (${headerBytes.size} < ${EncvFormat.HEADER_SIZE})"
        }
        val magic = headerBytes.copyOfRange(0, EncvFormat.MAGIC_SIZE)
        require(magic.contentEquals(ChunkCipher.MAGIC_BYTES)) {
            "Invalid container magic (expected ${EncvFormat.MAGIC})"
        }

        val bb = ByteBuffer.wrap(headerBytes)
        bb.position(EncvFormat.SALT_OFFSET)
        val salt32 = ByteArray(EncvFormat.SALT_SIZE).also(bb::get)
        val baseNonce24 = ByteArray(EncvFormat.NONCE_SIZE).also(bb::get)
        val plainChunkSize = bb.int
        val plainSize = bb.long
        require(plainChunkSize in 4096..(16 * 1024 * 1024)) { "Unsupported chunk size: $plainChunkSize" }
        require(plainSize >= 0L) { "Negative plaintext size" }

        val encMetaLen = bb.int
        require(encMetaLen in 16..EncvFormat.MAX_METADATA_CIPHERTEXT_SIZE) {
            "Invalid metadata length: $encMetaLen"
        }
        val encMeta = ByteArray(encMetaLen).also(bb::get)
        val aad = headerBytes.copyOfRange(0, EncvFormat.METADATA_SLOT_OFFSET)

        val fileKey = ChunkCipher.deriveFileKey(vmk32, salt32)
        val iv = ChunkCipher.headerIv(baseNonce24)
        val plainMeta = try {
            AesGcmGpuEngine.decryptGcm(fileKey, iv, aad, encMeta, allowGpu = false).bytes
        } finally {
            RamZeroizer.zero(fileKey)
            RamZeroizer.zero(iv)
        }

        val meta = try {
            decodeMetadataJson(plainMeta)
        } finally {
            RamZeroizer.zero(plainMeta)
        }

        return EncvHeader(
            salt32 = salt32,
            baseNonce24 = baseNonce24,
            plainChunkSize = plainChunkSize,
            plainSize = plainSize,
            metadata = meta
        )
    }

    /**
     * Reads only the unencrypted structural preamble (salt, nonce, chunkSize, plainSize)
     * for streaming once metadata has already been decrypted.
     */
    fun parsePreamble(headerBytes: ByteArray): Triple<ByteArray, ByteArray, Pair<Int, Long>> {
        require(headerBytes.size >= EncvFormat.METADATA_SLOT_OFFSET)
        val magic = headerBytes.copyOfRange(0, EncvFormat.MAGIC_SIZE)
        require(magic.contentEquals(ChunkCipher.MAGIC_BYTES))
        val bb = ByteBuffer.wrap(headerBytes)
        bb.position(EncvFormat.SALT_OFFSET)
        val salt = ByteArray(EncvFormat.SALT_SIZE).also(bb::get)
        val nonce = ByteArray(EncvFormat.NONCE_SIZE).also(bb::get)
        val chunkSize = bb.int
        val plainSize = bb.long
        return Triple(salt, nonce, chunkSize to plainSize)
    }

    private fun encodeMetadataJson(meta: EncvMetadata, includeThumb: Boolean): ByteArray {
        val obj = JSONObject().apply {
            put("name", meta.originalName)
            put("mime", meta.mimeType)
            put("mode", meta.mode.wireName)
            put("dur", meta.durationMs)
            put("cnt", meta.itemCount)
            put("origBytes", meta.originalTotalBytes)
            put("ts", meta.createdAtMs)
            put("exif", meta.exifStripped)
            put("fast", meta.fastStartApplied)
            put("eng", meta.engineUsed)
            if (meta.previewNames.isNotEmpty()) {
                val arr = JSONArray()
                meta.previewNames.take(12).forEach { arr.put(it) }
                put("items", arr)
            }
            if (includeThumb && meta.thumbnailWebp != null && meta.thumbnailWebp.isNotEmpty()) {
                put("thumb", Base64.encodeToString(meta.thumbnailWebp, Base64.NO_WRAP))
            }
        }
        return obj.toString().toByteArray(Charsets.UTF_8)
    }

    private fun decodeMetadataJson(jsonBytes: ByteArray): EncvMetadata {
        val obj = JSONObject(String(jsonBytes, Charsets.UTF_8))
        val preview = mutableListOf<String>()
        val itemsArr = obj.optJSONArray("items")
        if (itemsArr != null) {
            for (i in 0 until itemsArr.length()) {
                preview.add(itemsArr.optString(i))
            }
        }
        val thumbStr = obj.optString("thumb", "")
        val thumbBytes = if (thumbStr.isNotBlank()) {
            runCatching { Base64.decode(thumbStr, Base64.NO_WRAP) }.getOrNull()
        } else null

        return EncvMetadata(
            originalName = obj.optString("name", "encrypted_file"),
            mimeType = obj.optString("mime", "application/octet-stream"),
            mode = ContainerMode.fromWire(obj.optString("mode", "SINGLE")),
            durationMs = obj.optLong("dur", 0L),
            itemCount = obj.optInt("cnt", 1),
            originalTotalBytes = obj.optLong("origBytes", 0L),
            createdAtMs = obj.optLong("ts", 0L),
            exifStripped = obj.optBoolean("exif", false),
            fastStartApplied = obj.optBoolean("fast", false),
            engineUsed = obj.optString("eng", "CPU"),
            previewNames = preview,
            thumbnailWebp = thumbBytes
        )
    }
}
