package com.zerotrace.vault.data.container

/**
 * Exact ENCV0002 container layout matching Blueprint v4 Section 4.
 *
 * Offset     | Size    | Field
 * 0..7       | 8 B     | Magic bytes ("ENCV0002")
 * 8..39      | 32 B    | File/KDF Salt
 * 40..63     | 24 B    | Base Nonce (0..11 chunk base IV, 12..23 header IV)
 * 64..67     | 4 B     | Plaintext chunk size (UInt32 BE, default 262,144 = 256 KB)
 * 68..75     | 8 B     | Original plaintext size (UInt64 BE)
 * 76..16,459 | 16,384B | Encrypted metadata slot (4B length + AEAD ciphertext + CSPRNG padding)
 * 16,460+    | var     | Independently authenticated 256 KB + 16 B GCM chunks
 */
object EncvFormat {
    const val MAGIC = "ENCV0002"
    const val MAGIC_OFFSET = 0
    const val MAGIC_SIZE = 8

    const val SALT_OFFSET = 8
    const val SALT_SIZE = 32

    const val NONCE_OFFSET = 40
    const val NONCE_SIZE = 24

    const val CHUNK_SIZE_OFFSET = 64
    const val PLAIN_SIZE_OFFSET = 68

    const val METADATA_SLOT_OFFSET = 76
    const val METADATA_SLOT_SIZE = 16_384 // Exact 16 KB
    const val METADATA_LEN_FIELD_SIZE = 4
    const val MAX_METADATA_CIPHERTEXT_SIZE = METADATA_SLOT_SIZE - METADATA_LEN_FIELD_SIZE // 16,380 B
    const val MAX_METADATA_PLAINTEXT_SIZE = MAX_METADATA_CIPHERTEXT_SIZE - 16 // 16,364 B

    const val HEADER_SIZE = 16_460 // 76 + 16,384
    const val DEFAULT_PLAIN_CHUNK_SIZE = 262_144 // 256 KB
    const val GCM_TAG_SIZE = 16
    const val DEFAULT_ENC_CHUNK_SIZE = DEFAULT_PLAIN_CHUNK_SIZE + GCM_TAG_SIZE // 262,160 B

    const val FILE_EXTENSION = ".encv"

    fun chunkIndexForOffset(plainOffset: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Long {
        require(plainOffset >= 0L)
        return plainOffset / plainChunkSize.toLong()
    }

    fun intraChunkOffset(plainOffset: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Int {
        require(plainOffset >= 0L)
        return (plainOffset % plainChunkSize.toLong()).toInt()
    }

    fun encryptedOffsetForChunk(chunkIndex: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Long {
        val encChunkSize = plainChunkSize.toLong() + GCM_TAG_SIZE.toLong()
        return HEADER_SIZE.toLong() + (chunkIndex * encChunkSize)
    }

    fun totalChunkCount(plainSize: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Long {
        if (plainSize <= 0L) return 0L
        return (plainSize + plainChunkSize.toLong() - 1L) / plainChunkSize.toLong()
    }

    fun encryptedChunkSizeAt(chunkIndex: Long, plainSize: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Int {
        val start = chunkIndex * plainChunkSize.toLong()
        val remaining = (plainSize - start).coerceAtLeast(0L)
        val plainLen = minOf(remaining, plainChunkSize.toLong()).toInt()
        return plainLen + GCM_TAG_SIZE
    }

    fun totalEncryptedFileSize(plainSize: Long, plainChunkSize: Int = DEFAULT_PLAIN_CHUNK_SIZE): Long {
        val chunks = totalChunkCount(plainSize, plainChunkSize)
        return HEADER_SIZE.toLong() + plainSize + (chunks * GCM_TAG_SIZE.toLong())
    }
}

enum class ContainerMode(val wireName: String) {
    SINGLE_FILE("SINGLE"),
    BUNDLE_FOLDER("BUNDLE");

    companion object {
        fun fromWire(value: String?): ContainerMode =
            entries.firstOrNull { it.wireName.equals(value, ignoreCase = true) } ?: SINGLE_FILE
    }
}

data class EncvMetadata(
    val originalName: String,
    val mimeType: String,
    val mode: ContainerMode = ContainerMode.SINGLE_FILE,
    val durationMs: Long = 0L,
    val itemCount: Int = 1,
    val originalTotalBytes: Long = 0L,
    val createdAtMs: Long = System.currentTimeMillis(),
    val exifStripped: Boolean = false,
    val fastStartApplied: Boolean = false,
    val engineUsed: String = "CPU",
    val previewNames: List<String> = emptyList(),
    val thumbnailWebp: ByteArray? = null
)

data class EncvHeader(
    val salt32: ByteArray,
    val baseNonce24: ByteArray,
    val plainChunkSize: Int,
    val plainSize: Long,
    val metadata: EncvMetadata
)
