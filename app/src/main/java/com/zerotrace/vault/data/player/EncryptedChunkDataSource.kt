package com.zerotrace.vault.data.player

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSpec
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.data.container.EncvFormat
import java.io.IOException

/**
 * Custom Android Media3 / ExoPlayer DataSource streaming decrypted 256 KB ENCV0002 chunks
 * directly in RAM with ZERO disk caching (Blueprint v4 Section 6 & 10B).
 */
class EncryptedChunkDataSource(
    private val fileKey32: ByteArray,
    private val baseNonce24: ByteArray,
    private val plainSize: Long,
    private val plainChunkSize: Int = EncvFormat.DEFAULT_PLAIN_CHUNK_SIZE,
    private val ringBuffer: MemoryRingBuffer,
    isNetwork: Boolean,
    private val chunkFetcher: (startByte: Long, endByteInclusive: Long) -> ByteArray
) : BaseDataSource(isNetwork) {

    private var dataUri: Uri? = null
    private var currentPlainOffset: Long = 0L
    private var bytesRemaining: Long = 0L
    private var opened: Boolean = false

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        dataUri = dataSpec.uri
        currentPlainOffset = dataSpec.position
        if (currentPlainOffset > plainSize) {
            throw IOException("Requested offset beyond container plaintext size")
        }
        bytesRemaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
            minOf(dataSpec.length, plainSize - currentPlainOffset)
        } else {
            plainSize - currentPlainOffset
        }
        opened = true
        transferStarted(dataSpec)
        return bytesRemaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT

        val chunkIndex = EncvFormat.chunkIndexForOffset(currentPlainOffset, plainChunkSize)
        val intraOffset = EncvFormat.intraChunkOffset(currentPlainOffset, plainChunkSize)

        val decryptedChunk = ringBuffer.get(chunkIndex) ?: run {
            val encStart = EncvFormat.encryptedOffsetForChunk(chunkIndex, plainChunkSize)
            val encSize = EncvFormat.encryptedChunkSizeAt(chunkIndex, plainSize, plainChunkSize)
            val encEnd = encStart + encSize - 1L
            val encryptedBytes = chunkFetcher(encStart, encEnd)
            try {
                val plain = ChunkCipher.decryptChunk(
                    fileKey32 = fileKey32,
                    baseNonce24 = baseNonce24,
                    chunkIndex = chunkIndex,
                    ciphertextWithTag = encryptedBytes,
                    allowGpu = true
                ).bytes
                ringBuffer.put(chunkIndex, plain)
                plain
            } catch (t: Throwable) {
                throw IOException("Failed to decrypt chunk $chunkIndex: ${t.message}", t)
            } finally {
                RamZeroizer.zero(encryptedBytes)
            }
        }

        val availableInChunk = decryptedChunk.size - intraOffset
        if (availableInChunk <= 0) return C.RESULT_END_OF_INPUT

        val bytesToCopy = minOf(length.toLong(), bytesRemaining, availableInChunk.toLong()).toInt()
        System.arraycopy(decryptedChunk, intraOffset, buffer, offset, bytesToCopy)

        currentPlainOffset += bytesToCopy
        bytesRemaining -= bytesToCopy
        bytesTransferred(bytesToCopy)
        return bytesToCopy
    }

    override fun getUri(): Uri? = dataUri

    override fun close() {
        dataUri = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }
}
