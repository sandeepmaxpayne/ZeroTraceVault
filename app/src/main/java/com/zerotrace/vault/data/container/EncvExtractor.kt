package com.zerotrace.vault.data.container

import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.crypto.ComputeBackend
import com.zerotrace.vault.core.security.RamZeroizer
import java.io.OutputStream

/**
 * Extracts single files, full encrypted folders, or individual entries from inside an
 * encrypted folder bundle directly via byte-range chunk fetching (works on local files AND Google Drive!).
 */
object EncvExtractor {

    data class RangeReader(
        val readRange: (startByte: Long, endByteInclusive: Long) -> ByteArray
    )

    data class ExtractionStats(
        val bytesWritten: Long,
        val backendUsed: ComputeBackend,
        val speedMBps: Double
    )

    fun readHeader(reader: RangeReader, vmk32: ByteArray): EncvHeader {
        val headerBytes = reader.readRange(0L, (EncvFormat.HEADER_SIZE - 1).toLong())
        return EncvHeaderParser.parseHeader(headerBytes, vmk32)
    }

    /**
     * Extracts a plaintext byte range [plainStart, plainStart + plainLength) into [output].
     * Used for both full single-file extraction and zero-overhead single-entry extraction from a folder bundle!
     */
    fun extractPlainRange(
        header: EncvHeader,
        vmk32: ByteArray,
        reader: RangeReader,
        plainStart: Long,
        plainLength: Long,
        output: OutputStream,
        onProgress: (done: Long, total: Long, backend: ComputeBackend) -> Unit = { _, _, _ -> }
    ): ExtractionStats {
        val fileKey = ChunkCipher.deriveFileKey(vmk32, header.salt32)
        val chunkSize = header.plainChunkSize
        val startNanos = System.nanoTime()
        var written = 0L
        var lastBackend = AesGcmGpuEngine.telemetry.value.activeBackend

        try {
            var remaining = plainLength.coerceAtMost((header.plainSize - plainStart).coerceAtLeast(0L))
            var cursor = plainStart
            while (remaining > 0L) {
                val chunkIdx = EncvFormat.chunkIndexForOffset(cursor, chunkSize)
                val intra = EncvFormat.intraChunkOffset(cursor, chunkSize)
                val encStart = EncvFormat.encryptedOffsetForChunk(chunkIdx, chunkSize)
                val encSize = EncvFormat.encryptedChunkSizeAt(chunkIdx, header.plainSize, chunkSize)
                val encBytes = reader.readRange(encStart, encStart + encSize - 1L)

                val outcome = ChunkCipher.decryptChunk(fileKey, header.baseNonce24, chunkIdx, encBytes, allowGpu = true)
                val decrypted = outcome.bytes
                lastBackend = outcome.backendUsed

                val take = minOf(remaining, (decrypted.size - intra).toLong()).toInt()
                output.write(decrypted, intra, take)
                RamZeroizer.zero(decrypted)

                cursor += take
                written += take
                remaining -= take
                onProgress(written, plainLength, lastBackend)
            }
            output.flush()
            val elapsed = (System.nanoTime() - startNanos).coerceAtLeast(1L)
            AesGcmGpuEngine.recordThroughput(written, elapsed, lastBackend)
            val speed = (written / (1024.0 * 1024.0)) / (elapsed / 1e9)
            return ExtractionStats(written, lastBackend, speed)
        } finally {
            RamZeroizer.zero(fileKey)
        }
    }

    /**
     * Reads ONLY the folder manifest from the beginning of a BUNDLE_FOLDER .encv container.
     */
    fun readBundleManifest(
        header: EncvHeader,
        vmk32: ByteArray,
        reader: RangeReader
    ): EncvBundleCodec.BundleManifest {
        require(header.metadata.mode == ContainerMode.BUNDLE_FOLDER) {
            "Container is not a folder bundle"
        }
        val preambleBuf = java.io.ByteArrayOutputStream()
        extractPlainRange(header, vmk32, reader, 0L, EncvBundleCodec.PREAMBLE_SIZE.toLong(), preambleBuf)
        val preamble12 = preambleBuf.toByteArray()
        val manifestLen = EncvBundleCodec.readManifestLength(preamble12)
        val fullBuf = java.io.ByteArrayOutputStream(EncvBundleCodec.PREAMBLE_SIZE + manifestLen)
        extractPlainRange(
            header, vmk32, reader, 0L, (EncvBundleCodec.PREAMBLE_SIZE + manifestLen).toLong(), fullBuf
        )
        return EncvBundleCodec.parseManifestFromBytes(fullBuf.toByteArray())
    }
}
