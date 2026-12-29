package com.zerotrace.vault.data.container

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.crypto.ComputeBackend
import com.zerotrace.vault.core.crypto.ExifStripper
import com.zerotrace.vault.core.security.RamZeroizer
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom

data class SelectedSourceFile(
    val uri: Uri,
    val displayName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val relativePath: String = displayName
)

data class EncryptionOptions(
    val mode: ContainerMode = ContainerMode.SINGLE_FILE,
    val folderName: String = "Vault_Folder",
    val stripExif: Boolean = true,
    val fastStartMp4: Boolean = true,
    val embedThumbnails: Boolean = true,
    val plainChunkSize: Int = EncvFormat.DEFAULT_PLAIN_CHUNK_SIZE,
    val ioBufferSizeBytes: Int = EncvFormat.DEFAULT_PLAIN_CHUNK_SIZE
)

data class EncryptionProgress(
    val currentFileIndex: Int,
    val totalFiles: Int,
    val currentItemName: String,
    val bytesProcessed: Long,
    val totalBytes: Long,
    val backendUsed: ComputeBackend,
    val speedMBps: Double
)

data class EncryptionOutputItem(
    val outputName: String,
    val mode: ContainerMode,
    val originalTotalBytes: Long,
    val encryptedBytes: Long,
    val backendUsed: ComputeBackend,
    val exifStrippedCount: Int,
    val fastStartApplied: Boolean,
    val itemCount: Int
)

/**
 * Streaming ENCV0002 chunk encryptor supporting ANY source file format in two modes:
 * 1. Encrypt One by One (INDIVIDUAL): one .encv container per selected file.
 * 2. Combine into Folder & Encrypt (BUNDLE_FOLDER): deterministic seekable folder container.
 *
 * Uses GPU compute (Vulkan -> GLES 3.1) as primary processor and transparently falls back
 * to multi-core CPU JCA AES-256-GCM if GPU is unavailable or fails at runtime.
 */
object EncvChunkEncryptor {
    private const val MAX_IN_MEMORY_PREPROCESS_BYTES = 48L * 1024L * 1024L // 48 MiB cap for EXIF/MP4 fast-start
    private val rng = SecureRandom()

    fun querySourceFile(context: Context, uri: Uri, relativePathPrefix: String = ""): SelectedSourceFile {
        var name = uri.lastPathSegment?.substringAfterLast('/') ?: "file.bin"
        var size = 0L
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0 && !c.isNull(nameIdx)) name = c.getString(nameIdx)
                if (sizeIdx >= 0 && !c.isNull(sizeIdx)) size = c.getLong(sizeIdx)
            }
        }
        val mime = context.contentResolver.getType(uri) ?: guessMimeFromName(name)
        val rel = if (relativePathPrefix.isBlank()) name else "$relativePathPrefix/$name"
        return SelectedSourceFile(uri = uri, displayName = name, mimeType = mime, sizeBytes = size.coerceAtLeast(0L), relativePath = rel)
    }

    /**
     * Encrypts a single source file into [outputStream] using ENCV0002 format.
     */
    fun encryptSingleFile(
        context: Context,
        source: SelectedSourceFile,
        outputStream: OutputStream,
        vmk32: ByteArray,
        options: EncryptionOptions,
        fileIndex: Int = 0,
        totalFiles: Int = 1,
        onProgress: (EncryptionProgress) -> Unit = {}
    ): EncryptionOutputItem {
        val salt32 = ByteArray(EncvFormat.SALT_SIZE).also(rng::nextBytes)
        val baseNonce24 = ByteArray(EncvFormat.NONCE_SIZE).also(rng::nextBytes)
        val fileKey = ChunkCipher.deriveFileKey(vmk32, salt32)

        val preview = if (options.embedThumbnails) {
            HeaderThumbnailGenerator.generate(context, source.uri, source.mimeType)
        } else HeaderThumbnailGenerator.MediaPreview(null, 0L)

        var exifStripped = false
        var fastStart = false
        var preprocessBytes: ByteArray? = null

        val needsExif = options.stripExif && source.mimeType.equals("image/jpeg", ignoreCase = true)
        val needsFastStart = options.fastStartMp4 && (
            source.mimeType.equals("video/mp4", ignoreCase = true) ||
                source.displayName.endsWith(".mp4", ignoreCase = true) ||
                source.displayName.endsWith(".mov", ignoreCase = true)
            )

        if ((needsExif || needsFastStart) && source.sizeBytes in 1..MAX_IN_MEMORY_PREPROCESS_BYTES) {
            val raw = context.contentResolver.openInputStream(source.uri)?.use { it.readBytes() }
            if (raw != null) {
                var current = raw
                if (needsExif) {
                    val (stripped, changed) = ExifStripper.stripIfJpeg(current, source.mimeType)
                    current = stripped
                    exifStripped = changed
                }
                if (needsFastStart) {
                    val (optimized, changed) = Mp4FastStartOptimizer.optimizeIfNeeded(current)
                    current = optimized
                    fastStart = changed
                }
                preprocessBytes = current
            }
        }

        val actualPlainSize = preprocessBytes?.size?.toLong() ?: resolveExactSize(context, source)
        val initialBackend = AesGcmGpuEngine.telemetry.value.activeBackend
        var lastBackend = initialBackend

        val metadata = EncvMetadata(
            originalName = source.displayName,
            mimeType = source.mimeType,
            mode = ContainerMode.SINGLE_FILE,
            durationMs = preview.durationMs,
            itemCount = 1,
            originalTotalBytes = actualPlainSize,
            createdAtMs = System.currentTimeMillis(),
            exifStripped = exifStripped,
            fastStartApplied = fastStart,
            engineUsed = initialBackend.shortLabel,
            thumbnailWebp = preview.webpBytes
        )

        val headerBytes = EncvHeaderParser.buildHeaderBytes(
            fileKey32 = fileKey,
            salt32 = salt32,
            baseNonce24 = baseNonce24,
            plainChunkSize = options.plainChunkSize,
            plainSize = actualPlainSize,
            metadata = metadata
        )

        val startNanos = System.nanoTime()
        var processed = 0L
        var encryptedWritten = headerBytes.size.toLong()
        try {
            val ioBuf = options.ioBufferSizeBytes.coerceAtLeast(16 * 1024)
            val out = BufferedOutputStream(outputStream, ioBuf)
            out.write(headerBytes)

            val input: InputStream = if (preprocessBytes != null) {
                preprocessBytes.inputStream()
            } else {
                BufferedInputStream(
                    context.contentResolver.openInputStream(source.uri)
                        ?: error("Unable to open input stream for ${source.displayName}"),
                    ioBuf
                )
            }

            input.use { stream ->
                val chunkBuf = ByteArray(options.plainChunkSize)
                var chunkIndex = 0L
                while (true) {
                    val read = readFullyUpTo(stream, chunkBuf)
                    if (read <= 0) break
                    val plainSlice = if (read == chunkBuf.size) chunkBuf else chunkBuf.copyOfRange(0, read)
                    val result = ChunkCipher.encryptChunk(fileKey, baseNonce24, chunkIndex, plainSlice, allowGpu = true)
                    out.write(result.bytes)
                    if (plainSlice !== chunkBuf) RamZeroizer.zero(plainSlice)

                    processed += read
                    encryptedWritten += result.bytes.size
                    lastBackend = result.backendUsed
                    chunkIndex++

                    val elapsed = (System.nanoTime() - startNanos).coerceAtLeast(1L)
                    val speedMBps = (processed / (1024.0 * 1024.0)) / (elapsed / 1e9)
                    onProgress(
                        EncryptionProgress(
                            currentFileIndex = fileIndex,
                            totalFiles = totalFiles,
                            currentItemName = source.displayName,
                            bytesProcessed = processed,
                            totalBytes = actualPlainSize.coerceAtLeast(processed),
                            backendUsed = lastBackend,
                            speedMBps = speedMBps
                        )
                    )
                }
                RamZeroizer.zero(chunkBuf)
            }
            out.flush()
            AesGcmGpuEngine.recordThroughput(processed, System.nanoTime() - startNanos, lastBackend)
        } finally {
            RamZeroizer.zero(fileKey)
            preprocessBytes?.let { RamZeroizer.zero(it) }
        }

        val encName = "${sanitizeFileName(source.displayName)}${EncvFormat.FILE_EXTENSION}"
        return EncryptionOutputItem(
            outputName = encName,
            mode = ContainerMode.SINGLE_FILE,
            originalTotalBytes = processed,
            encryptedBytes = encryptedWritten,
            backendUsed = lastBackend,
            exifStrippedCount = if (exifStripped) 1 else 0,
            fastStartApplied = fastStart,
            itemCount = 1
        )
    }

    /**
     * Combines multiple source files into one deterministic seekable folder container (.encv)
     * and encrypts it in a single streaming pass with zero temporary plaintext archives on disk!
     */
    fun encryptFolderBundle(
        context: Context,
        sources: List<SelectedSourceFile>,
        outputStream: OutputStream,
        vmk32: ByteArray,
        options: EncryptionOptions,
        onProgress: (EncryptionProgress) -> Unit = {}
    ): EncryptionOutputItem {
        require(sources.isNotEmpty()) { "Select at least one file to bundle" }
        val cleanFolder = sanitizeFileName(options.folderName.ifBlank { "Vault_Folder" })

        val resolvedSizes = sources.map { src ->
            Triple(src, resolveExactSize(context, src), src.relativePath)
        }
        val totalOriginalBytes = resolvedSizes.sumOf { it.second }

        val (manifestPreamble, manifest) = EncvBundleCodec.buildManifest(
            folderName = cleanFolder,
            inputSpecs = resolvedSizes.map { (src, sz, rel) -> Triple(rel, src.mimeType, sz) }
        )

        val salt32 = ByteArray(EncvFormat.SALT_SIZE).also(rng::nextBytes)
        val baseNonce24 = ByteArray(EncvFormat.NONCE_SIZE).also(rng::nextBytes)
        val fileKey = ChunkCipher.deriveFileKey(vmk32, salt32)

        // Embed thumbnail from first image/video if enabled
        val thumbPreview = if (options.embedThumbnails) {
            sources.firstOrNull { it.mimeType.startsWith("image/") || it.mimeType.startsWith("video/") }
                ?.let { HeaderThumbnailGenerator.generate(context, it.uri, it.mimeType) }
        } else null

        val initialBackend = AesGcmGpuEngine.telemetry.value.activeBackend
        var lastBackend = initialBackend

        val metadata = EncvMetadata(
            originalName = "$cleanFolder/",
            mimeType = "application/x-zerotrace-folder",
            mode = ContainerMode.BUNDLE_FOLDER,
            durationMs = 0L,
            itemCount = sources.size,
            originalTotalBytes = totalOriginalBytes,
            createdAtMs = manifest.createdAtMs,
            exifStripped = false,
            fastStartApplied = false,
            engineUsed = initialBackend.shortLabel,
            previewNames = sources.take(10).map { it.displayName },
            thumbnailWebp = thumbPreview?.webpBytes
        )

        val headerBytes = EncvHeaderParser.buildHeaderBytes(
            fileKey32 = fileKey,
            salt32 = salt32,
            baseNonce24 = baseNonce24,
            plainChunkSize = options.plainChunkSize,
            plainSize = manifest.totalStreamBytes,
            metadata = metadata
        )

        val startNanos = System.nanoTime()
        var totalPlainProcessed = 0L
        var encryptedWritten = headerBytes.size.toLong()
        var chunkIndex = 0L
        val chunkAccum = ByteArray(options.plainChunkSize)
        var accumLen = 0
        val ioBuf = options.ioBufferSizeBytes.coerceAtLeast(16 * 1024)
        val out = BufferedOutputStream(outputStream, ioBuf)

        fun flushChunk(finalFlush: Boolean) {
            while (accumLen >= options.plainChunkSize || (finalFlush && accumLen > 0)) {
                val take = minOf(accumLen, options.plainChunkSize)
                val slice = if (take == chunkAccum.size) chunkAccum else chunkAccum.copyOfRange(0, take)
                val res = ChunkCipher.encryptChunk(fileKey, baseNonce24, chunkIndex, slice, allowGpu = true)
                out.write(res.bytes)
                if (slice !== chunkAccum) RamZeroizer.zero(slice)
                encryptedWritten += res.bytes.size
                lastBackend = res.backendUsed
                chunkIndex++
                accumLen -= take
                if (accumLen > 0) {
                    System.arraycopy(chunkAccum, take, chunkAccum, 0, accumLen)
                }
            }
        }

        fun feedBytes(data: ByteArray, offset: Int, length: Int, fileIdx: Int, itemName: String) {
            var pos = offset
            var rem = length
            while (rem > 0) {
                val space = options.plainChunkSize - accumLen
                val copy = minOf(space, rem)
                System.arraycopy(data, pos, chunkAccum, accumLen, copy)
                accumLen += copy
                pos += copy
                rem -= copy
                totalPlainProcessed += copy
                if (accumLen == options.plainChunkSize) {
                    flushChunk(finalFlush = false)
                    val elapsed = (System.nanoTime() - startNanos).coerceAtLeast(1L)
                    val speed = (totalPlainProcessed / (1024.0 * 1024.0)) / (elapsed / 1e9)
                    onProgress(
                        EncryptionProgress(
                            currentFileIndex = fileIdx,
                            totalFiles = sources.size,
                            currentItemName = itemName,
                            bytesProcessed = totalPlainProcessed,
                            totalBytes = manifest.totalStreamBytes,
                            backendUsed = lastBackend,
                            speedMBps = speed
                        )
                    )
                }
            }
        }

        try {
            out.write(headerBytes)
            feedBytes(manifestPreamble, 0, manifestPreamble.size, 0, "Folder index")

            val readBuf = ByteArray(ioBuf.coerceIn(64 * 1024, 2 * 1024 * 1024))
            resolvedSizes.forEachIndexed { idx, (src, expectedSize, _) ->
                var writtenForFile = 0L
                context.contentResolver.openInputStream(src.uri)?.use { stream ->
                    while (writtenForFile < expectedSize) {
                        val maxRead = minOf(readBuf.size.toLong(), expectedSize - writtenForFile).toInt()
                        val n = stream.read(readBuf, 0, maxRead)
                        if (n <= 0) break
                        feedBytes(readBuf, 0, n, idx, src.displayName)
                        writtenForFile += n
                    }
                } ?: error("Unable to open ${src.displayName}")

                // Zero-pad if a provider lied about size so manifest offsets stay exact
                if (writtenForFile < expectedSize) {
                    val zeros = ByteArray(minOf(65_536L, expectedSize - writtenForFile).toInt())
                    var left = expectedSize - writtenForFile
                    while (left > 0) {
                        val take = minOf(zeros.size.toLong(), left).toInt()
                        feedBytes(zeros, 0, take, idx, src.displayName)
                        left -= take
                    }
                }
            }
            RamZeroizer.zero(readBuf)
            flushChunk(finalFlush = true)
            out.flush()
            AesGcmGpuEngine.recordThroughput(totalPlainProcessed, System.nanoTime() - startNanos, lastBackend)
        } finally {
            RamZeroizer.zero(fileKey)
            RamZeroizer.zero(chunkAccum)
        }

        return EncryptionOutputItem(
            outputName = "$cleanFolder${EncvFormat.FILE_EXTENSION}",
            mode = ContainerMode.BUNDLE_FOLDER,
            originalTotalBytes = totalOriginalBytes,
            encryptedBytes = encryptedWritten,
            backendUsed = lastBackend,
            exifStrippedCount = 0,
            fastStartApplied = false,
            itemCount = sources.size
        )
    }

    private fun resolveExactSize(context: Context, src: SelectedSourceFile): Long {
        if (src.sizeBytes > 0L) return src.sizeBytes
        var total = 0L
        context.contentResolver.openInputStream(src.uri)?.use { stream ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                total += n
            }
        }
        return total
    }

    private fun readFullyUpTo(stream: InputStream, target: ByteArray): Int {
        var total = 0
        while (total < target.size) {
            val n = stream.read(target, total, target.size - total)
            if (n <= 0) break
            total += n
        }
        return total
    }

    fun sanitizeFileName(raw: String): String {
        val cleaned = raw.replace(Regex("[\\\\/:*?\"<>|]"), "_").trim().trim('.')
        return cleaned.ifBlank { "vault_item" }
    }

    private fun guessMimeFromName(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "mp4", "m4v" -> "video/mp4"
            "mkv" -> "video/x-matroska"
            "mov" -> "video/quicktime"
            "webm" -> "video/webm"
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "webp" -> "image/webp"
            "gif" -> "image/gif"
            "pdf" -> "application/pdf"
            "txt", "md", "log" -> "text/plain"
            "json" -> "application/json"
            "zip" -> "application/zip"
            "7z" -> "application/x-7z-compressed"
            "mp3" -> "audio/mpeg"
            "m4a", "aac" -> "audio/mp4"
            "flac" -> "audio/flac"
            "doc", "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            "xls", "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            "apk" -> "application/vnd.android.package-archive"
            else -> "application/octet-stream"
        }
    }
}
