package com.zerotrace.vault.data.container

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import java.io.ByteArrayOutputStream

/**
 * Generates compact <= 10 KB WebP thumbnails and extracts video duration strictly in RAM
 * to embed inside the encrypted 16 KB ENCV0002 header (Blueprint v4 Section 9A).
 */
object HeaderThumbnailGenerator {
    private const val MAX_THUMB_BYTES = 10_000
    private const val THUMB_MAX_DIM = 200

    data class MediaPreview(
        val webpBytes: ByteArray?,
        val durationMs: Long
    )

    fun generate(context: Context, uri: Uri, mimeType: String?): MediaPreview {
        val mime = mimeType.orEmpty().lowercase()
        return when {
            mime.startsWith("image/") -> MediaPreview(encodeImageThumb(context, uri), 0L)
            mime.startsWith("video/") -> extractVideoPreview(context, uri)
            mime.startsWith("audio/") -> MediaPreview(null, extractDurationOnly(context, uri))
            else -> MediaPreview(null, 0L)
        }
    }

    private fun encodeImageThumb(context: Context, uri: Uri): ByteArray? {
        return runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            context.contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, bounds)
            }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
            var sample = 1
            while ((bounds.outWidth / sample) > THUMB_MAX_DIM * 2 || (bounds.outHeight / sample) > THUMB_MAX_DIM * 2) {
                sample *= 2
            }
            val opts = BitmapFactory.Options().apply { inSampleSize = sample }
            val raw = context.contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, opts)
            } ?: return null
            val scaled = scaleDown(raw, THUMB_MAX_DIM)
            compressToWebpUnderLimit(scaled).also {
                if (scaled !== raw) scaled.recycle()
                raw.recycle()
            }
        }.getOrNull()
    }

    private fun extractVideoPreview(context: Context, uri: Uri): MediaPreview {
        val retriever = MediaMetadataRetriever()
        return try {
            retriever.setDataSource(context, uri)
            val durationMs = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                ?.toLongOrNull() ?: 0L
            val frameTimeUs = if (durationMs > 2000L) 1_000_000L else 0L
            val frame = retriever.getFrameAtTime(frameTimeUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
            val webp = frame?.let {
                val scaled = scaleDown(it, THUMB_MAX_DIM)
                compressToWebpUnderLimit(scaled).also {
                    if (scaled !== frame) scaled.recycle()
                    frame.recycle()
                }
            }
            MediaPreview(webp, durationMs)
        } catch (_: Throwable) {
            MediaPreview(null, 0L)
        } finally {
            runCatching { retriever.release() }
        }
    }

    private fun extractDurationOnly(context: Context, uri: Uri): Long {
        val retriever = MediaMetadataRetriever()
        return try {
            retriever.setDataSource(context, uri)
            retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                ?.toLongOrNull() ?: 0L
        } catch (_: Throwable) {
            0L
        } finally {
            runCatching { retriever.release() }
        }
    }

    private fun scaleDown(bitmap: Bitmap, maxDim: Int): Bitmap {
        val maxSide = maxOf(bitmap.width, bitmap.height)
        if (maxSide <= maxDim) return bitmap
        val scale = maxDim.toFloat() / maxSide.toFloat()
        val w = (bitmap.width * scale).toInt().coerceAtLeast(1)
        val h = (bitmap.height * scale).toInt().coerceAtLeast(1)
        return Bitmap.createScaledBitmap(bitmap, w, h, true)
    }

    private fun compressToWebpUnderLimit(bitmap: Bitmap): ByteArray? {
        val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Bitmap.CompressFormat.WEBP_LOSSY
        } else {
            @Suppress("DEPRECATION")
            Bitmap.CompressFormat.WEBP
        }
        for (quality in intArrayOf(62, 46, 30, 18)) {
            val out = ByteArrayOutputStream()
            bitmap.compress(format, quality, out)
            val bytes = out.toByteArray()
            if (bytes.size <= MAX_THUMB_BYTES) return bytes
        }
        return null
    }
}
