package com.zerotrace.vault.ui.gallery

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.util.LruCache
import com.zerotrace.vault.core.security.RamZeroizer

/**
 * Strictly RAM-only thumbnail LruCache (ZERO disk cache) per Blueprint v4 Section 8C.
 * Decodes encrypted header WebP thumbnails in memory and recycles/clears on vault lock.
 */
object RamThumbnailLoader {
    private const val MAX_CACHE_KB = 4 * 1024 // 4 MiB RAM budget (Android Vitals friendly)

    private val cache = object : LruCache<String, Bitmap>(MAX_CACHE_KB) {
        override fun sizeOf(key: String, value: Bitmap): Int = (value.byteCount / 1024).coerceAtLeast(1)

        override fun entryRemoved(evicted: Boolean, key: String, oldValue: Bitmap, newValue: Bitmap?) {
            if (evicted && !oldValue.isRecycled) {
                oldValue.recycle()
            }
        }
    }

    fun getOrDecode(key: String, webpBytes: ByteArray?): Bitmap? {
        cache.get(key)?.let { if (!it.isRecycled) return it }
        if (webpBytes == null || webpBytes.isEmpty()) return null
        return runCatching {
            val copy = webpBytes.copyOf()
            val bmp = BitmapFactory.decodeByteArray(copy, 0, copy.size)
            RamZeroizer.zero(copy)
            if (bmp != null) {
                cache.put(key, bmp)
            }
            bmp
        }.getOrNull()
    }

    fun clearAll() {
        val snapshot = cache.snapshot()
        cache.evictAll()
        snapshot.values.forEach { bmp ->
            if (!bmp.isRecycled) bmp.recycle()
        }
    }
}
