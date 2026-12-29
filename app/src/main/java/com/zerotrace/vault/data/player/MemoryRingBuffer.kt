package com.zerotrace.vault.data.player

import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager

/**
 * Rolling RAM-only ring buffer for decrypted media chunks (4–8 MB cap per Blueprint v4 Section 6).
 * Evicted chunks are immediately zeroed so zero plaintext ever lingers in RAM or hits flash disk.
 */
class MemoryRingBuffer(
    private val maxBytes: Long = 6L * 1024L * 1024L // 6 MiB default sliding cache
) {
    private val cache = LinkedHashMap<Long, ByteArray>(24, 0.75f, true)
    private var currentBytes: Long = 0L

    @Synchronized
    fun get(chunkIndex: Long): ByteArray? = cache[chunkIndex]

    @Synchronized
    fun put(chunkIndex: Long, decryptedData: ByteArray) {
        val prev = cache.remove(chunkIndex)
        if (prev != null) {
            currentBytes -= prev.size.toLong()
            RamZeroizer.zero(prev)
        }
        cache[chunkIndex] = decryptedData
        currentBytes += decryptedData.size.toLong()

        val iter = cache.entries.iterator()
        while (currentBytes > maxBytes && iter.hasNext()) {
            val evicted = iter.next()
            currentBytes -= evicted.value.size.toLong()
            RamZeroizer.zero(evicted.value)
            iter.remove()
        }
        VaultSessionManager.updateRamBufferBytes(currentBytes)
    }

    @Synchronized
    fun bufferedChunkIndices(): Set<Long> = cache.keys.toSet()

    @Synchronized
    fun bytesUsed(): Long = currentBytes

    @Synchronized
    fun clearAndZero() {
        for (bytes in cache.values) {
            RamZeroizer.zero(bytes)
        }
        cache.clear()
        currentBytes = 0L
        VaultSessionManager.updateRamBufferBytes(0L)
    }
}
