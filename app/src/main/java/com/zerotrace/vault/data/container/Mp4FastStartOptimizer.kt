package com.zerotrace.vault.data.container

import java.nio.ByteBuffer

/**
 * Lightweight MP4 fast-start optimizer (Blueprint v4 Section 9A).
 *
 * Moves a trailing `moov` atom immediately after `ftyp` (before `mdat`) and shifts every
 * `stco` (32-bit) and `co64` (64-bit) chunk offset by +moov.size so Media3 ExoPlayer starts
 * streaming from Google Drive / encrypted chunks in <1 second without fetching the end of file!
 */
object Mp4FastStartOptimizer {

    private data class Atom(
        val type: String,
        val offset: Int,
        val size: Int
    )

    fun optimizeIfNeeded(bytes: ByteArray): Pair<ByteArray, Boolean> {
        if (bytes.size < 32) return bytes to false
        val atoms = parseTopLevelAtoms(bytes) ?: return bytes to false
        val ftyp = atoms.firstOrNull { it.type == "ftyp" } ?: return bytes to false
        val moov = atoms.firstOrNull { it.type == "moov" } ?: return bytes to false
        val mdat = atoms.firstOrNull { it.type == "mdat" } ?: return bytes to false

        // Already fast-start if moov precedes mdat
        if (moov.offset < mdat.offset) return bytes to false

        val moovCopy = bytes.copyOfRange(moov.offset, moov.offset + moov.size)
        val delta = moov.size
        patchChunkOffsets(moovCopy, 8, moovCopy.size, delta)

        val out = ByteArray(bytes.size)
        var dst = 0
        val insertAfterFtypEnd = ftyp.offset + ftyp.size

        // 1. Copy ftyp (and anything before it)
        System.arraycopy(bytes, 0, out, dst, insertAfterFtypEnd)
        dst += insertAfterFtypEnd

        // 2. Place relocated moov right after ftyp
        System.arraycopy(moovCopy, 0, out, dst, moovCopy.size)
        dst += moovCopy.size

        // 3. Copy remaining atoms excluding original moov
        for (atom in atoms) {
            if (atom.offset < insertAfterFtypEnd || atom.type == "moov") continue
            System.arraycopy(bytes, atom.offset, out, dst, atom.size)
            dst += atom.size
        }
        return if (dst == bytes.size) out to true else bytes to false
    }

    private fun parseTopLevelAtoms(bytes: ByteArray): List<Atom>? {
        val list = mutableListOf<Atom>()
        val bb = ByteBuffer.wrap(bytes)
        var pos = 0
        while (pos + 8 <= bytes.size) {
            val size32 = bb.getInt(pos).toLong() and 0xFFFFFFFFL
            val type = String(bytes, pos + 4, 4, Charsets.US_ASCII)
            val atomSize = when {
                size32 == 0L -> bytes.size - pos
                size32 == 1L -> {
                    // 64-bit extended size; skip optimization for >2GB in-memory array path
                    if (pos + 16 > bytes.size) return null
                    val ext = bb.getLong(pos + 8)
                    if (ext > Int.MAX_VALUE) return null
                    ext.toInt()
                }
                else -> {
                    if (size32 > Int.MAX_VALUE) return null
                    size32.toInt()
                }
            }
            if (atomSize < 8 || pos + atomSize > bytes.size) return null
            list.add(Atom(type, pos, atomSize))
            pos += atomSize
        }
        return list.takeIf { it.isNotEmpty() }
    }

    private fun patchChunkOffsets(data: ByteArray, start: Int, end: Int, delta: Int) {
        val bb = ByteBuffer.wrap(data)
        var pos = start
        while (pos + 8 <= end) {
            val size = bb.getInt(pos)
            if (size < 8 || pos + size > end) return
            val type = String(data, pos + 4, 4, Charsets.US_ASCII)
            when (type) {
                "trak", "mdia", "minf", "stbl", "edts", "dinf" -> {
                    patchChunkOffsets(data, pos + 8, pos + size, delta)
                }
                "stco" -> {
                    if (pos + 16 <= end) {
                        val entryCount = bb.getInt(pos + 12)
                        var entryPos = pos + 16
                        repeat(entryCount) {
                            if (entryPos + 4 <= pos + size) {
                                val oldOff = bb.getInt(entryPos).toLong() and 0xFFFFFFFFL
                                bb.putInt(entryPos, (oldOff + delta).toInt())
                                entryPos += 4
                            }
                        }
                    }
                }
                "co64" -> {
                    if (pos + 16 <= end) {
                        val entryCount = bb.getInt(pos + 12)
                        var entryPos = pos + 16
                        repeat(entryCount) {
                            if (entryPos + 8 <= pos + size) {
                                val oldOff = bb.getLong(entryPos)
                                bb.putLong(entryPos, oldOff + delta.toLong())
                                entryPos += 8
                            }
                        }
                    }
                }
            }
            pos += size
        }
    }
}
