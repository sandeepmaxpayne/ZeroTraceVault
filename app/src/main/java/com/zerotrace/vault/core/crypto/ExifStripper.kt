package com.zerotrace.vault.core.crypto

import java.io.ByteArrayOutputStream

/**
 * Lossless metadata stripper for JPEG images during zero-knowledge import (Blueprint Section 9B).
 * Removes EXIF/GPS (APP1), XMP/ICC/IPTC (APP2..APP15), and COM (0xFE) segments while preserving
 * JFIF (APP0) and compressed image scan data verbatim. Other formats pass through unchanged.
 */
object ExifStripper {

    fun stripIfJpeg(data: ByteArray, mimeType: String?): Pair<ByteArray, Boolean> {
        val isJpeg = (mimeType?.equals("image/jpeg", ignoreCase = true) == true) ||
            (data.size >= 4 && data[0] == 0xFF.toByte() && data[1] == 0xD8.toByte())
        if (!isJpeg || data.size < 4) return data to false
        if (data[0] != 0xFF.toByte() || data[1] != 0xD8.toByte()) return data to false

        val out = ByteArrayOutputStream(data.size)
        out.write(0xFF)
        out.write(0xD8)

        var pos = 2
        var strippedAny = false
        while (pos < data.size) {
            if (data[pos] != 0xFF.toByte()) {
                // Unexpected non-marker byte; abort and return original safely
                return data to false
            }
            while (pos < data.size && data[pos] == 0xFF.toByte()) {
                pos++
            }
            if (pos >= data.size) break
            val marker = data[pos].toInt() and 0xFF
            pos++

            // Start of Scan (0xDA) or End of Image (0xD9): copy rest verbatim
            if (marker == 0xDA || marker == 0xD9) {
                out.write(0xFF)
                out.write(marker)
                out.write(data, pos, data.size - pos)
                return if (strippedAny) out.toByteArray() to true else data to false
            }

            // Standalone markers without length field
            if (marker == 0x01 || marker in 0xD0..0xD7) {
                out.write(0xFF)
                out.write(marker)
                continue
            }

            if (pos + 2 > data.size) return data to false
            val segLen = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            if (segLen < 2 || pos + segLen > data.size) return data to false

            val shouldStrip = (marker in 0xE1..0xEF) || marker == 0xFE // APP1..APP15 & COM
            if (shouldStrip) {
                strippedAny = true
            } else {
                out.write(0xFF)
                out.write(marker)
                out.write(data, pos, segLen)
            }
            pos += segLen
        }
        return if (strippedAny) out.toByteArray() to true else data to false
    }
}
