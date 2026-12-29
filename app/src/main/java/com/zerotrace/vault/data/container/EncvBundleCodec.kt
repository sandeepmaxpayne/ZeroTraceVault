package com.zerotrace.vault.data.container

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer

/**
 * Deterministic seekable folder bundle format stored inside the encrypted ENCV0002 payload stream.
 *
 * Plaintext stream layout:
 * [8 B magic "VBUN0001"][4 B manifestLen BE][manifestJson UTF-8][file0 bytes][file1 bytes]...
 *
 * Because every entry records its exact plaintext offset and byte length, extracting a single
 * file from a multi-GB encrypted folder only decrypts that file's overlapping 256 KB .encv chunks!
 */
object EncvBundleCodec {
    const val BUNDLE_MAGIC = "VBUN0001"
    val BUNDLE_MAGIC_BYTES: ByteArray = BUNDLE_MAGIC.toByteArray(Charsets.US_ASCII)
    const val PREAMBLE_SIZE = 12 // 8 B magic + 4 B manifest length

    data class BundleEntry(
        val relativePath: String,
        val mimeType: String,
        val plainOffset: Long,
        val sizeBytes: Long,
        val exifStripped: Boolean = false
    )

    data class BundleManifest(
        val folderName: String,
        val createdAtMs: Long,
        val entries: List<BundleEntry>,
        val totalStreamBytes: Long
    )

    /**
     * Precomputes exact plaintext offsets for every file so the bundle can be encrypted in a
     * single zero-temp-file streaming pass!
     */
    fun buildManifest(
        folderName: String,
        inputSpecs: List<Triple<String, String, Long>>, // (relativePath, mimeType, sizeBytes)
        createdAtMs: Long = System.currentTimeMillis()
    ): Pair<ByteArray, BundleManifest> {
        // First pass: estimate header length to stabilize exact payload offsets
        var headerLenEstimate = PREAMBLE_SIZE + 128
        var finalBytes = ByteArray(0)
        var finalEntries = emptyList<BundleEntry>()
        var totalSize = 0L

        repeat(4) {
            var cursor = headerLenEstimate.toLong()
            val entries = inputSpecs.map { (path, mime, size) ->
                BundleEntry(
                    relativePath = sanitizeRelativePath(path),
                    mimeType = mime.ifBlank { "application/octet-stream" },
                    plainOffset = cursor,
                    sizeBytes = size
                ).also { cursor += size }
            }
            val manifestJson = serializeJson(folderName, createdAtMs, entries)
            val neededLen = PREAMBLE_SIZE + manifestJson.size
            if (neededLen == headerLenEstimate) {
                finalBytes = packPreamble(manifestJson)
                finalEntries = entries
                totalSize = cursor
                return finalBytes to BundleManifest(folderName, createdAtMs, finalEntries, totalSize)
            }
            headerLenEstimate = neededLen
        }

        // Pad if oscillation ever occurred
        var cursor = headerLenEstimate.toLong()
        val entries = inputSpecs.map { (path, mime, size) ->
            BundleEntry(sanitizeRelativePath(path), mime.ifBlank { "application/octet-stream" }, cursor, size)
                .also { cursor += size }
        }
        val manifestJson = serializeJson(folderName, createdAtMs, entries)
        val paddedLen = maxOf(headerLenEstimate, PREAMBLE_SIZE + manifestJson.size)
        val padBytes = paddedLen - (PREAMBLE_SIZE + manifestJson.size)
        val jsonPadded = if (padBytes > 0) manifestJson + ByteArray(padBytes) { ' '.code.toByte() } else manifestJson
        return packPreamble(jsonPadded) to BundleManifest(folderName, createdAtMs, entries, cursor)
    }

    fun parseManifestFromBytes(preambleAndJson: ByteArray): BundleManifest {
        require(preambleAndJson.size >= PREAMBLE_SIZE) { "Bundle preamble truncated" }
        val magic = preambleAndJson.copyOfRange(0, 8)
        require(magic.contentEquals(BUNDLE_MAGIC_BYTES)) { "Invalid bundle magic" }
        val manifestLen = ByteBuffer.wrap(preambleAndJson, 8, 4).int
        require(manifestLen > 0 && PREAMBLE_SIZE + manifestLen <= preambleAndJson.size) {
            "Bundle manifest truncated ($manifestLen)"
        }
        val jsonStr = String(preambleAndJson, PREAMBLE_SIZE, manifestLen, Charsets.UTF_8).trim()
        val root = JSONObject(jsonStr)
        val arr = root.getJSONArray("entries")
        val entries = ArrayList<BundleEntry>(arr.length())
        var maxEnd = (PREAMBLE_SIZE + manifestLen).toLong()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val entry = BundleEntry(
                relativePath = o.getString("path"),
                mimeType = o.optString("mime", "application/octet-stream"),
                plainOffset = o.getLong("offset"),
                sizeBytes = o.getLong("size"),
                exifStripped = o.optBoolean("exif", false)
            )
            entries.add(entry)
            maxEnd = maxOf(maxEnd, entry.plainOffset + entry.sizeBytes)
        }
        return BundleManifest(
            folderName = root.optString("folder", "EncryptedFolder"),
            createdAtMs = root.optLong("ts", 0L),
            entries = entries,
            totalStreamBytes = maxEnd
        )
    }

    fun readManifestLength(preamble12: ByteArray): Int {
        require(preamble12.size >= PREAMBLE_SIZE)
        require(preamble12.copyOfRange(0, 8).contentEquals(BUNDLE_MAGIC_BYTES)) { "Invalid bundle magic" }
        return ByteBuffer.wrap(preamble12, 8, 4).int
    }

    fun sanitizeRelativePath(raw: String): String {
        val cleaned = raw.replace('\\', '/')
            .split('/')
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
        return cleaned.ifBlank { "file.bin" }
    }

    private fun packPreamble(jsonBytes: ByteArray): ByteArray {
        val out = ByteArray(PREAMBLE_SIZE + jsonBytes.size)
        val bb = ByteBuffer.wrap(out)
        bb.put(BUNDLE_MAGIC_BYTES)
        bb.putInt(jsonBytes.size)
        bb.put(jsonBytes)
        return out
    }

    private fun serializeJson(folderName: String, createdAtMs: Long, entries: List<BundleEntry>): ByteArray {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(JSONObject().apply {
                put("path", e.relativePath)
                put("mime", e.mimeType)
                put("offset", e.plainOffset)
                put("size", e.sizeBytes)
                if (e.exifStripped) put("exif", true)
            })
        }
        val root = JSONObject().apply {
            put("folder", folderName)
            put("ts", createdAtMs)
            put("entries", arr)
        }
        return root.toString().toByteArray(Charsets.UTF_8)
    }
}
