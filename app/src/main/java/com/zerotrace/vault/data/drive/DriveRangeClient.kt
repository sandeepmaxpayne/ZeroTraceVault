package com.zerotrace.vault.data.drive

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Direct client-to-Google-Drive REST API v3 Range client (Blueprint v4 Section 6).
 * Uses TLS 1.3 via Android HttpsURLConnection (BoringSSL) with zero intermediate relay servers
 * and zero third-party HTTP library bloat.
 */
class DriveRangeClient(
    private val accessTokenProvider: () -> String?
) : StorageProvider {

    override val sourceType: StorageSourceType = StorageSourceType.GOOGLE_DRIVE

    override fun isConfigured(): Boolean = !accessTokenProvider().isNullOrBlank()

    override suspend fun listEncryptedFiles(): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        val token = accessTokenProvider()?.takeIf { it.isNotBlank() } ?: return@withContext emptyList()
        val query = URLEncoder.encode("name contains '.encv' and trashed = false", "UTF-8")
        val endpoint = "https://www.googleapis.com/drive/v3/files?q=$query&fields=files(id,name,size)&pageSize=100"
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Authorization", "Bearer $token")
            connectTimeout = 10_000
            readTimeout = 15_000
        }
        try {
            if (conn.responseCode !in 200..299) return@withContext emptyList()
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val filesArr = JSONObject(body).optJSONArray("files") ?: return@withContext emptyList()
            buildList {
                for (i in 0 until filesArr.length()) {
                    val f = filesArr.getJSONObject(i)
                    add(
                        VaultItemDescriptor(
                            id = f.getString("id"),
                            source = StorageSourceType.GOOGLE_DRIVE,
                            opaqueFileName = f.optString("name", "encrypted.encv"),
                            encryptedSizeBytes = f.optString("size", "0").toLongOrNull() ?: 0L
                        )
                    )
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Fetches exact encrypted byte range directly from Google Drive using HTTP Range header.
     * Step 1 gallery thumbnails fetch bytes=0-16459; video streaming fetches 262,160 B chunks.
     */
    override fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray {
        val token = accessTokenProvider()?.takeIf { it.isNotBlank() }
            ?: error("Connect Google Drive OAuth token in Settings first")
        val endpoint = "https://www.googleapis.com/drive/v3/files/$itemId?alt=media"
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("Range", "bytes=$startByte-$endByteInclusive")
            connectTimeout = 10_000
            readTimeout = 20_000
        }
        try {
            val code = conn.responseCode
            if (code !in listOf(HttpURLConnection.HTTP_PARTIAL, HttpURLConnection.HTTP_OK)) {
                error("Drive HTTP Range error $code")
            }
            return conn.inputStream.use { input ->
                val out = ByteArrayOutputStream((endByteInclusive - startByte + 1L).toInt().coerceAtLeast(16))
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } finally {
            conn.disconnect()
        }
    }

    override suspend fun deleteItem(itemId: String): Boolean = withContext(Dispatchers.IO) {
        val token = accessTokenProvider()?.takeIf { it.isNotBlank() } ?: return@withContext false
        val endpoint = "https://www.googleapis.com/drive/v3/files/$itemId"
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "DELETE"
            setRequestProperty("Authorization", "Bearer $token")
            connectTimeout = 10_000
            readTimeout = 10_000
        }
        try {
            conn.responseCode in 200..299
        } finally {
            conn.disconnect()
        }
    }
}

/**
 * WebDAV / S3-compatible HTTPS Range adapter stub ready for user endpoint configuration.
 * Enforces HTTPS-only connections (matches AndroidManifest usesCleartextTraffic=false).
 */
class WebDavS3RangeProvider(
    private val baseUrlProvider: () -> String?,
    private val bearerOrAuthHeaderProvider: () -> String?
) : StorageProvider {
    override val sourceType: StorageSourceType = StorageSourceType.WEBDAV_S3

    override fun isConfigured(): Boolean {
        val url = baseUrlProvider()?.trim().orEmpty()
        return url.startsWith("https://", ignoreCase = true)
    }

    override suspend fun listEncryptedFiles(): List<VaultItemDescriptor> = emptyList()

    override fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray {
        val base = baseUrlProvider()?.trimEnd('/') ?: error("WebDAV / S3 endpoint not configured")
        require(base.startsWith("https://", ignoreCase = true)) { "Only HTTPS endpoints are permitted" }
        val conn = (URL("$base/$itemId").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Range", "bytes=$startByte-$endByteInclusive")
            bearerOrAuthHeaderProvider()?.takeIf { it.isNotBlank() }?.let {
                setRequestProperty("Authorization", it)
            }
            connectTimeout = 10_000
            readTimeout = 20_000
        }
        try {
            if (conn.responseCode !in listOf(HttpURLConnection.HTTP_PARTIAL, HttpURLConnection.HTTP_OK)) {
                error("WebDAV/S3 HTTP Range error ${conn.responseCode}")
            }
            return conn.inputStream.use { it.readBytes() }
        } finally {
            conn.disconnect()
        }
    }

    override suspend fun deleteItem(itemId: String): Boolean = false
}
