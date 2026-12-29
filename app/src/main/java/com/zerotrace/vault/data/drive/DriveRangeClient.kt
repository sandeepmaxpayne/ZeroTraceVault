package com.zerotrace.vault.data.drive

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.Base64

data class RemoteUploadResult(
    val itemId: String,
    val remoteName: String,
    val folderPath: String,
    val uploadedBytes: Long
)

/**
 * Direct client-to-Google-Drive REST API v3 client using ONLY the non-sensitive
 * `https://www.googleapis.com/auth/drive.file` scope.
 *
 * Security & privacy properties:
 * - Zero relay servers and zero third-party HTTP bloat (TLS 1.3 via Android HttpsURLConnection).
 * - Creates and accesses ONLY the user-named vault folder and opaque `.encv` files created by this app.
 * - Uses resumable chunked uploads (`uploadType=resumable`, 2 MiB chunks) for reliable multi-GB uploads.
 * - Supports HTTP `Range` requests (`bytes=0-16459` headers, `256 KB` streaming chunks, `ECKEYF01` footers).
 */
class DriveRangeClient(
    private val accessTokenProvider: () -> String?,
    private val folderNameProvider: () -> String = { CloudPathHelper.DEFAULT_CLOUD_FOLDER },
    private val cachedFolderIdProvider: () -> String? = { null },
    private val onFolderIdResolved: suspend (String) -> Unit = {},
    private val onUnauthorized: suspend () -> Unit = {}
) : StorageProvider {

    override val sourceType: StorageSourceType = StorageSourceType.GOOGLE_DRIVE

    override fun isConfigured(): Boolean = !accessTokenProvider().isNullOrBlank()

    suspend fun ensureAppFolder(): String = withContext(Dispatchers.IO) {
        val token = requireToken()
        val desiredName = CloudPathHelper.sanitizeFolderName(folderNameProvider())
            .substringAfterLast('/')
            .ifBlank { CloudPathHelper.DEFAULT_CLOUD_FOLDER }

        val cachedId = cachedFolderIdProvider()
        if (!cachedId.isNullOrBlank() && verifyFolderActive(token, cachedId, desiredName)) {
            return@withContext cachedId
        }

        // 1. Search for existing app-created folder with exact name (scoped to drive.file)
        val escapedName = desiredName.replace("\\", "\\\\").replace("'", "\\'")
        val q = URLEncoder.encode(
            "mimeType = 'application/vnd.google-apps.folder' and name = '$escapedName' and trashed = false",
            "UTF-8"
        )
        val searchUrl = "https://www.googleapis.com/drive/v3/files?q=$q&fields=files(id,name)&pageSize=10"
        val searchConn = openJsonConn(searchUrl, "GET", token)
        try {
            val code = searchConn.responseCode
            if (code == HttpURLConnection.HTTP_UNAUTHORIZED) {
                onUnauthorized()
                error("Google Drive session expired. Reconnect in Settings.")
            }
            if (code in 200..299) {
                val body = searchConn.inputStream.bufferedReader().use { it.readText() }
                val files = JSONObject(body).optJSONArray("files")
                if (files != null && files.length() > 0) {
                    val existingId = files.getJSONObject(0).getString("id")
                    onFolderIdResolved(existingId)
                    return@withContext existingId
                }
            }
        } finally {
            searchConn.disconnect()
        }

        // 2. Create the dedicated app-owned folder
        val createMeta = JSONObject().apply {
            put("name", desiredName)
            put("mimeType", FOLDER_MIME)
        }.toString().toByteArray(Charsets.UTF_8)

        val createConn = openJsonConn("https://www.googleapis.com/drive/v3/files?fields=id,name", "POST", token).apply {
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setFixedLengthStreamingMode(createMeta.size)
        }
        try {
            createConn.outputStream.use { it.write(createMeta) }
            val code = createConn.responseCode
            if (code == HttpURLConnection.HTTP_UNAUTHORIZED) {
                onUnauthorized()
                error("Google Drive session expired. Reconnect in Settings.")
            }
            if (code !in 200..299) {
                val err = readErrorBody(createConn)
                error("Unable to create Drive folder \"$desiredName\" (HTTP $code): $err")
            }
            val body = createConn.inputStream.bufferedReader().use { it.readText() }
            val newId = JSONObject(body).getString("id")
            onFolderIdResolved(newId)
            newId
        } finally {
            createConn.disconnect()
        }
    }

    private fun verifyFolderActive(token: String, folderId: String, expectedName: String): Boolean {
        val conn = openJsonConn(
            "https://www.googleapis.com/drive/v3/files/$folderId?fields=id,name,trashed,mimeType",
            "GET",
            token
        )
        return try {
            if (conn.responseCode !in 200..299) return false
            val obj = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            !obj.optBoolean("trashed", false) &&
                obj.optString("mimeType") == FOLDER_MIME &&
                obj.optString("name") == expectedName
        } catch (_: Throwable) {
            false
        } finally {
            conn.disconnect()
        }
    }

    override suspend fun listEncryptedFiles(): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        val token = accessTokenProvider()?.takeIf { it.isNotBlank() } ?: return@withContext emptyList()
        val folderId = ensureAppFolder()
        val query = URLEncoder.encode(
            "'$folderId' in parents and name contains '.encv' and trashed = false",
            "UTF-8"
        )
        val endpoint = "https://www.googleapis.com/drive/v3/files?q=$query" +
            "&fields=files(id,name,size,modifiedTime)&orderBy=modifiedTime%20desc&pageSize=100"
        val conn = openJsonConn(endpoint, "GET", token)
        try {
            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_UNAUTHORIZED) {
                onUnauthorized()
                return@withContext emptyList()
            }
            if (code !in 200..299) return@withContext emptyList()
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
     * Uploads an encrypted `.encv` file straight into the app-created Google Drive folder using
     * Drive API v3 resumable chunked upload (2 MiB chunks, multiple of 256 KiB).
     */
    suspend fun uploadEncryptedFile(
        encryptedFile: File,
        opaqueFileName: String,
        onUploadedBytes: (uploaded: Long, total: Long) -> Unit = { _, _ -> }
    ): RemoteUploadResult = withContext(Dispatchers.IO) {
        val token = requireToken()
        val folderId = ensureAppFolder()
        val folderName = CloudPathHelper.sanitizeFolderName(folderNameProvider())
        val totalSize = encryptedFile.length()
        require(totalSize > 0L) { "Cannot upload empty encrypted container" }

        // Step 1: Initiate resumable upload session
        val metadata = JSONObject().apply {
            put("name", opaqueFileName)
            put("parents", JSONArray().put(folderId))
        }.toString().toByteArray(Charsets.UTF_8)

        val initConn = openJsonConn(
            "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,name,size",
            "POST",
            token
        ).apply {
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("X-Upload-Content-Type", "application/octet-stream")
            setRequestProperty("X-Upload-Content-Length", totalSize.toString())
            setFixedLengthStreamingMode(metadata.size)
        }
        val sessionUri = try {
            initConn.outputStream.use { it.write(metadata) }
            val code = initConn.responseCode
            if (code == HttpURLConnection.HTTP_UNAUTHORIZED) {
                onUnauthorized()
                error("Google Drive session expired. Reconnect in Settings.")
            }
            if (code !in 200..299) {
                error("Drive upload init failed (HTTP $code): ${readErrorBody(initConn)}")
            }
            initConn.getHeaderField("Location")
                ?: error("Drive did not return a resumable upload URL")
        } finally {
            initConn.disconnect()
        }

        // Step 2: Stream file in 2 MiB chunks (multiple of 256 KiB required by Drive resumable API)
        val buffer = ByteArray(RESUMABLE_CHUNK_BYTES)
        var offset = 0L
        var fileId = ""
        FileInputStream(encryptedFile).use { input ->
            while (offset < totalSize) {
                var filled = 0
                while (filled < buffer.size && offset + filled < totalSize) {
                    val n = input.read(buffer, filled, buffer.size - filled)
                    if (n <= 0) break
                    filled += n
                }
                if (filled <= 0) break
                val endInclusive = offset + filled - 1L
                val putConn = (URL(sessionUri).openConnection() as HttpURLConnection).apply {
                    requestMethod = "PUT"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/octet-stream")
                    setRequestProperty("Content-Range", "bytes $offset-$endInclusive/$totalSize")
                    setFixedLengthStreamingMode(filled)
                    connectTimeout = 15_000
                    readTimeout = 60_000
                }
                try {
                    putConn.outputStream.use { it.write(buffer, 0, filled) }
                    val code = putConn.responseCode
                    if (code == 308) {
                        // Resume Incomplete — chunk accepted
                        offset += filled
                        onUploadedBytes(offset, totalSize)
                    } else if (code in 200..299) {
                        val body = putConn.inputStream.bufferedReader().use { it.readText() }
                        fileId = runCatching { JSONObject(body).optString("id", "") }.getOrDefault("")
                        offset += filled
                        onUploadedBytes(offset, totalSize)
                        break
                    } else {
                        error("Drive resumable chunk failed (HTTP $code): ${readErrorBody(putConn)}")
                    }
                } finally {
                    putConn.disconnect()
                }
            }
        }
        RemoteUploadResult(
            itemId = fileId.ifBlank { opaqueFileName },
            remoteName = opaqueFileName,
            folderPath = folderName,
            uploadedBytes = totalSize
        )
    }

    /**
     * Fetches exact encrypted byte range directly from Google Drive using HTTP Range header.
     */
    override fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray {
        val token = requireToken()
        val endpoint = "https://www.googleapis.com/drive/v3/files/$itemId?alt=media"
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("Range", "bytes=$startByte-$endByteInclusive")
            connectTimeout = 10_000
            readTimeout = 25_000
        }
        try {
            val code = conn.responseCode
            if (code !in listOf(HttpURLConnection.HTTP_PARTIAL, HttpURLConnection.HTTP_OK)) {
                error("Drive HTTP Range error $code")
            }
            return readStreamBytes(conn, (endByteInclusive - startByte + 1L).toInt().coerceAtLeast(16))
        } finally {
            conn.disconnect()
        }
    }

    override suspend fun deleteItem(itemId: String): Boolean = withContext(Dispatchers.IO) {
        val token = accessTokenProvider()?.takeIf { it.isNotBlank() } ?: return@withContext false
        val conn = openJsonConn("https://www.googleapis.com/drive/v3/files/$itemId", "DELETE", token)
        try {
            conn.responseCode in 200..299
        } finally {
            conn.disconnect()
        }
    }

    suspend fun testConnection(): String = withContext(Dispatchers.IO) {
        val folderId = ensureAppFolder()
        val name = CloudPathHelper.sanitizeFolderName(folderNameProvider())
        "Connected! Folder \"$name\" ready (id: ${folderId.take(8)}…)."
    }

    private fun requireToken(): String =
        accessTokenProvider()?.takeIf { it.isNotBlank() }
            ?: error("Connect Google Drive in Settings first.")

    private fun openJsonConn(url: String, method: String, token: String): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            setRequestProperty("Authorization", "Bearer $token")
            connectTimeout = 12_000
            readTimeout = 20_000
        }

    companion object {
        private const val FOLDER_MIME = "application/vnd.google-apps.folder"
        private const val RESUMABLE_CHUNK_BYTES = 2 * 1024 * 1024 // 2 MiB (8 x 256 KiB)
    }
}

/**
 * Full HTTPS-only WebDAV & S3-compatible storage provider (Nextcloud, OwnCloud, Synology NAS,
 * AWS S3, Cloudflare R2, Backblaze B2, MinIO, Wasabi, DigitalOcean Spaces).
 *
 * - Strictly enforces `https://` (`usesCleartextTraffic="false"`).
 * - Creates user-named WebDAV folders via `MKCOL` and uses S3 object key prefixes (`<folder>/<opaque>.encv`).
 * - Signs S3 requests using pure-Kotlin [AwsSigV4Signer] (`UNSIGNED-PAYLOAD` streaming).
 * - Zero third-party SDK dependencies.
 */
class WebDavS3RangeProvider(
    private val configProvider: () -> CloudVaultConfig
) : StorageProvider {

    override val sourceType: StorageSourceType = StorageSourceType.WEBDAV_S3

    override fun isConfigured(): Boolean = configProvider().isRemoteConfigured

    override suspend fun listEncryptedFiles(): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        if (!cfg.isRemoteConfigured) return@withContext emptyList()
        when (cfg.remoteProtocol) {
            RemoteProtocol.WEBDAV -> listWebDav(cfg)
            RemoteProtocol.S3 -> listS3(cfg)
        }
    }

    suspend fun uploadEncryptedFile(
        encryptedFile: File,
        opaqueFileName: String,
        onUploadedBytes: (uploaded: Long, total: Long) -> Unit = { _, _ -> }
    ): RemoteUploadResult = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        require(cfg.isRemoteConfigured) { "Configure WebDAV / S3 HTTPS credentials in Settings first." }
        when (cfg.remoteProtocol) {
            RemoteProtocol.WEBDAV -> uploadWebDav(cfg, encryptedFile, opaqueFileName, onUploadedBytes)
            RemoteProtocol.S3 -> uploadS3(cfg, encryptedFile, opaqueFileName, onUploadedBytes)
        }
    }

    override fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray {
        val cfg = configProvider()
        require(cfg.isRemoteConfigured) { "WebDAV / S3 endpoint not configured." }
        return when (cfg.remoteProtocol) {
            RemoteProtocol.WEBDAV -> readWebDavRange(cfg, itemId, startByte, endByteInclusive)
            RemoteProtocol.S3 -> readS3Range(cfg, itemId, startByte, endByteInclusive)
        }
    }

    override suspend fun deleteItem(itemId: String): Boolean = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        if (!cfg.isRemoteConfigured) return@withContext false
        when (cfg.remoteProtocol) {
            RemoteProtocol.WEBDAV -> deleteWebDav(cfg, itemId)
            RemoteProtocol.S3 -> deleteS3(cfg, itemId)
        }
    }

    suspend fun testConnection(): String = withContext(Dispatchers.IO) {
        val cfg = configProvider()
        require(cfg.isRemoteConfigured) { "Enter a valid HTTPS endpoint and credentials first." }
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        when (cfg.remoteProtocol) {
            RemoteProtocol.WEBDAV -> {
                ensureWebDavFolder(cfg)
                val items = listWebDav(cfg)
                "WebDAV connected! Folder \"$folder/\" ready (${items.size} .encv file${if (items.size == 1) "" else "s"})."
            }
            RemoteProtocol.S3 -> {
                val items = listS3(cfg)
                "S3 connected! Prefix \"$folder/\" accessible (${items.size} .encv file${if (items.size == 1) "" else "s"})."
            }
        }
    }

    // ─── WebDAV ────────────────────────────────────────────────────────────────

    private fun webDavAuthHeader(cfg: CloudVaultConfig): String? = when {
        cfg.webdavBearerToken.isNotBlank() -> "Bearer ${cfg.webdavBearerToken.trim()}"
        cfg.webdavUsername.isNotBlank() || cfg.webdavPassword.isNotBlank() -> {
            val raw = "${cfg.webdavUsername}:${cfg.webdavPassword}".toByteArray(Charsets.UTF_8)
            "Basic ${Base64.getEncoder().encodeToString(raw)}"
        }
        else -> null
    }

    private fun ensureWebDavFolder(cfg: CloudVaultConfig) {
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val segments = folder.split('/').filter { it.isNotBlank() }
        var built = ""
        for (seg in segments) {
            built = if (built.isEmpty()) seg else "$built/$seg"
            val url = "$base/${CloudPathHelper.encodePathSegments(built)}/"
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "MKCOL"
                webDavAuthHeader(cfg)?.let { setRequestProperty("Authorization", it) }
                connectTimeout = 10_000
                readTimeout = 15_000
            }
            try {
                val code = conn.responseCode
                // 201 Created, 405 Method Not Allowed (already exists), 301/302 OK
                if (code !in listOf(200, 201, 204, 301, 302, 405)) {
                    error("WebDAV MKCOL failed for \"$built/\" (HTTP $code): ${readErrorBody(conn)}")
                }
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun listWebDav(cfg: CloudVaultConfig): List<VaultItemDescriptor> {
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val url = "$base/${CloudPathHelper.encodePathSegments(folder)}/"
        val propBody = """<?xml version="1.0" encoding="utf-8" ?><D:propfind xmlns:D="DAV:"><D:prop><D:getcontentlength/><D:resourcetype/></D:prop></D:propfind>"""
            .toByteArray(Charsets.UTF_8)
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "PROPFIND"
            doOutput = true
            setRequestProperty("Depth", "1")
            setRequestProperty("Content-Type", "application/xml; charset=utf-8")
            webDavAuthHeader(cfg)?.let { setRequestProperty("Authorization", it) }
            setFixedLengthStreamingMode(propBody.size)
            connectTimeout = 10_000
            readTimeout = 20_000
        }
        return try {
            conn.outputStream.use { it.write(propBody) }
            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_NOT_FOUND) {
                return emptyList()
            }
            if (code !in 200..299 && code != 207) {
                error("WebDAV PROPFIND error $code: ${readErrorBody(conn)}")
            }
            val xml = conn.inputStream.bufferedReader().use { it.readText() }
            CloudPathHelper.parseWebDavPropfindXml(xml)
        } finally {
            conn.disconnect()
        }
    }

    private fun uploadWebDav(
        cfg: CloudVaultConfig,
        encryptedFile: File,
        opaqueFileName: String,
        onUploadedBytes: (Long, Long) -> Unit
    ): RemoteUploadResult {
        ensureWebDavFolder(cfg)
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val remotePath = "$folder/$opaqueFileName"
        val url = "$base/${CloudPathHelper.encodePathSegments(remotePath)}"
        val total = encryptedFile.length()
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            setRequestProperty("Content-Type", "application/octet-stream")
            webDavAuthHeader(cfg)?.let { setRequestProperty("Authorization", it) }
            setFixedLengthStreamingMode(total)
            connectTimeout = 15_000
            readTimeout = 60_000
        }
        try {
            streamFileToConn(encryptedFile, conn, total, onUploadedBytes)
            val code = conn.responseCode
            if (code !in 200..299) {
                error("WebDAV PUT failed (HTTP $code): ${readErrorBody(conn)}")
            }
            return RemoteUploadResult(
                itemId = opaqueFileName,
                remoteName = opaqueFileName,
                folderPath = folder,
                uploadedBytes = total
            )
        } finally {
            conn.disconnect()
        }
    }

    private fun readWebDavRange(
        cfg: CloudVaultConfig,
        itemId: String,
        startByte: Long,
        endByteInclusive: Long
    ): ByteArray {
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val cleanName = itemId.substringAfterLast('/')
        val url = "$base/${CloudPathHelper.encodePathSegments("$folder/$cleanName")}"
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Range", "bytes=$startByte-$endByteInclusive")
            webDavAuthHeader(cfg)?.let { setRequestProperty("Authorization", it) }
            connectTimeout = 10_000
            readTimeout = 25_000
        }
        try {
            val code = conn.responseCode
            if (code !in listOf(HttpURLConnection.HTTP_PARTIAL, HttpURLConnection.HTTP_OK)) {
                error("WebDAV HTTP Range error $code")
            }
            return readStreamBytes(conn, (endByteInclusive - startByte + 1L).toInt().coerceAtLeast(16))
        } finally {
            conn.disconnect()
        }
    }

    private fun deleteWebDav(cfg: CloudVaultConfig, itemId: String): Boolean {
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val cleanName = itemId.substringAfterLast('/')
        val url = "$base/${CloudPathHelper.encodePathSegments("$folder/$cleanName")}"
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "DELETE"
            webDavAuthHeader(cfg)?.let { setRequestProperty("Authorization", it) }
            connectTimeout = 10_000
            readTimeout = 15_000
        }
        return try {
            conn.responseCode in listOf(200, 202, 204)
        } finally {
            conn.disconnect()
        }
    }

    // ─── S3-Compatible (Path-Style SigV4) ──────────────────────────────────────

    private data class S3Target(val url: String, val hostHeader: String, val canonicalPath: String)

    private fun buildS3Target(cfg: CloudVaultConfig, objectKey: String? = null): S3Target {
        val base = CloudPathHelper.normalizeHttpsEndpoint(cfg.remoteEndpointUrl)
        val uri = URI(base)
        val hostHeader = if (uri.port > 0 && uri.port != 443) "${uri.host}:${uri.port}" else uri.host
        val basePath = uri.rawPath.orEmpty().trimEnd('/')
        val bucket = cfg.s3Bucket.trim().trim('/')
        val keyPart = objectKey?.trimStart('/')?.takeIf { it.isNotBlank() }?.let { "/$it" }.orEmpty()
        val canonicalPath = if (basePath.endsWith("/$bucket")) {
            "$basePath$keyPart"
        } else {
            "$basePath/$bucket$keyPart"
        }
        val encodedPath = canonicalPath.trim('/').split('/').filter { it.isNotBlank() }
            .joinToString("/") { AwsSigV4Signer.rfc3986Encode(it) }
        val url = "https://$hostHeader/$encodedPath"
        return S3Target(url, hostHeader, canonicalPath)
    }

    private fun listS3(cfg: CloudVaultConfig): List<VaultItemDescriptor> {
        val prefix = "${CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)}/"
        val target = buildS3Target(cfg, objectKey = null)
        val query = mapOf("list-type" to "2", "prefix" to prefix)
        val signed = AwsSigV4Signer.signRequest(
            method = "GET",
            hostHeader = target.hostHeader,
            canonicalPath = target.canonicalPath,
            queryParams = query,
            region = cfg.s3Region,
            accessKey = cfg.s3AccessKey,
            secretKey = cfg.s3SecretKey
        )
        val qs = query.entries
            .sortedBy { it.key }
            .joinToString("&") { (k, v) -> "${AwsSigV4Signer.rfc3986Encode(k)}=${AwsSigV4Signer.rfc3986Encode(v)}" }
        val conn = (URL("${target.url}?$qs").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Host", target.hostHeader)
            setRequestProperty("x-amz-date", signed.amzDate)
            setRequestProperty("x-amz-content-sha256", signed.payloadHash)
            setRequestProperty("Authorization", signed.authorization)
            connectTimeout = 10_000
            readTimeout = 20_000
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                error("S3 ListObjectsV2 error $code: ${readErrorBody(conn)}")
            }
            val xml = conn.inputStream.bufferedReader().use { it.readText() }
            CloudPathHelper.parseS3ListObjectsXml(xml, prefix)
        } finally {
            conn.disconnect()
        }
    }

    private fun uploadS3(
        cfg: CloudVaultConfig,
        encryptedFile: File,
        opaqueFileName: String,
        onUploadedBytes: (Long, Long) -> Unit
    ): RemoteUploadResult {
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val key = "$folder/$opaqueFileName"
        val target = buildS3Target(cfg, objectKey = key)
        val total = encryptedFile.length()
        val signed = AwsSigV4Signer.signRequest(
            method = "PUT",
            hostHeader = target.hostHeader,
            canonicalPath = target.canonicalPath,
            region = cfg.s3Region,
            accessKey = cfg.s3AccessKey,
            secretKey = cfg.s3SecretKey,
            extraSignedHeaders = mapOf("content-type" to "application/octet-stream")
        )
        val conn = (URL(target.url).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            setRequestProperty("Host", target.hostHeader)
            setRequestProperty("Content-Type", "application/octet-stream")
            setRequestProperty("x-amz-date", signed.amzDate)
            setRequestProperty("x-amz-content-sha256", signed.payloadHash)
            setRequestProperty("Authorization", signed.authorization)
            setFixedLengthStreamingMode(total)
            connectTimeout = 15_000
            readTimeout = 60_000
        }
        try {
            streamFileToConn(encryptedFile, conn, total, onUploadedBytes)
            val code = conn.responseCode
            if (code !in 200..299) {
                error("S3 PUT failed (HTTP $code): ${readErrorBody(conn)}")
            }
            return RemoteUploadResult(
                itemId = key,
                remoteName = opaqueFileName,
                folderPath = folder,
                uploadedBytes = total
            )
        } finally {
            conn.disconnect()
        }
    }

    private fun readS3Range(
        cfg: CloudVaultConfig,
        itemId: String,
        startByte: Long,
        endByteInclusive: Long
    ): ByteArray {
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val key = if (itemId.contains('/')) itemId else "$folder/$itemId"
        val target = buildS3Target(cfg, objectKey = key)
        val signed = AwsSigV4Signer.signRequest(
            method = "GET",
            hostHeader = target.hostHeader,
            canonicalPath = target.canonicalPath,
            region = cfg.s3Region,
            accessKey = cfg.s3AccessKey,
            secretKey = cfg.s3SecretKey
        )
        val conn = (URL(target.url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Host", target.hostHeader)
            setRequestProperty("Range", "bytes=$startByte-$endByteInclusive")
            setRequestProperty("x-amz-date", signed.amzDate)
            setRequestProperty("x-amz-content-sha256", signed.payloadHash)
            setRequestProperty("Authorization", signed.authorization)
            connectTimeout = 10_000
            readTimeout = 25_000
        }
        try {
            val code = conn.responseCode
            if (code !in listOf(HttpURLConnection.HTTP_PARTIAL, HttpURLConnection.HTTP_OK)) {
                error("S3 HTTP Range error $code")
            }
            return readStreamBytes(conn, (endByteInclusive - startByte + 1L).toInt().coerceAtLeast(16))
        } finally {
            conn.disconnect()
        }
    }

    private fun deleteS3(cfg: CloudVaultConfig, itemId: String): Boolean {
        val folder = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        val key = if (itemId.contains('/')) itemId else "$folder/$itemId"
        val target = buildS3Target(cfg, objectKey = key)
        val signed = AwsSigV4Signer.signRequest(
            method = "DELETE",
            hostHeader = target.hostHeader,
            canonicalPath = target.canonicalPath,
            region = cfg.s3Region,
            accessKey = cfg.s3AccessKey,
            secretKey = cfg.s3SecretKey
        )
        val conn = (URL(target.url).openConnection() as HttpURLConnection).apply {
            requestMethod = "DELETE"
            setRequestProperty("Host", target.hostHeader)
            setRequestProperty("x-amz-date", signed.amzDate)
            setRequestProperty("x-amz-content-sha256", signed.payloadHash)
            setRequestProperty("Authorization", signed.authorization)
            connectTimeout = 10_000
            readTimeout = 15_000
        }
        return try {
            conn.responseCode in listOf(200, 204)
        } finally {
            conn.disconnect()
        }
    }
}

private fun streamFileToConn(
    file: File,
    conn: HttpURLConnection,
    total: Long,
    onUploadedBytes: (Long, Long) -> Unit
) {
    val buf = ByteArray(128 * 1024)
    var sent = 0L
    conn.outputStream.use { out ->
        FileInputStream(file).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                sent += n
                onUploadedBytes(sent, total)
            }
        }
        out.flush()
    }
}

private fun readStreamBytes(conn: HttpURLConnection, initialCapacity: Int): ByteArray =
    conn.inputStream.use { input ->
        val out = ByteArrayOutputStream(initialCapacity)
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        out.toByteArray()
    }

private fun readErrorBody(conn: HttpURLConnection): String =
    runCatching { conn.errorStream?.bufferedReader()?.use { it.readText() }?.take(200) }.getOrNull().orEmpty()
