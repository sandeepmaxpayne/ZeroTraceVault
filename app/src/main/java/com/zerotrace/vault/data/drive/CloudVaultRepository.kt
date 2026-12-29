package com.zerotrace.vault.data.drive

import android.content.Context
import com.zerotrace.vault.data.container.EncvFormat
import com.zerotrace.vault.data.container.EncvHeaderParser
import com.zerotrace.vault.data.container.EncvKeyFooter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.ByteBuffer

/**
 * Unified cloud repository bridging [CloudVaultStore], [GoogleDriveAuthManager],
 * [DriveRangeClient], and [WebDavS3RangeProvider].
 *
 * Ensures consistent remote header decryption, HTTP Range `ECKEYF01` key-footer checks,
 * and zero-trace encrypted uploads across Google Drive and WebDAV / S3-compatible storage.
 */
class CloudVaultRepository(
    context: Context,
    val cloudStore: CloudVaultStore,
    val driveAuth: GoogleDriveAuthManager
) {
    private val appContext = context.applicationContext

    fun createDriveClient(tokenOverride: String? = null): DriveRangeClient =
        DriveRangeClient(
            accessTokenProvider = { tokenOverride ?: driveAuth.peekCachedToken() },
            folderNameProvider = { cloudStore.config.value.driveFolderName },
            cachedFolderIdProvider = { cloudStore.config.value.driveFolderId },
            onFolderIdResolved = { id -> cloudStore.update { it.copy(driveFolderId = id) } },
            onUnauthorized = { driveAuth.clearInvalidToken() }
        )

    fun createWebDavS3Client(): WebDavS3RangeProvider =
        WebDavS3RangeProvider(configProvider = { cloudStore.config.value })

    suspend fun getConfiguredProvider(source: StorageSourceType): StorageProvider? {
        cloudStore.getConfig()
        return when (source) {
            StorageSourceType.LOCAL_VAULT -> null
            StorageSourceType.GOOGLE_DRIVE -> {
                val tok = driveAuth.getValidAccessTokenOrNull() ?: return null
                createDriveClient(tok)
            }
            StorageSourceType.WEBDAV_S3 -> {
                val client = createWebDavS3Client()
                if (client.isConfigured()) client else null
            }
        }
    }

    suspend fun listDecryptedRemoteItems(
        source: StorageSourceType,
        vmk32: ByteArray
    ): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        val provider = getConfiguredProvider(source) ?: return@withContext emptyList()
        val rawItems = provider.listEncryptedFiles()
        rawItems.map { item ->
            val parsedHeader = if (item.encryptedSizeBytes >= EncvFormat.HEADER_SIZE.toLong()) {
                runCatching {
                    val hdr = provider.readByteRange(item.id, 0L, (EncvFormat.HEADER_SIZE - 1).toLong())
                    EncvHeaderParser.parseHeader(hdr, vmk32)
                }.getOrNull()
            } else null

            val hasFooter = if (parsedHeader == null && item.encryptedSizeBytes >= EncvKeyFooter.TRAILER_SIZE.toLong()) {
                hasRemoteKeyFooter(provider, item)
            } else false

            item.copy(header = parsedHeader, hasKeyFooter = hasFooter)
        }
    }

    fun hasRemoteKeyFooter(provider: StorageProvider, item: VaultItemDescriptor): Boolean {
        if (item.encryptedSizeBytes < EncvKeyFooter.TRAILER_SIZE.toLong()) return false
        return runCatching {
            val start = item.encryptedSizeBytes - EncvKeyFooter.TRAILER_SIZE.toLong()
            val end = item.encryptedSizeBytes - 1L
            val trailer = provider.readByteRange(item.id, start, end)
            if (trailer.size < EncvKeyFooter.TRAILER_SIZE) return@runCatching false
            val magic = trailer.copyOfRange(4, 12)
            if (!magic.contentEquals(EncvKeyFooter.FOOTER_MAGIC_BYTES)) return@runCatching false
            val jsonLen = ByteBuffer.wrap(trailer, 0, 4).int
            jsonLen in 2..EncvKeyFooter.MAX_FOOTER_JSON_BYTES &&
                item.encryptedSizeBytes >= (jsonLen + EncvKeyFooter.TRAILER_SIZE).toLong()
        }.getOrDefault(false)
    }

    fun readRemoteFooterJson(provider: StorageProvider, item: VaultItemDescriptor): ByteArray? {
        if (item.encryptedSizeBytes < EncvKeyFooter.TRAILER_SIZE.toLong()) return null
        return runCatching {
            val trailerStart = item.encryptedSizeBytes - EncvKeyFooter.TRAILER_SIZE.toLong()
            val trailer = provider.readByteRange(item.id, trailerStart, item.encryptedSizeBytes - 1L)
            if (trailer.size < EncvKeyFooter.TRAILER_SIZE) return@runCatching null
            val magic = trailer.copyOfRange(4, 12)
            if (!magic.contentEquals(EncvKeyFooter.FOOTER_MAGIC_BYTES)) return@runCatching null
            val jsonLen = ByteBuffer.wrap(trailer, 0, 4).int
            if (jsonLen !in 2..EncvKeyFooter.MAX_FOOTER_JSON_BYTES) return@runCatching null
            val jsonStart = trailerStart - jsonLen.toLong()
            if (jsonStart < 0L) return@runCatching null
            provider.readByteRange(item.id, jsonStart, trailerStart - 1L)
        }.getOrNull()
    }

    suspend fun uploadEncryptedFile(
        source: StorageSourceType,
        encryptedTempFile: File,
        opaqueFileName: String,
        onProgress: (uploaded: Long, total: Long) -> Unit = { _, _ -> }
    ): RemoteUploadResult {
        cloudStore.getConfig()
        return when (source) {
            StorageSourceType.GOOGLE_DRIVE -> {
                val tok = driveAuth.getValidAccessTokenOrNull()
                    ?: error("Connect Google Drive in Settings first.")
                createDriveClient(tok).uploadEncryptedFile(encryptedTempFile, opaqueFileName, onProgress)
            }
            StorageSourceType.WEBDAV_S3 -> {
                createWebDavS3Client().uploadEncryptedFile(encryptedTempFile, opaqueFileName, onProgress)
            }
            StorageSourceType.LOCAL_VAULT -> error("Use LocalVaultStorageProvider for local storage.")
        }
    }

    /**
     * Allocates a private cache temp file holding ONLY AES-256-GCM ciphertext while uploading.
     * Caller MUST delete this file in a `finally {}` block so zero local copy persists.
     */
    fun allocateTempCiphertextFile(): File {
        val dir = File(appContext.cacheDir, "cloud_upload_tmp").apply { mkdirs() }
        return File(dir, CloudPathHelper.generateOpaqueEncvName())
    }
}
