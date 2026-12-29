package com.zerotrace.vault.data.drive

import com.zerotrace.vault.data.container.EncvHeader

enum class StorageSourceType(val label: String) {
    LOCAL_VAULT("Local"),
    GOOGLE_DRIVE("Google Drive"),
    WEBDAV_S3("WebDAV / S3")
}

data class VaultItemDescriptor(
    val id: String,
    val source: StorageSourceType,
    val opaqueFileName: String,
    val encryptedSizeBytes: Long,
    val header: EncvHeader? = null,
    val absolutePath: String? = null,
    val hasKeyFooter: Boolean = false
)

/**
 * Unified storage abstraction enabling zero-trace chunk reading across Local Vault,
 * Google Drive REST v3, WebDAV/NAS, and S3/Backblaze B2 (Blueprint v4 Section 9C).
 */
interface StorageProvider {
    val sourceType: StorageSourceType
    fun isConfigured(): Boolean
    suspend fun listEncryptedFiles(): List<VaultItemDescriptor>
    fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray
    suspend fun deleteItem(itemId: String): Boolean
}
