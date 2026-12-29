package com.zerotrace.vault.data.drive

import android.content.Context
import com.zerotrace.vault.data.container.EncvFormat
import com.zerotrace.vault.data.container.EncvHeaderParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.UUID

/**
 * App-private encrypted local vault storage (zero external storage permissions needed).
 * Maintains isolated directories for Primary and Decoy vaults for plausible deniability.
 */
class LocalVaultStorageProvider(
    private val context: Context,
    private val isDecoy: Boolean
) : StorageProvider {

    override val sourceType: StorageSourceType = StorageSourceType.LOCAL_VAULT

    val vaultDir: File = File(
        context.filesDir,
        if (isDecoy) "decoy_vault_store" else "primary_vault_store"
    ).apply { mkdirs() }

    override fun isConfigured(): Boolean = true

    /**
     * Generates an opaque random filename so even local filesystem inspection hides original names.
     */
    fun allocateNewContainerFile(): File {
        val opaque = "${UUID.randomUUID().toString().replace("-", "")}${EncvFormat.FILE_EXTENSION}"
        return File(vaultDir, opaque)
    }

    fun openContainerOutputStream(file: File): FileOutputStream = FileOutputStream(file)

    override suspend fun listEncryptedFiles(): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        val files = vaultDir.listFiles { f -> f.isFile && f.name.endsWith(EncvFormat.FILE_EXTENSION) }
            ?: emptyArray()
        files.sortedByDescending { it.lastModified() }.map { f ->
            VaultItemDescriptor(
                id = f.name,
                source = StorageSourceType.LOCAL_VAULT,
                opaqueFileName = f.name,
                encryptedSizeBytes = f.length(),
                absolutePath = f.absolutePath
            )
        }
    }

    suspend fun listDecryptedHeaders(vmk32: ByteArray): List<VaultItemDescriptor> = withContext(Dispatchers.IO) {
        listEncryptedFiles().map { item ->
            val file = resolveSafeFile(item.id)
            val hasFooter = com.zerotrace.vault.data.container.EncvKeyFooter.hasFooter(file)
            val parsed = runCatching {
                val hdrBytes = readByteRange(item.id, 0L, (EncvFormat.HEADER_SIZE - 1).toLong())
                EncvHeaderParser.parseHeader(hdrBytes, vmk32)
            }.getOrNull()
            item.copy(header = parsed, hasKeyFooter = hasFooter)
        }
    }

    override fun readByteRange(itemId: String, startByte: Long, endByteInclusive: Long): ByteArray {
        val file = resolveSafeFile(itemId)
        require(file.exists()) { "Container not found: $itemId" }
        RandomAccessFile(file, "r").use { raf ->
            val fileLen = raf.length()
            if (startByte >= fileLen) return ByteArray(0)
            val clampedEnd = endByteInclusive.coerceAtMost(fileLen - 1L)
            val length = (clampedEnd - startByte + 1L).toInt().coerceAtLeast(0)
            val buf = ByteArray(length)
            raf.seek(startByte)
            raf.readFully(buf)
            return buf
        }
    }

    override suspend fun deleteItem(itemId: String): Boolean = withContext(Dispatchers.IO) {
        resolveSafeFile(itemId).delete()
    }

    fun getFile(itemId: String): File = resolveSafeFile(itemId)

    private fun resolveSafeFile(itemId: String): File {
        val clean = File(itemId).name
        val candidate = File(vaultDir, clean).canonicalFile
        require(candidate.parentFile == vaultDir.canonicalFile) { "Invalid vault item path" }
        return candidate
    }
}
