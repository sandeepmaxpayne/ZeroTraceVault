package com.zerotrace.vault.data.worker

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.zerotrace.vault.R
import com.zerotrace.vault.VaultApplication
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.container.ContainerMode
import com.zerotrace.vault.data.container.EncvChunkEncryptor
import com.zerotrace.vault.data.container.EncvKeyFooter
import com.zerotrace.vault.data.container.EncryptionOptions
import com.zerotrace.vault.data.drive.CloudPathHelper
import com.zerotrace.vault.data.drive.LocalVaultStorageProvider
import com.zerotrace.vault.data.drive.StorageSourceType
import java.io.FileOutputStream

/**
 * WorkManager worker for reliable background chunk encryption AND optional direct encrypted upload
 * to Google Drive (`drive.file`) or WebDAV / S3-compatible HTTPS storage.
 *
 * When shipping to cloud storage:
 * - Writes ONLY AES-256-GCM ciphertext (+ `ECKEYF01` key footer) to a private cache temp file.
 * - Uploads straight to the user's cloud vault folder.
 * - Immediately deletes the temp ciphertext file in `finally {}` so 0 permanent local copy remains.
 */
class EncryptionWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val urisRaw = inputData.getStringArray(KEY_URIS) ?: return Result.failure()
        val modeName = inputData.getString(KEY_MODE) ?: ContainerMode.SINGLE_FILE.wireName
        val folderName = inputData.getString(KEY_FOLDER_NAME) ?: "Vault_Folder"
        val stripExif = inputData.getBoolean(KEY_STRIP_EXIF, true)
        val fastStart = inputData.getBoolean(KEY_FAST_START, true)
        val embedThumbs = inputData.getBoolean(KEY_EMBED_THUMBS, true)
        val ioBufferBytes = inputData.getInt(KEY_IO_BUFFER_BYTES, 2 * 1024 * 1024)
        val targetName = inputData.getString(KEY_OUTPUT_TARGET) ?: StorageSourceType.LOCAL_VAULT.name
        val outputSource = runCatching { StorageSourceType.valueOf(targetName) }
            .getOrDefault(StorageSourceType.LOCAL_VAULT)

        val vmk = VaultSessionManager.borrowVmkCopy()
            ?: return Result.failure(workDataOf(KEY_ERROR to "Vault is locked"))
        val isDecoy = VaultSessionManager.isDecoyMode.value
        val storage = LocalVaultStorageProvider(applicationContext, isDecoy)
        val cloudRepo = (applicationContext as? VaultApplication)?.cloudRepository
        val keyManager = VaultKeyManager(applicationContext)
        val isCloudTarget = outputSource != StorageSourceType.LOCAL_VAULT
        val mode = ContainerMode.fromWire(modeName)
        val options = EncryptionOptions(
            mode = mode,
            folderName = folderName,
            stripExif = stripExif,
            fastStartMp4 = fastStart,
            embedThumbnails = embedThumbs,
            ioBufferSizeBytes = ioBufferBytes
        )

        ensureChannel()
        val initialLabel = if (isCloudTarget) {
            "Preparing encrypted upload to ${outputSource.label}…"
        } else {
            "Preparing encryption…"
        }
        setForeground(createForegroundInfo(0, initialLabel))

        return try {
            if (isCloudTarget && cloudRepo == null) {
                error("Cloud repository unavailable")
            }
            val portableKeyJson = if (isCloudTarget && !isDecoy) keyManager.exportPortableKeyJson() else null
            val sources = urisRaw.map { EncvChunkEncryptor.querySourceFile(applicationContext, Uri.parse(it)) }
            if (mode == ContainerMode.BUNDLE_FOLDER) {
                if (isCloudTarget && cloudRepo != null) {
                    val tempFile = cloudRepo.allocateTempCiphertextFile()
                    try {
                        FileOutputStream(tempFile).use { out ->
                            EncvChunkEncryptor.encryptFolderBundle(applicationContext, sources, out, vmk, options) { p ->
                                val pct = if (p.totalBytes > 0) ((p.bytesProcessed * 70) / p.totalBytes).toInt() else 0
                                setProgressAsync(workDataOf(KEY_PROGRESS to pct, KEY_ITEM_NAME to p.currentItemName))
                            }
                            if (portableKeyJson != null) {
                                EncvKeyFooter.writeFooter(out, portableKeyJson)
                                out.flush()
                            }
                        }
                        setForeground(createForegroundInfo(72, "Uploading bundle to ${outputSource.label}…"))
                        cloudRepo.uploadEncryptedFile(
                            outputSource, tempFile, CloudPathHelper.generateOpaqueEncvName()
                        ) { up, total ->
                            val pct = 70 + if (total > 0) ((up * 30) / total).toInt() else 30
                            setProgressAsync(workDataOf(KEY_PROGRESS to pct, KEY_ITEM_NAME to folderName))
                        }
                    } finally {
                        tempFile.delete()
                    }
                } else {
                    val outFile = storage.allocateNewContainerFile()
                    storage.openContainerOutputStream(outFile).use { out ->
                        EncvChunkEncryptor.encryptFolderBundle(applicationContext, sources, out, vmk, options) { p ->
                            val pct = if (p.totalBytes > 0) ((p.bytesProcessed * 100) / p.totalBytes).toInt() else 0
                            setProgressAsync(workDataOf(KEY_PROGRESS to pct, KEY_ITEM_NAME to p.currentItemName))
                        }
                    }
                }
            } else {
                sources.forEachIndexed { idx, src ->
                    if (isCloudTarget && cloudRepo != null) {
                        val tempFile = cloudRepo.allocateTempCiphertextFile()
                        try {
                            FileOutputStream(tempFile).use { out ->
                                EncvChunkEncryptor.encryptSingleFile(
                                    applicationContext, src, out, vmk, options, idx, sources.size
                                ) { p ->
                                    val sub = if (p.totalBytes > 0) (p.bytesProcessed * 70.0 / p.totalBytes) else 70.0
                                    val overall = (((idx * 100.0) + sub) / sources.size).toInt()
                                    setProgressAsync(workDataOf(KEY_PROGRESS to overall, KEY_ITEM_NAME to p.currentItemName))
                                }
                                if (portableKeyJson != null) {
                                    EncvKeyFooter.writeFooter(out, portableKeyJson)
                                    out.flush()
                                }
                            }
                            val basePct = ((idx * 100.0) / sources.size).toInt()
                            setForeground(createForegroundInfo(basePct.coerceIn(1, 99), "Uploading ${idx + 1}/${sources.size} to ${outputSource.label}…"))
                            cloudRepo.uploadEncryptedFile(
                                outputSource, tempFile, CloudPathHelper.generateOpaqueEncvName()
                            ) { up, total ->
                                val sub = 70.0 + if (total > 0) (up * 30.0 / total) else 30.0
                                val overall = (((idx * 100.0) + sub) / sources.size).toInt()
                                setProgressAsync(workDataOf(KEY_PROGRESS to overall, KEY_ITEM_NAME to src.displayName))
                            }
                        } finally {
                            tempFile.delete()
                        }
                    } else {
                        val outFile = storage.allocateNewContainerFile()
                        storage.openContainerOutputStream(outFile).use { out ->
                            EncvChunkEncryptor.encryptSingleFile(
                                applicationContext, src, out, vmk, options, idx, sources.size
                            ) { p ->
                                val overall = (((idx * 100.0) + if (p.totalBytes > 0) (p.bytesProcessed * 100.0 / p.totalBytes) else 100.0) / sources.size).toInt()
                                setProgressAsync(workDataOf(KEY_PROGRESS to overall, KEY_ITEM_NAME to p.currentItemName))
                            }
                        }
                    }
                }
            }
            Result.success(workDataOf(KEY_PROGRESS to 100))
        } catch (t: Throwable) {
            Result.failure(workDataOf(KEY_ERROR to (t.message ?: "Encryption failed")))
        } finally {
            RamZeroizer.zero(vmk)
        }
    }

    private fun ensureChannel() {
        val nm = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    applicationContext.getString(R.string.encrypt_notification_channel),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = applicationContext.getString(R.string.encrypt_notification_desc)
                }
            )
        }
    }

    private fun createForegroundInfo(progress: Int, statusText: String): ForegroundInfo {
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Zero-Trace Vault Encryption")
            .setContentText(statusText)
            .setProgress(100, progress, progress == 0)
            .setOngoing(true)
            .build()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ForegroundInfo(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            ForegroundInfo(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val CHANNEL_ID = "zerotrace_encrypt_jobs"
        const val NOTIFICATION_ID = 4201
        const val KEY_URIS = "uris"
        const val KEY_MODE = "mode"
        const val KEY_FOLDER_NAME = "folder_name"
        const val KEY_STRIP_EXIF = "strip_exif"
        const val KEY_FAST_START = "fast_start"
        const val KEY_EMBED_THUMBS = "embed_thumbs"
        const val KEY_IO_BUFFER_BYTES = "io_buffer_bytes"
        const val KEY_OUTPUT_TARGET = "output_target"
        const val KEY_PROGRESS = "progress"
        const val KEY_ITEM_NAME = "item_name"
        const val KEY_ERROR = "error"
    }
}
