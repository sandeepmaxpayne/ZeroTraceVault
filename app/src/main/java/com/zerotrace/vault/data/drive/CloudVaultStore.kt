package com.zerotrace.vault.data.drive

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import org.json.JSONObject
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private val Context.cloudConfigStore by preferencesDataStore(name = "zerotrace_cloud_config")

enum class RemoteProtocol(val label: String) {
    WEBDAV("WebDAV"),
    S3("S3-Compatible")
}

/**
 * Encrypted cloud storage settings (stored using Android Keystore AES-256-GCM + DataStore).
 * Zero plaintext passwords, bearer tokens, or S3 secret keys ever touch unencrypted disk.
 */
data class CloudVaultConfig(
    // Google Drive (`https://www.googleapis.com/auth/drive.file` scope — app-created folder only)
    val driveConnected: Boolean = false,
    val driveFolderName: String = CloudPathHelper.DEFAULT_CLOUD_FOLDER,
    val driveFolderId: String? = null,

    // WebDAV / S3-compatible HTTPS endpoint (user-owned server/bucket)
    val remoteProtocol: RemoteProtocol = RemoteProtocol.WEBDAV,
    val remoteEndpointUrl: String = "",
    val remoteFolderName: String = CloudPathHelper.DEFAULT_CLOUD_FOLDER,
    val webdavUsername: String = "",
    val webdavPassword: String = "",
    val webdavBearerToken: String = "",
    val s3Bucket: String = "",
    val s3Region: String = "us-east-1",
    val s3AccessKey: String = "",
    val s3SecretKey: String = ""
) {
    val isRemoteConfigured: Boolean
        get() {
            if (!remoteEndpointUrl.trim().startsWith("https://", ignoreCase = true)) return false
            return when (remoteProtocol) {
                RemoteProtocol.WEBDAV -> true
                RemoteProtocol.S3 -> s3Bucket.isNotBlank() && s3AccessKey.isNotBlank() && s3SecretKey.isNotBlank()
            }
        }
}

class CloudVaultStore(private val context: Context) {
    private val _config = MutableStateFlow(CloudVaultConfig())
    val config: StateFlow<CloudVaultConfig> = _config.asStateFlow()

    @Volatile
    private var loadedOnce = false

    private object Keys {
        val ENCRYPTED_CLOUD_JSON = stringPreferencesKey("enc_cloud_cfg_v1")
    }

    suspend fun load(): CloudVaultConfig {
        val encoded = runCatching {
            context.cloudConfigStore.data.first()[Keys.ENCRYPTED_CLOUD_JSON]
        }.getOrNull()
        val parsed = if (encoded != null) decryptConfig(encoded) ?: CloudVaultConfig() else CloudVaultConfig()
        _config.value = parsed
        loadedOnce = true
        return parsed
    }

    suspend fun getConfig(): CloudVaultConfig = if (loadedOnce) _config.value else load()

    suspend fun update(transform: (CloudVaultConfig) -> CloudVaultConfig): CloudVaultConfig {
        val next = transform(getConfig())
        save(next)
        return next
    }

    suspend fun save(cfg: CloudVaultConfig) {
        val json = JSONObject().apply {
            put("driveConnected", cfg.driveConnected)
            put("driveFolderName", CloudPathHelper.sanitizeFolderName(cfg.driveFolderName))
            if (!cfg.driveFolderId.isNullOrBlank()) put("driveFolderId", cfg.driveFolderId)

            put("remoteProtocol", cfg.remoteProtocol.name)
            put("remoteEndpointUrl", cfg.remoteEndpointUrl.trim().trimEnd('/'))
            put("remoteFolderName", CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName))
            put("webdavUsername", cfg.webdavUsername)
            put("webdavPassword", cfg.webdavPassword)
            put("webdavBearerToken", cfg.webdavBearerToken)
            put("s3Bucket", cfg.s3Bucket.trim())
            put("s3Region", cfg.s3Region.trim().ifBlank { "us-east-1" })
            put("s3AccessKey", cfg.s3AccessKey.trim())
            put("s3SecretKey", cfg.s3SecretKey)
        }
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain)
        val packed = ByteArray(1 + iv.size + ciphertext.size)
        packed[0] = iv.size.toByte()
        System.arraycopy(iv, 0, packed, 1, iv.size)
        System.arraycopy(ciphertext, 0, packed, 1 + iv.size, ciphertext.size)
        val encoded = Base64.getEncoder().encodeToString(packed)
        context.cloudConfigStore.edit { prefs ->
            prefs[Keys.ENCRYPTED_CLOUD_JSON] = encoded
        }
        _config.value = cfg.copy(
            driveFolderName = CloudPathHelper.sanitizeFolderName(cfg.driveFolderName),
            remoteFolderName = CloudPathHelper.sanitizeFolderName(cfg.remoteFolderName)
        )
        loadedOnce = true
    }

    suspend fun clearDrive() {
        update { it.copy(driveConnected = false, driveFolderId = null) }
    }

    suspend fun clearRemote() {
        update {
            it.copy(
                remoteEndpointUrl = "",
                webdavUsername = "",
                webdavPassword = "",
                webdavBearerToken = "",
                s3Bucket = "",
                s3AccessKey = "",
                s3SecretKey = ""
            )
        }
    }

    private fun decryptConfig(encoded: String): CloudVaultConfig? {
        return try {
            val packed = Base64.getDecoder().decode(encoded)
            if (packed.size < 14) return null
            val ivLen = packed[0].toInt() and 0xFF
            if (ivLen !in 12..16 || packed.size <= 1 + ivLen + 16) return null
            val iv = packed.copyOfRange(1, 1 + ivLen)
            val ct = packed.copyOfRange(1 + ivLen, packed.size)
            val secretKey = getKeyOrNull() ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val plain = cipher.doFinal(ct)
            val json = JSONObject(String(plain, Charsets.UTF_8))
            val proto = runCatching {
                RemoteProtocol.valueOf(json.optString("remoteProtocol", RemoteProtocol.WEBDAV.name))
            }.getOrDefault(RemoteProtocol.WEBDAV)
            CloudVaultConfig(
                driveConnected = json.optBoolean("driveConnected", false),
                driveFolderName = CloudPathHelper.sanitizeFolderName(
                    json.optString("driveFolderName", CloudPathHelper.DEFAULT_CLOUD_FOLDER)
                ),
                driveFolderId = json.optString("driveFolderId", "").takeIf { it.isNotBlank() },
                remoteProtocol = proto,
                remoteEndpointUrl = json.optString("remoteEndpointUrl", ""),
                remoteFolderName = CloudPathHelper.sanitizeFolderName(
                    json.optString("remoteFolderName", CloudPathHelper.DEFAULT_CLOUD_FOLDER)
                ),
                webdavUsername = json.optString("webdavUsername", ""),
                webdavPassword = json.optString("webdavPassword", ""),
                webdavBearerToken = json.optString("webdavBearerToken", ""),
                s3Bucket = json.optString("s3Bucket", ""),
                s3Region = json.optString("s3Region", "us-east-1"),
                s3AccessKey = json.optString("s3AccessKey", ""),
                s3SecretKey = json.optString("s3SecretKey", "")
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun getKeyOrNull(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        ks.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    private fun getOrCreateSecretKey(): SecretKey {
        getKeyOrNull()?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "ztv_cloud_cfg_aes256"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
