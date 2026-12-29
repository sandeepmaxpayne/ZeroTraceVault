package com.zerotrace.vault

import android.app.Application
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.ui.gallery.RamThumbnailLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class VaultApplication : Application() {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        // Clear RAM thumbnail cache automatically whenever VMK is wiped or locked
        VaultSessionManager.registerOnLockListener {
            RamThumbnailLoader.clearAll()
        }
        // Probe & self-test GPU compute engine (Vulkan -> GLES 3.1 -> CPU fallback) asynchronously
        appScope.launch {
            AesGcmGpuEngine.initialize()
        }
    }

    override fun onTerminate() {
        AesGcmGpuEngine.release()
        super.onTerminate()
    }
}
