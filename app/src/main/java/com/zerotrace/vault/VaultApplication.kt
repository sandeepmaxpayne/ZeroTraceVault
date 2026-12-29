package com.zerotrace.vault

import android.app.Application
import com.zerotrace.vault.billing.BillingManager
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.CloudVaultStore
import com.zerotrace.vault.data.drive.GoogleDriveAuthManager
import com.zerotrace.vault.ui.gallery.RamThumbnailLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class VaultApplication : Application() {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    lateinit var billingManager: BillingManager
        private set

    lateinit var cloudStore: CloudVaultStore
        private set

    lateinit var driveAuthManager: GoogleDriveAuthManager
        private set

    lateinit var cloudRepository: CloudVaultRepository
        private set

    override fun onCreate() {
        super.onCreate()
        billingManager = BillingManager(this)
        cloudStore = CloudVaultStore(this)
        driveAuthManager = GoogleDriveAuthManager(this, cloudStore)
        cloudRepository = CloudVaultRepository(this, cloudStore, driveAuthManager)
        // Clear RAM thumbnail cache automatically whenever VMK is wiped or locked
        VaultSessionManager.registerOnLockListener {
            RamThumbnailLoader.clearAll()
        }
        // Load encrypted cloud configuration & probe GPU engine asynchronously
        appScope.launch {
            cloudStore.load()
        }
        appScope.launch {
            AesGcmGpuEngine.initialize()
        }
    }

    override fun onTerminate() {
        billingManager.release()
        AesGcmGpuEngine.release()
        super.onTerminate()
    }
}
