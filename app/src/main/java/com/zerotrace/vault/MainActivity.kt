package com.zerotrace.vault

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import com.zerotrace.vault.billing.BillingManager
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.StorageSourceType
import com.zerotrace.vault.data.drive.VaultItemDescriptor
import com.zerotrace.vault.data.prefs.VaultPreferences
import com.zerotrace.vault.data.prefs.VaultSettings
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.formatBytes
import com.zerotrace.vault.ui.encrypt.CompactEncryptScreen
import com.zerotrace.vault.ui.gallery.EncryptedCloudGalleryScreen
import com.zerotrace.vault.ui.paywall.ProPaywallScreen
import com.zerotrace.vault.ui.player.ZeroTracePlayerScreen
import com.zerotrace.vault.ui.settings.VaultSettingsDialog
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import com.zerotrace.vault.ui.theme.ZeroTraceVaultTheme
import com.zerotrace.vault.ui.unlock.CalculatorDisguiseScreen
import com.zerotrace.vault.ui.unlock.VaultUnlockScreen
import com.zerotrace.vault.ui.viewer.ZeroTraceDocumentViewerScreen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext

/**
 * Single ComponentActivity host (no FragmentActivity needed with androidx.biometric:biometric-compose:1.4.0).
 * Enforces edge-to-edge layout (API 36), FLAG_SECURE screenshot blocking, and auto-lock RAM wiping.
 */
class MainActivity : ComponentActivity() {
    private lateinit var preferences: VaultPreferences
    private lateinit var keyManager: VaultKeyManager
    private lateinit var billingManager: BillingManager
    private lateinit var cloudRepository: CloudVaultRepository
    private var autoLockSeconds: Int = 60

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()

        val vaultApp = application as VaultApplication
        preferences = VaultPreferences(applicationContext)
        keyManager = VaultKeyManager(applicationContext)
        billingManager = vaultApp.billingManager
        cloudRepository = vaultApp.cloudRepository

        val initialSettings = runBlocking { preferences.settingsFlow.first() }
        autoLockSeconds = initialSettings.autoLockTimeoutSeconds

        setContent {
            val settings by preferences.settingsFlow.collectAsState(initial = initialSettings)
            LaunchedEffect(settings.autoLockTimeoutSeconds) {
                autoLockSeconds = settings.autoLockTimeoutSeconds
            }
            LaunchedEffect(settings.computePreference) {
                withContext(Dispatchers.Default) {
                    AesGcmGpuEngine.initialize(settings.computePreference)
                }
            }

            ZeroTraceVaultTheme(darkTheme = settings.darkMode) {
                ZeroTraceVaultRoot(
                    settings = settings,
                    prefs = preferences,
                    keyManager = keyManager,
                    billingManager = billingManager,
                    cloudRepository = cloudRepository
                )
            }
        }
    }

    override fun onStop() {
        super.onStop()
        VaultSessionManager.onAppBackgrounded()
    }

    override fun onStart() {
        super.onStart()
        VaultSessionManager.onAppForegrounded(autoLockSeconds)
        if (::billingManager.isInitialized) {
            billingManager.startConnectionAndRefresh()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ZeroTraceVaultRoot(
    settings: VaultSettings,
    prefs: VaultPreferences,
    keyManager: VaultKeyManager,
    billingManager: BillingManager,
    cloudRepository: CloudVaultRepository
) {
    val scope = rememberCoroutineScope()
    val isUnlocked by VaultSessionManager.isUnlocked.collectAsState()
    val isDecoy by VaultSessionManager.isDecoyMode.collectAsState()
    val privacyBlur by VaultSessionManager.privacyBlurEnabled.collectAsState()
    val ramBytes by VaultSessionManager.ramBufferBytes.collectAsState()
    val subState by billingManager.state.collectAsState()
    val isPro = subState.isPro

    var calcRevealed by remember(settings.calculatorDisguiseEnabled) {
        mutableStateOf(!settings.calculatorDisguiseEnabled)
    }
    var activeTab by remember { mutableIntStateOf(0) } // 0 = Encrypt (compact Light default), 1 = Vault Gallery
    var selectedVaultSource by remember { mutableStateOf(StorageSourceType.LOCAL_VAULT) }
    var galleryRefresh by remember { mutableIntStateOf(0) }
    var playingItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }
    var previewingItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }
    var showSettings by remember { mutableStateOf(false) }
    var showPaywall by remember { mutableStateOf(false) }
    var paywallReason by remember { mutableStateOf<String?>(null) }

    val openPaywall: (String?) -> Unit = { reason ->
        paywallReason = reason
        showPaywall = true
    }

    if (showPaywall) {
        BackHandler { showPaywall = false }
        ProPaywallScreen(
            billingManager = billingManager,
            triggerReason = paywallReason,
            onDismiss = { showPaywall = false }
        )
        return
    }

    if (!isUnlocked) {
        if (!calcRevealed && settings.calculatorDisguiseEnabled) {
            CalculatorDisguiseScreen(
                secretFormula = settings.calculatorSecretFormula,
                onRevealVault = { calcRevealed = true }
            )
        } else {
            VaultUnlockScreen(
                keyManager = keyManager,
                darkMode = settings.darkMode,
                isPro = isPro,
                onRequestProUpgrade = openPaywall,
                onToggleTheme = { scope.launch { prefs.setDarkMode(!settings.darkMode) } },
                onUnlocked = { activeTab = 0 }
            )
        }
        return
    }

    playingItem?.let { media ->
        BackHandler { playingItem = null }
        ZeroTracePlayerScreen(
            item = media,
            cloudRepository = cloudRepository,
            panicSensorsEnabled = settings.panicSensorsEnabled,
            isPro = isPro,
            onRequestProUpgrade = openPaywall,
            onClose = { playingItem = null },
            onPanicLock = {
                playingItem = null
                VaultSessionManager.panicLock()
                if (settings.calculatorDisguiseEnabled) calcRevealed = false
            }
        )
        return
    }

    previewingItem?.let { doc ->
        BackHandler { previewingItem = null }
        ZeroTraceDocumentViewerScreen(
            item = doc,
            cloudRepository = cloudRepository,
            onClose = { previewingItem = null },
            onPanicLock = {
                previewingItem = null
                VaultSessionManager.panicLock()
                if (settings.calculatorDisguiseEnabled) calcRevealed = false
            }
        )
        return
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                modifier = Modifier.statusBarsPadding(),
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                ),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = if (isDecoy) "Vault (Guest)" else "Zero-Trace",
                            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                            maxLines = 1
                        )
                        Spacer(Modifier.width(8.dp))
                        StatusPill(
                            label = "${formatBytes(ramBytes)} RAM",
                            accentColor = MaterialTheme.colorScheme.secondary,
                            showDot = true
                        )
                    }
                },
                actions = {
                    StatusPill(
                        label = if (isPro) "PRO" else "Upgrade",
                        accentColor = if (isPro) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                        showDot = isPro,
                        modifier = Modifier
                            .padding(end = 2.dp)
                            .clickable { openPaywall(null) }
                    )
                    IconButton(
                        onClick = { VaultSessionManager.togglePrivacyBlur() },
                        modifier = Modifier.size(34.dp)
                    ) {
                        Icon(
                            imageVector = if (privacyBlur) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = "Privacy blur",
                            tint = if (privacyBlur) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    IconButton(
                        onClick = { scope.launch { prefs.setDarkMode(!settings.darkMode) } },
                        modifier = Modifier.size(34.dp)
                    ) {
                        Icon(
                            imageVector = if (settings.darkMode) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = "Toggle Light or Dark mode",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    IconButton(
                        onClick = { showSettings = true },
                        modifier = Modifier.size(34.dp)
                    ) {
                        Icon(
                            Icons.Rounded.Settings,
                            contentDescription = "Settings",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    IconButton(
                        onClick = {
                            VaultSessionManager.panicLock()
                            if (settings.calculatorDisguiseEnabled) calcRevealed = false
                        },
                        modifier = Modifier.size(34.dp)
                    ) {
                        Icon(
                            Icons.Rounded.Lock,
                            contentDescription = "Panic lock",
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(19.dp)
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(
                modifier = Modifier.navigationBarsPadding(),
                containerColor = MaterialTheme.colorScheme.surface,
                tonalElevation = 0.dp
            ) {
                NavigationBarItem(
                    selected = activeTab == 0,
                    onClick = { activeTab = 0 },
                    icon = { Icon(Icons.Rounded.EnhancedEncryption, contentDescription = null) },
                    label = { Text("Encrypt", style = CryptoBadgeTextStyle) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MaterialTheme.colorScheme.primary,
                        selectedTextColor = MaterialTheme.colorScheme.primary,
                        indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                    )
                )
                NavigationBarItem(
                    selected = activeTab == 1,
                    onClick = { activeTab = 1 },
                    icon = { Icon(Icons.Rounded.FolderZip, contentDescription = null) },
                    label = { Text("Vault", style = CryptoBadgeTextStyle) },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MaterialTheme.colorScheme.primary,
                        selectedTextColor = MaterialTheme.colorScheme.primary,
                        indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                    )
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            // Keep Encrypt screen composed across tab switches so active encryption
            // and Google Drive / WebDAV / S3 uploads never cancel or lose progress.
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer { alpha = if (activeTab == 0) 1f else 0f }
                    .zIndex(if (activeTab == 0) 1f else 0f)
            ) {
                CompactEncryptScreen(
                    settings = settings,
                    keyManager = keyManager,
                    cloudRepository = cloudRepository,
                    isPro = isPro,
                    onSpeedModeChange = { mode ->
                        scope.launch { prefs.setEncryptionSpeedMode(mode) }
                    },
                    onRequestProUpgrade = openPaywall,
                    onOpenCloudSettings = { showSettings = true },
                    onEncryptionCompleted = { galleryRefresh++ }
                )
            }
            if (activeTab == 1) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.background)
                        .zIndex(2f)
                ) {
                    EncryptedCloudGalleryScreen(
                        refreshToken = galleryRefresh,
                        keyManager = keyManager,
                        cloudRepository = cloudRepository,
                        selectedSource = selectedVaultSource,
                        onSelectedSourceChange = { selectedVaultSource = it },
                        isPro = isPro,
                        onRequestProUpgrade = openPaywall,
                        onOpenCloudSettings = { showSettings = true },
                        onPlayMedia = { item -> playingItem = item },
                        onPreviewDocument = { item -> previewingItem = item }
                    )
                }
            }
        }
    }

    if (showSettings) {
        VaultSettingsDialog(
            settings = settings,
            prefs = prefs,
            keyManager = keyManager,
            cloudRepository = cloudRepository,
            isPro = isPro,
            activePlanLabel = subState.activePlanLabel,
            onRequestProUpgrade = openPaywall,
            onDismiss = { showSettings = false }
        )
    }
}
