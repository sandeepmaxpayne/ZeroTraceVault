package com.zerotrace.vault.ui.settings

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.zerotrace.vault.billing.SubscriptionEntitlements
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ComputePreference
import com.zerotrace.vault.core.crypto.EncryptionSpeedMode
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.findActivity
import com.zerotrace.vault.data.drive.CloudPathHelper
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.DriveAuthOutcome
import com.zerotrace.vault.data.drive.RemoteProtocol
import com.zerotrace.vault.data.prefs.VaultPreferences
import com.zerotrace.vault.data.prefs.VaultSettings
import com.zerotrace.vault.ui.components.ComputeEnginePill
import com.zerotrace.vault.ui.components.LauncherAliasHelper
import com.zerotrace.vault.ui.components.PrivacyPolicyDialog
import com.zerotrace.vault.ui.components.SpeedModeSelectorCard
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Compact Vault Settings modal allowing switching between:
 * - Subscription status & Upgrade / Manage entry point
 * - Zero-Knowledge Cloud Storage (Google Drive `drive.file` + WebDAV / S3-compatible HTTPS)
 * - Honest Encryption Performance Modes (Battery Saver / Hardware Fast Free; Turbo Batch Pro)
 * - Light Daylight (default) & Dark OLED themes
 * - GPU Primary (Vulkan -> GLES 3.1 -> CPU) vs CPU Only compute preferences
 * - Auto-lock timeout (Pro), Face-down/Shake panic lock, Decoy PIN (Pro), Calculator Disguise alias (Pro)
 */
@Composable
fun VaultSettingsDialog(
    settings: VaultSettings,
    prefs: VaultPreferences,
    keyManager: VaultKeyManager,
    cloudRepository: CloudVaultRepository,
    isPro: Boolean,
    activePlanLabel: String,
    onRequestProUpgrade: (reason: String?) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val telemetry by AesGcmGpuEngine.telemetry.collectAsState()
    val cloudCfg by cloudRepository.cloudStore.config.collectAsState()

    var decoyPin by remember { mutableStateOf("") }
    var decoySavedMsg by remember { mutableStateOf<String?>(null) }
    var showPrivacyDialog by remember { mutableStateOf(false) }

    // Google Drive state
    var driveFolderInput by remember(cloudCfg.driveFolderName) { mutableStateOf(cloudCfg.driveFolderName) }
    var driveStatusMsg by remember { mutableStateOf<String?>(null) }
    var driveStatusIsError by remember { mutableStateOf(false) }
    var driveBusy by remember { mutableStateOf(false) }

    // WebDAV / S3 state
    var remoteProtocol by remember(cloudCfg.remoteProtocol) { mutableStateOf(cloudCfg.remoteProtocol) }
    var remoteEndpoint by remember(cloudCfg.remoteEndpointUrl) { mutableStateOf(cloudCfg.remoteEndpointUrl) }
    var remoteFolder by remember(cloudCfg.remoteFolderName) { mutableStateOf(cloudCfg.remoteFolderName) }
    var wdUser by remember(cloudCfg.webdavUsername) { mutableStateOf(cloudCfg.webdavUsername) }
    var wdPass by remember(cloudCfg.webdavPassword) { mutableStateOf(cloudCfg.webdavPassword) }
    var wdBearer by remember(cloudCfg.webdavBearerToken) { mutableStateOf(cloudCfg.webdavBearerToken) }
    var s3Bucket by remember(cloudCfg.s3Bucket) { mutableStateOf(cloudCfg.s3Bucket) }
    var s3Region by remember(cloudCfg.s3Region) { mutableStateOf(cloudCfg.s3Region) }
    var s3AccessKey by remember(cloudCfg.s3AccessKey) { mutableStateOf(cloudCfg.s3AccessKey) }
    var s3SecretKey by remember(cloudCfg.s3SecretKey) { mutableStateOf(cloudCfg.s3SecretKey) }
    var remoteStatusMsg by remember { mutableStateOf<String?>(null) }
    var remoteBusy by remember { mutableStateOf(false) }

    val driveConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartIntentSenderForResult()
    ) { result ->
        val act = context.findActivity() ?: context
        scope.launch {
            val outcome = cloudRepository.driveAuth.handleConsentResult(act, result.resultCode, result.data)
            when (outcome) {
                is DriveAuthOutcome.Authorized -> {
                    val sanitized = CloudPathHelper.sanitizeFolderName(driveFolderInput)
                    cloudRepository.cloudStore.update {
                        it.copy(driveConnected = true, driveFolderName = sanitized, driveFolderId = null)
                    }
                    val testRes = runCatching {
                        cloudRepository.createDriveClient(outcome.accessToken).testConnection()
                    }
                    driveStatusIsError = testRes.isFailure
                    driveStatusMsg = testRes.getOrElse { "Authorized, folder check failed: ${it.message}" }
                }
                is DriveAuthOutcome.Failed -> {
                    driveStatusIsError = true
                    driveStatusMsg = outcome.message
                }
                is DriveAuthOutcome.ResolutionRequired -> {
                    driveStatusIsError = true
                    driveStatusMsg = "Additional consent required."
                }
            }
            driveBusy = false
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("Vault & Plan Settings", style = MaterialTheme.typography.titleLarge)
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                // Subscription Status Card
                VaultCard(
                    modifier = Modifier.fillMaxWidth(),
                    containerColor = if (isPro) {
                        MaterialTheme.colorScheme.secondary.copy(alpha = 0.08f)
                    } else {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
                    },
                    borderColor = if (isPro) {
                        MaterialTheme.colorScheme.secondary.copy(alpha = 0.4f)
                    } else {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)
                    }
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = if (isPro) "Zero-Trace Pro" else "Free Plan",
                                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold)
                                )
                                StatusPill(
                                    label = activePlanLabel,
                                    accentColor = if (isPro) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                                    showDot = isPro
                                )
                            }
                            Text(
                                text = if (isPro) {
                                    "Streaming, Turbo Batch & stealth unlocked"
                                } else {
                                    "Unlock streaming, Turbo Batch, 4K+ files & stealth"
                                },
                                style = CryptoBadgeTextStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        Button(
                            onClick = {
                                onDismiss()
                                onRequestProUpgrade(null)
                            },
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(if (isPro) "Manage" else "Upgrade", style = CryptoBadgeTextStyle)
                        }
                    }
                }

                // ─── Cloud Storage (Google Drive `drive.file` & WebDAV / S3) ───────────
                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)
                Text(
                    "Cloud Vault Storage (Zero-Knowledge)",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                )
                Text(
                    "Encrypted .encv files ship with ECKEYF01 key footer directly to your own folder (0 local copy kept).",
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Google Drive Card
                VaultCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("Google Drive (drive.file)", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                            StatusPill(
                                label = if (cloudCfg.driveConnected) "Connected" else "Off",
                                accentColor = if (cloudCfg.driveConnected) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                                showDot = cloudCfg.driveConnected
                            )
                        }
                        Text(
                            "Accesses only the app-created folder below — never reads your other Drive files.",
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedTextField(
                            value = driveFolderInput,
                            onValueChange = { driveFolderInput = it },
                            label = { Text("Drive Folder Name", style = MaterialTheme.typography.bodySmall) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(8.dp)
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                enabled = !driveBusy,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    driveBusy = true
                                    driveStatusMsg = null
                                    driveStatusIsError = false
                                    val sanitized = CloudPathHelper.sanitizeFolderName(driveFolderInput)
                                    scope.launch {
                                        cloudRepository.cloudStore.update {
                                            it.copy(
                                                driveFolderName = sanitized,
                                                driveFolderId = if (it.driveFolderName != sanitized) null else it.driveFolderId
                                            )
                                        }
                                        val act = context.findActivity() ?: context
                                        when (val out = cloudRepository.driveAuth.authorize(act)) {
                                            is DriveAuthOutcome.Authorized -> {
                                                cloudRepository.cloudStore.update { it.copy(driveConnected = true) }
                                                val testRes = runCatching {
                                                    cloudRepository.createDriveClient(out.accessToken).testConnection()
                                                }
                                                driveStatusIsError = testRes.isFailure
                                                driveStatusMsg = testRes.getOrElse { "Error: ${it.message}" }
                                                driveBusy = false
                                            }
                                            is DriveAuthOutcome.ResolutionRequired -> {
                                                try {
                                                    driveConsentLauncher.launch(
                                                        IntentSenderRequest.Builder(out.pendingIntent.intentSender).build()
                                                    )
                                                } catch (t: Throwable) {
                                                    driveStatusIsError = true
                                                    driveStatusMsg = "Failed to open Google consent: ${t.message}"
                                                    driveBusy = false
                                                }
                                            }
                                            is DriveAuthOutcome.Failed -> {
                                                driveStatusIsError = true
                                                driveStatusMsg = out.message
                                                driveBusy = false
                                            }
                                        }
                                    }
                                }
                            ) {
                                Text(
                                    if (cloudCfg.driveConnected) "Test / Save" else "Connect Drive",
                                    style = CryptoBadgeTextStyle
                                )
                            }
                            if (cloudCfg.driveConnected) {
                                OutlinedButton(
                                    enabled = !driveBusy,
                                    onClick = {
                                        driveBusy = true
                                        scope.launch {
                                            cloudRepository.driveAuth.disconnect()
                                            driveStatusIsError = false
                                            driveStatusMsg = "Google Drive disconnected and token cleared."
                                            driveBusy = false
                                        }
                                    }
                                ) {
                                    Text("Disconnect", style = CryptoBadgeTextStyle)
                                }
                            }
                        }
                        driveStatusMsg?.let {
                            Text(
                                text = it,
                                style = CryptoBadgeTextStyle,
                                color = if (driveStatusIsError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary
                            )
                        }
                    }
                }

                // WebDAV / S3 Card
                VaultCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("WebDAV / S3 Storage", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                            StatusPill(
                                label = if (cloudCfg.isRemoteConfigured) cloudCfg.remoteProtocol.label else "Off",
                                accentColor = if (cloudCfg.isRemoteConfigured) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                                showDot = cloudCfg.isRemoteConfigured
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            RemoteProtocol.entries.forEach { proto ->
                                FilterChip(
                                    selected = remoteProtocol == proto,
                                    onClick = { remoteProtocol = proto },
                                    label = { Text(proto.label, style = CryptoBadgeTextStyle) },
                                    modifier = Modifier.height(28.dp)
                                )
                            }
                        }
                        OutlinedTextField(
                            value = remoteEndpoint,
                            onValueChange = { remoteEndpoint = it },
                            label = {
                                Text(
                                    if (remoteProtocol == RemoteProtocol.WEBDAV) "HTTPS WebDAV URL" else "HTTPS S3 Endpoint",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            },
                            placeholder = {
                                Text(
                                    if (remoteProtocol == RemoteProtocol.WEBDAV) "https://cloud.example.com/dav" else "https://s3.us-east-1.amazonaws.com",
                                    style = CryptoBadgeTextStyle
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(8.dp)
                        )
                        OutlinedTextField(
                            value = remoteFolder,
                            onValueChange = { remoteFolder = it },
                            label = { Text("Folder / Prefix Name", style = MaterialTheme.typography.bodySmall) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(8.dp)
                        )
                        if (remoteProtocol == RemoteProtocol.WEBDAV) {
                            OutlinedTextField(
                                value = wdUser,
                                onValueChange = { wdUser = it },
                                label = { Text("Username (optional if Bearer set)", style = MaterialTheme.typography.bodySmall) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(8.dp)
                            )
                            OutlinedTextField(
                                value = wdPass,
                                onValueChange = { wdPass = it },
                                label = { Text("App Password", style = MaterialTheme.typography.bodySmall) },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(8.dp)
                            )
                            OutlinedTextField(
                                value = wdBearer,
                                onValueChange = { wdBearer = it },
                                label = { Text("Bearer Token (optional)", style = MaterialTheme.typography.bodySmall) },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(8.dp)
                            )
                        } else {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedTextField(
                                    value = s3Bucket,
                                    onValueChange = { s3Bucket = it },
                                    label = { Text("Bucket", style = MaterialTheme.typography.bodySmall) },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(8.dp)
                                )
                                OutlinedTextField(
                                    value = s3Region,
                                    onValueChange = { s3Region = it },
                                    label = { Text("Region", style = MaterialTheme.typography.bodySmall) },
                                    singleLine = true,
                                    modifier = Modifier.weight(0.8f),
                                    shape = RoundedCornerShape(8.dp)
                                )
                            }
                            OutlinedTextField(
                                value = s3AccessKey,
                                onValueChange = { s3AccessKey = it },
                                label = { Text("Access Key ID", style = MaterialTheme.typography.bodySmall) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(8.dp)
                            )
                            OutlinedTextField(
                                value = s3SecretKey,
                                onValueChange = { s3SecretKey = it },
                                label = { Text("Secret Access Key", style = MaterialTheme.typography.bodySmall) },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(8.dp)
                            )
                        }
                        Text(
                            "Credentials are encrypted locally with Android Keystore AES-256-GCM.",
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                enabled = !remoteBusy,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    remoteBusy = true
                                    remoteStatusMsg = null
                                    scope.launch {
                                        val msg = runCatching {
                                            val normalized = CloudPathHelper.normalizeHttpsEndpoint(remoteEndpoint)
                                            cloudRepository.cloudStore.update {
                                                it.copy(
                                                    remoteProtocol = remoteProtocol,
                                                    remoteEndpointUrl = normalized,
                                                    remoteFolderName = CloudPathHelper.sanitizeFolderName(remoteFolder),
                                                    webdavUsername = wdUser.trim(),
                                                    webdavPassword = wdPass,
                                                    webdavBearerToken = wdBearer.trim(),
                                                    s3Bucket = s3Bucket.trim(),
                                                    s3Region = s3Region.trim().ifBlank { "us-east-1" },
                                                    s3AccessKey = s3AccessKey.trim(),
                                                    s3SecretKey = s3SecretKey
                                                )
                                            }
                                            cloudRepository.createWebDavS3Client().testConnection()
                                        }.getOrElse { "Error: ${it.message}" }
                                        remoteStatusMsg = msg
                                        remoteBusy = false
                                    }
                                }
                            ) {
                                Text("Save & Test", style = CryptoBadgeTextStyle)
                            }
                            if (cloudCfg.isRemoteConfigured) {
                                OutlinedButton(
                                    enabled = !remoteBusy,
                                    onClick = {
                                        remoteBusy = true
                                        scope.launch {
                                            cloudRepository.cloudStore.clearRemote()
                                            remoteEndpoint = ""
                                            wdUser = ""
                                            wdPass = ""
                                            wdBearer = ""
                                            s3Bucket = ""
                                            s3AccessKey = ""
                                            s3SecretKey = ""
                                            remoteStatusMsg = "WebDAV / S3 credentials cleared."
                                            remoteBusy = false
                                        }
                                    }
                                ) {
                                    Text("Clear", style = CryptoBadgeTextStyle)
                                }
                            }
                        }
                        remoteStatusMsg?.let {
                            Text(it, style = CryptoBadgeTextStyle, color = MaterialTheme.colorScheme.secondary)
                        }
                    }
                }

                // Honest Encryption Performance Modes (Battery Saver / Hardware Fast / Turbo Batch)
                SpeedModeSelectorCard(
                    selectedMode = settings.encryptionSpeedMode,
                    isPro = isPro,
                    onModeSelected = { mode: EncryptionSpeedMode ->
                        scope.launch { prefs.setEncryptionSpeedMode(mode) }
                    },
                    onRequestProUpgrade = { reason ->
                        onDismiss()
                        onRequestProUpgrade(reason)
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                // Appearance
                SettingToggleRow(
                    title = "Dark OLED Mode",
                    subtitle = "Default is compact Light Daylight mode",
                    checked = settings.darkMode,
                    onCheckedChange = { enabled ->
                        scope.launch { prefs.setDarkMode(enabled) }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                // Compute Engine Preference (Available for all tiers: fastest Auto CPU -> GPU on slowdown first)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Hardware Crypto Engine", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                    ComputeEnginePill(backend = telemetry.activeBackend, speedMBps = telemetry.lastThroughputMBps)
                }
                Text(
                    text = "All tiers get full hardware speed. Auto starts on CPU AES-GCM and switches to GPU if multitasking slows CPU speed.",
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = telemetry.fallbackReason ?: telemetry.deviceName,
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.secondary
                )
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    ComputePreference.entries.forEach { pref ->
                        FilterChip(
                            selected = settings.computePreference == pref,
                            onClick = {
                                scope.launch {
                                    prefs.setComputePreference(pref)
                                    withContext(Dispatchers.Default) { AesGcmGpuEngine.initialize(pref) }
                                }
                            },
                            label = { Text(pref.label, style = CryptoBadgeTextStyle) },
                            modifier = Modifier.fillMaxWidth().height(32.dp)
                        )
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                // Auto-lock Timeout (customizing away from default 1m is Pro)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Auto-Lock Timeout", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                    if (!isPro) {
                        StatusPill("PRO", MaterialTheme.colorScheme.primary, showDot = false)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Now", 30 to "30s", 60 to "1m", 300 to "5m").forEach { (sec, label) ->
                        FilterChip(
                            selected = settings.autoLockTimeoutSeconds == sec,
                            onClick = {
                                if (!isPro && sec != 60) {
                                    onDismiss()
                                    onRequestProUpgrade("Customize Auto-Lock Timeout with Pro")
                                } else {
                                    scope.launch { prefs.setAutoLockSeconds(sec) }
                                }
                            },
                            label = { Text(label, style = CryptoBadgeTextStyle) },
                            modifier = Modifier.height(28.dp)
                        )
                    }
                }

                // Panic Sensor
                SettingToggleRow(
                    title = "Face-Down & Shake Panic Lock",
                    subtitle = "Instantly wipes VMK from RAM",
                    checked = settings.panicSensorsEnabled,
                    onCheckedChange = { enabled ->
                        scope.launch { prefs.setPanicSensors(enabled) }
                    }
                )

                // Disguised Calculator Launcher Alias (Pro to enable; always allow disabling!)
                SettingToggleRow(
                    title = "Calculator Disguise Mode",
                    subtitle = if (isPro) "Secret formula: ${settings.calculatorSecretFormula}" else "PRO • Disguise launcher icon as a calculator",
                    checked = settings.calculatorDisguiseEnabled,
                    onCheckedChange = { enabled ->
                        if (enabled && !isPro) {
                            onDismiss()
                            onRequestProUpgrade("Unlock Calculator Disguise Mode with Pro")
                        } else {
                            scope.launch {
                                prefs.setCalculatorDisguise(enabled)
                                LauncherAliasHelper.setCalculatorDisguise(context, enabled)
                            }
                        }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                // Decoy / Duress Vault PIN (Pro)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Decoy / Duress PIN", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                    if (!isPro) {
                        StatusPill("PRO", MaterialTheme.colorScheme.primary, showDot = false)
                    }
                }
                Text(
                    text = if (keyManager.hasDecoyConfigured()) "Decoy profile configured (opens harmless empty vault)." else "Optional plausible-deniability PIN opening a separate vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = decoyPin,
                        onValueChange = { decoyPin = it },
                        enabled = isPro,
                        label = { Text(if (isPro) "Decoy PIN (4+)" else "Upgrade to Pro") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp)
                    )
                    Button(
                        enabled = if (isPro) decoyPin.length >= 4 else true,
                        onClick = {
                            if (!isPro) {
                                onDismiss()
                                onRequestProUpgrade("Unlock Decoy Vault (Duress PIN) with Pro")
                            } else {
                                val chars = decoyPin.toCharArray()
                                decoyPin = ""
                                scope.launch {
                                    val ok = withContext(Dispatchers.Default) {
                                        try { keyManager.configureDecoyPin(chars) } finally { RamZeroizer.zero(chars) }
                                    }
                                    decoySavedMsg = if (ok) "Decoy PIN saved" else "Failed to save"
                                }
                            }
                        }
                    ) {
                        Text(if (isPro) "Save" else "Pro")
                    }
                }
                decoySavedMsg?.let {
                    Text(it, style = CryptoBadgeTextStyle, color = MaterialTheme.colorScheme.secondary)
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                OutlinedButton(
                    onClick = { showPrivacyDialog = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Privacy Policy", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done") }
        }
    )

    if (showPrivacyDialog) {
        PrivacyPolicyDialog(onDismiss = { showPrivacyDialog = false })
    }
}

@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = CryptoBadgeTextStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
