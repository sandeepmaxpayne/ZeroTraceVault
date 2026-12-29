package com.zerotrace.vault.ui.settings

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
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
import androidx.compose.material3.ButtonDefaults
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
import com.zerotrace.vault.data.prefs.VaultPreferences
import com.zerotrace.vault.data.prefs.VaultSettings
import com.zerotrace.vault.ui.components.ComputeEnginePill
import com.zerotrace.vault.ui.components.LauncherAliasHelper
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
    isPro: Boolean,
    activePlanLabel: String,
    onRequestProUpgrade: (reason: String?) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val telemetry by AesGcmGpuEngine.telemetry.collectAsState()

    var decoyPin by remember { mutableStateOf("") }
    var decoySavedMsg by remember { mutableStateOf<String?>(null) }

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

                // Compute Engine Preference (GPU Primary -> CPU Fallback)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Hardware Crypto Engine", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                    ComputeEnginePill(backend = telemetry.activeBackend, speedMBps = telemetry.lastThroughputMBps)
                }
                Text(
                    text = telemetry.fallbackReason ?: telemetry.deviceName,
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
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
                    onClick = {
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(SubscriptionEntitlements.PRIVACY_POLICY_URL))
                        runCatching { context.startActivity(intent) }
                    },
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
