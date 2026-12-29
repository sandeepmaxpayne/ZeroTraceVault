package com.zerotrace.vault.ui.settings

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
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ComputePreference
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.data.prefs.VaultPreferences
import com.zerotrace.vault.data.prefs.VaultSettings
import com.zerotrace.vault.ui.components.ComputeEnginePill
import com.zerotrace.vault.ui.components.LauncherAliasHelper
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Compact Vault Settings modal allowing switching between:
 * - Light Daylight (default) & Dark OLED themes
 * - GPU Primary (Vulkan -> GLES 3.1 -> CPU) vs CPU Only compute preferences
 * - Auto-lock timeout, Face-down/Shake panic lock, Decoy PIN, Calculator Disguise alias
 */
@Composable
fun VaultSettingsDialog(
    settings: VaultSettings,
    prefs: VaultPreferences,
    keyManager: VaultKeyManager,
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
            Text("Vault & Compute Settings", style = MaterialTheme.typography.titleLarge)
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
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
                    Text("Encryption Engine", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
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

                // Auto-lock Timeout
                Text("Auto-Lock Timeout", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Now", 30 to "30s", 60 to "1m", 300 to "5m").forEach { (sec, label) ->
                        FilterChip(
                            selected = settings.autoLockTimeoutSeconds == sec,
                            onClick = { scope.launch { prefs.setAutoLockSeconds(sec) } },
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

                // Disguised Calculator Launcher Alias
                SettingToggleRow(
                    title = "Calculator Disguise Mode",
                    subtitle = "Secret formula: ${settings.calculatorSecretFormula}",
                    checked = settings.calculatorDisguiseEnabled,
                    onCheckedChange = { enabled ->
                        scope.launch {
                            prefs.setCalculatorDisguise(enabled)
                            LauncherAliasHelper.setCalculatorDisguise(context, enabled)
                        }
                    }
                )

                HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)

                // Decoy / Duress Vault PIN
                Text("Decoy / Duress PIN", style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold))
                Text(
                    text = if (keyManager.hasDecoyConfigured()) "Decoy profile configured (opens harmless empty vault)." else "Optional plausible-deniability PIN opening a separate vault.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = decoyPin,
                        onValueChange = { decoyPin = it },
                        label = { Text("Decoy PIN (4+)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp)
                    )
                    Button(
                        enabled = decoyPin.length >= 4,
                        onClick = {
                            val chars = decoyPin.toCharArray()
                            decoyPin = ""
                            scope.launch {
                                val ok = withContext(Dispatchers.Default) {
                                    try { keyManager.configureDecoyPin(chars) } finally { RamZeroizer.zero(chars) }
                                }
                                decoySavedMsg = if (ok) "Decoy PIN saved" else "Failed to save"
                            }
                        }
                    ) {
                        Text("Save")
                    }
                }
                decoySavedMsg?.let {
                    Text(it, style = CryptoBadgeTextStyle, color = MaterialTheme.colorScheme.secondary)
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
