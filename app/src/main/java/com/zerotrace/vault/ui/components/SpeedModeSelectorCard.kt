package com.zerotrace.vault.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.zerotrace.vault.core.crypto.EncryptionSpeedMode
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle

/**
 * Compact selector for honest pipeline performance modes (Subscription Plan v4 Section 4 & 6.1).
 * Matches Zero-Trace Vault's hairline-bordered Light Daylight / Dark OLED design system.
 */
@Composable
fun SpeedModeSelectorCard(
    selectedMode: EncryptionSpeedMode,
    isPro: Boolean,
    onModeSelected: (EncryptionSpeedMode) -> Unit,
    onRequestProUpgrade: (reason: String) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = "Encryption Performance Mode",
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = "All tiers use full AES-256-GCM (Auto CPU → GPU offload when CPU is busy). Modes adjust I/O buffer, concurrency, and background execution.",
            style = CryptoBadgeTextStyle,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        EncryptionSpeedMode.entries.forEach { mode ->
            val isLocked = mode.requiresPro && !isPro
            val effectiveSelected = if (selectedMode.requiresPro && !isPro) {
                EncryptionSpeedMode.HARDWARE_FAST
            } else {
                selectedMode
            }
            val isSelected = effectiveSelected == mode && !isLocked
            val borderColor = when {
                isSelected -> MaterialTheme.colorScheme.primary
                else -> MaterialTheme.colorScheme.outline
            }
            val containerColor = if (isSelected) {
                MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
            } else {
                MaterialTheme.colorScheme.surface
            }

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        if (isLocked) {
                            onRequestProUpgrade("Unlock Turbo Batch & Background Encryption with Pro")
                        } else {
                            onModeSelected(mode)
                        }
                    },
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(if (isSelected) 1.5.dp else 1.dp, borderColor),
                color = containerColor,
                tonalElevation = 0.dp,
                shadowElevation = 0.dp
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(
                        selected = isSelected,
                        onClick = {
                            if (isLocked) {
                                onRequestProUpgrade("Unlock Turbo Batch & Background Encryption with Pro")
                            } else {
                                onModeSelected(mode)
                            }
                        },
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = mode.title,
                                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            if (mode.requiresPro) {
                                StatusPill(
                                    label = if (isPro) "PRO" else "PRO",
                                    accentColor = if (isPro) {
                                        MaterialTheme.colorScheme.secondary
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    },
                                    showDot = isPro
                                )
                                if (isLocked) {
                                    Icon(
                                        imageVector = Icons.Rounded.Lock,
                                        contentDescription = "Pro feature",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(13.dp)
                                    )
                                }
                            }
                        }
                        Text(
                            text = mode.subtitle,
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
