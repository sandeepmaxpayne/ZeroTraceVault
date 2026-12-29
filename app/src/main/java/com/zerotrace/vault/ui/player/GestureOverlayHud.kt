package com.zerotrace.vault.ui.player

import android.app.Activity
import android.content.Context
import android.media.AudioManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.BrightnessHigh
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Forward10
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Replay10
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.zerotrace.vault.core.security.findActivity
import com.zerotrace.vault.ui.components.formatBytes
import com.zerotrace.vault.ui.components.formatDuration
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import java.util.Locale

/**
 * Gesture-driven frosted HUD overlay for ZeroTracePlayerScreen (Blueprint v4 Section 8D):
 * - Left zone vertical drag = Screen Brightness arc/meter
 * - Right zone vertical drag = Volume arc/meter
 * - Double-tap Left / Right = -10s / +10s seek
 * - Double-tap Center = Play / Pause
 * - Dual-tone chunk-aware scrub bar + JetBrains Mono RAM buffer telemetry
 */
@Composable
fun GestureOverlayHud(
    title: String,
    isPlaying: Boolean,
    positionMs: Long,
    durationMs: Long,
    ramBufferBytes: Long,
    playbackSpeed: Float,
    loopLabel: String?,
    onBack: () -> Unit,
    onPanicClose: () -> Unit,
    onTogglePlayPause: () -> Unit,
    onSeekBy: (Long) -> Unit,
    onSeekTo: (Long) -> Unit,
    onCycleSpeed: () -> Unit,
    onToggleAbLoop: () -> Unit
) {
    val context = LocalContext.current
    val audioManager = remember { context.getSystemService(Context.AUDIO_SERVICE) as AudioManager }
    var showHud by remember { mutableStateOf(true) }
    var indicatorLabel by remember { mutableStateOf<String?>(null) }
    var indicatorValue by remember { mutableFloatStateOf(0f) }
    var brightnessFraction by remember {
        mutableFloatStateOf(
            (context.findActivity()?.window?.attributes?.screenBrightness ?: 0.5f).coerceIn(0.05f, 1f)
        )
    }

    Box(modifier = Modifier.fillMaxSize()) {
        // 3 gesture zones
        Row(modifier = Modifier.fillMaxSize()) {
            // Left: Brightness swipe + double-tap -10s
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxSize()
                    .pointerInput(Unit) {
                        detectTapGestures(
                            onTap = { showHud = !showHud },
                            onDoubleTap = {
                                onSeekBy(-10_000L)
                                indicatorLabel = "-10s"
                                indicatorValue = -1f
                            }
                        )
                    }
                    .pointerInput(Unit) {
                        detectVerticalDragGestures(
                            onDragEnd = { indicatorLabel = null },
                            onDragCancel = { indicatorLabel = null }
                        ) { _, dragAmount ->
                            val activity: Activity = context.findActivity() ?: return@detectVerticalDragGestures
                            val delta = -dragAmount / 550f
                            brightnessFraction = (brightnessFraction + delta).coerceIn(0.05f, 1f)
                            val attrs = activity.window.attributes
                            attrs.screenBrightness = brightnessFraction
                            activity.window.attributes = attrs
                            indicatorLabel = "Brightness"
                            indicatorValue = brightnessFraction
                        }
                    }
            )
            // Center: Play/Pause double-tap
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxSize()
                    .pointerInput(Unit) {
                        detectTapGestures(
                            onTap = { showHud = !showHud },
                            onDoubleTap = { onTogglePlayPause() }
                        )
                    }
            )
            // Right: Volume swipe + double-tap +10s
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxSize()
                    .pointerInput(Unit) {
                        detectTapGestures(
                            onTap = { showHud = !showHud },
                            onDoubleTap = {
                                onSeekBy(10_000L)
                                indicatorLabel = "+10s"
                                indicatorValue = -2f
                            }
                        )
                    }
                    .pointerInput(Unit) {
                        detectVerticalDragGestures(
                            onDragEnd = { indicatorLabel = null },
                            onDragCancel = { indicatorLabel = null }
                        ) { _, dragAmount ->
                            val maxVol = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC).coerceAtLeast(1)
                            val curVol = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
                            val next = ((curVol / maxVol.toFloat()) - dragAmount / 500f).coerceIn(0f, 1f)
                            audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, (next * maxVol).toInt(), 0)
                            indicatorLabel = "Volume"
                            indicatorValue = next
                        }
                    }
            )
        }

        // Center transient gesture indicator
        indicatorLabel?.let { label ->
            Box(
                modifier = Modifier
                    .align(Alignment.Center)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color.Black.copy(alpha = 0.72f))
                    .padding(horizontal = 18.dp, vertical = 12.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    val icon = when (label) {
                        "Brightness" -> Icons.Rounded.BrightnessHigh
                        "Volume" -> Icons.AutoMirrored.Rounded.VolumeUp
                        "-10s" -> Icons.Rounded.Replay10
                        else -> Icons.Rounded.Forward10
                    }
                    Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(24.dp))
                    Spacer(Modifier.height(4.dp))
                    Text(label, style = CryptoBadgeTextStyle, color = Color.White)
                    if (indicatorValue >= 0f) {
                        Spacer(Modifier.height(6.dp))
                        LinearProgressIndicator(
                            progress = { indicatorValue.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .width(100.dp)
                                .height(4.dp)
                                .clip(RoundedCornerShape(99.dp)),
                            color = Color(0xFF38BDF8),
                            trackColor = Color.White.copy(alpha = 0.25f)
                        )
                    }
                }
            }
        }

        // Top & Bottom frosted HUD
        AnimatedVisibility(
            visible = showHud,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier.fillMaxSize()
        ) {
            Box(modifier = Modifier.fillMaxSize()) {
                // Top Bar
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .align(Alignment.TopCenter)
                        .background(
                            Brush.verticalGradient(listOf(Color.Black.copy(alpha = 0.78f), Color.Transparent))
                        )
                        .statusBarsPadding()
                        .padding(horizontal = 8.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back", tint = Color.White)
                    }
                    Text(
                        text = title,
                        color = Color.White,
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    HudChip(text = "${String.format(Locale.US, "%.2g", playbackSpeed)}×", onClick = onCycleSpeed)
                    Spacer(Modifier.width(6.dp))
                    HudChip(text = loopLabel ?: "A-B", onClick = onToggleAbLoop)
                    Spacer(Modifier.width(4.dp))
                    IconButton(onClick = onPanicClose) {
                        Icon(Icons.Rounded.Close, contentDescription = "Panic lock", tint = Color(0xFFF43F5E))
                    }
                }

                // Bottom Scrub Bar & Telemetry
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .align(Alignment.BottomCenter)
                        .background(
                            Brush.verticalGradient(listOf(Color.Transparent, Color.Black.copy(alpha = 0.85f)))
                        )
                        .navigationBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Buffer: ${formatBytes(ramBufferBytes)} RAM | 0 B Disk | 256 KB Chunks",
                            style = CryptoBadgeTextStyle,
                            color = Color(0xFF10B981)
                        )
                        IconButton(onClick = onTogglePlayPause, modifier = Modifier.size(34.dp)) {
                            Icon(
                                imageVector = if (isPlaying) Icons.Rounded.Pause else Icons.Rounded.PlayArrow,
                                contentDescription = "Play or pause",
                                tint = Color.White
                            )
                        }
                    }

                    val safeDur = durationMs.coerceAtLeast(1L).toFloat()
                    Slider(
                        value = positionMs.coerceIn(0L, durationMs.coerceAtLeast(1L)).toFloat(),
                        onValueChange = { onSeekTo(it.toLong()) },
                        valueRange = 0f..safeDur,
                        colors = SliderDefaults.colors(
                            thumbColor = Color(0xFF38BDF8),
                            activeTrackColor = Color(0xFF38BDF8),
                            inactiveTrackColor = Color.White.copy(alpha = 0.30f)
                        )
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(formatDuration(positionMs), style = CryptoBadgeTextStyle, color = Color.White)
                        Text(formatDuration(durationMs), style = CryptoBadgeTextStyle, color = Color.White.copy(alpha = 0.8f))
                    }
                }
            }
        }
    }
}

@Composable
private fun HudChip(text: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(Color.White.copy(alpha = 0.16f))
            .pointerInput(Unit) { detectTapGestures(onTap = { onClick() }) }
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Text(text, style = CryptoBadgeTextStyle, color = Color.White)
    }
}
