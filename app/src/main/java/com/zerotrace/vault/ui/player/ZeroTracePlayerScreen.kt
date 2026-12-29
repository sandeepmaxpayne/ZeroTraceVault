package com.zerotrace.vault.ui.player

import android.net.Uri
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.DataSource
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.security.FlagSecureEffect
import com.zerotrace.vault.core.security.PanicSensorMonitor
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.LocalVaultStorageProvider
import com.zerotrace.vault.data.drive.StorageProvider
import com.zerotrace.vault.data.drive.StorageSourceType
import com.zerotrace.vault.data.drive.VaultItemDescriptor
import com.zerotrace.vault.data.player.EncryptedChunkDataSource
import com.zerotrace.vault.data.player.MemoryRingBuffer
import kotlinx.coroutines.delay

/**
 * Zero-trace Media3 / ExoPlayer streaming directly from 256 KB AES-256-GCM chunks in RAM
 * across Local Vault, Google Drive (`drive.file`), and WebDAV / S3-compatible HTTPS storage.
 * - Zero disk cache
 * - FLAG_SECURE screenshot/recording block
 * - Face-down / shake PanicSensorMonitor
 * - Immediate RAM buffer & file key zeroization on dispose
 */
@androidx.annotation.OptIn(UnstableApi::class)
@Composable
fun ZeroTracePlayerScreen(
    item: VaultItemDescriptor,
    cloudRepository: CloudVaultRepository,
    panicSensorsEnabled: Boolean,
    isPro: Boolean = false,
    onRequestProUpgrade: (reason: String?) -> Unit = {},
    onClose: () -> Unit,
    onPanicLock: () -> Unit
) {
    FlagSecureEffect(enabled = true)

    val context = LocalContext.current
    val isDecoy by VaultSessionManager.isDecoyMode.collectAsState()
    val ramBufferBytes by VaultSessionManager.ramBufferBytes.collectAsState()

    val header = item.header ?: run {
        LaunchedEffect(Unit) { onClose() }
        return
    }

    val ringBuffer = remember { MemoryRingBuffer(maxBytes = 6L * 1024L * 1024L) }
    val localStorage = remember(isDecoy) { LocalVaultStorageProvider(context, isDecoy) }

    var resolvedProvider by remember(item.id, item.source) {
        mutableStateOf<StorageProvider?>(if (item.source == StorageSourceType.LOCAL_VAULT) localStorage else null)
    }

    LaunchedEffect(item.id, item.source) {
        if (item.source != StorageSourceType.LOCAL_VAULT) {
            val remote = cloudRepository.getConfiguredProvider(item.source)
            if (remote == null) {
                onClose()
            } else {
                resolvedProvider = remote
            }
        }
    }

    val activeProvider = resolvedProvider
    if (activeProvider == null) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black),
            contentAlignment = Alignment.Center
        ) {
            CircularProgressIndicator(color = Color.White)
        }
        return
    }

    val fileKey = remember(item.id, item.source) {
        val vmk = VaultSessionManager.borrowVmkCopy()
        try {
            vmk?.let { ChunkCipher.deriveFileKey(it, header.salt32) } ?: ByteArray(32)
        } finally {
            RamZeroizer.zero(vmk)
        }
    }

    val exoPlayer = remember(item.id, item.source, activeProvider) {
        val isNet = item.source != StorageSourceType.LOCAL_VAULT
        val factory = DataSource.Factory {
            EncryptedChunkDataSource(
                fileKey32 = fileKey,
                baseNonce24 = header.baseNonce24,
                plainSize = header.plainSize,
                plainChunkSize = header.plainChunkSize,
                ringBuffer = ringBuffer,
                isNetwork = isNet
            ) { s, e -> activeProvider.readByteRange(item.id, s, e) }
        }
        val mediaItem = MediaItem.Builder()
            .setUri(Uri.parse("encv://${item.source.name.lowercase()}/${Uri.encode(item.id)}"))
            .setMimeType(header.metadata.mimeType)
            .build()
        val mediaSource = ProgressiveMediaSource.Factory(factory).createMediaSource(mediaItem)

        ExoPlayer.Builder(context).build().apply {
            setMediaSource(mediaSource)
            prepare()
            playWhenReady = true
        }
    }

    var isPlaying by remember { mutableStateOf(true) }
    var positionMs by remember { mutableLongStateOf(0L) }
    var durationMs by remember { mutableLongStateOf(header.metadata.durationMs) }
    var speed by remember { mutableFloatStateOf(1.0f) }
    var loopStartMs by remember { mutableStateOf<Long?>(null) }
    var loopEndMs by remember { mutableStateOf<Long?>(null) }

    DisposableEffect(exoPlayer, panicSensorsEnabled) {
        val listener = object : Player.Listener {
            override fun onIsPlayingChanged(playing: Boolean) {
                isPlaying = playing
            }
            override fun onPlaybackStateChanged(playbackState: Int) {
                if (exoPlayer.duration > 0L) durationMs = exoPlayer.duration
            }
        }
        exoPlayer.addListener(listener)

        val panicMonitor = if (panicSensorsEnabled) {
            PanicSensorMonitor(context, onPanicLock = onPanicLock).also { it.start() }
        } else null

        onDispose {
            panicMonitor?.stop()
            exoPlayer.removeListener(listener)
            exoPlayer.stop()
            exoPlayer.release()
            ringBuffer.clearAndZero()
            RamZeroizer.zero(fileKey)
        }
    }

    LaunchedEffect(exoPlayer) {
        while (true) {
            positionMs = exoPlayer.currentPosition.coerceAtLeast(0L)
            if (exoPlayer.duration > 0L) durationMs = exoPlayer.duration
            val a = loopStartMs
            val b = loopEndMs
            if (a != null && b != null && positionMs >= b) {
                exoPlayer.seekTo(a)
            }
            delay(250L)
        }
    }

    val loopLabel = when {
        loopStartMs != null && loopEndMs == null -> "A→"
        loopStartMs != null && loopEndMs != null -> "A↔B"
        else -> null
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                PlayerView(ctx).apply {
                    player = exoPlayer
                    useController = false
                    layoutParams = FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                    )
                }
            }
        )

        GestureOverlayHud(
            title = header.metadata.originalName,
            isPlaying = isPlaying,
            positionMs = positionMs,
            durationMs = durationMs,
            ramBufferBytes = ramBufferBytes,
            playbackSpeed = speed,
            loopLabel = loopLabel,
            onBack = onClose,
            onPanicClose = onPanicLock,
            onTogglePlayPause = {
                if (exoPlayer.isPlaying) exoPlayer.pause() else exoPlayer.play()
            },
            onSeekBy = { deltaMs ->
                val target = (exoPlayer.currentPosition + deltaMs).coerceIn(0L, durationMs.coerceAtLeast(0L))
                exoPlayer.seekTo(target)
            },
            onSeekTo = { pos -> exoPlayer.seekTo(pos) },
            onCycleSpeed = {
                if (!isPro) {
                    onRequestProUpgrade("Unlock Playback Speed Controls with Pro")
                } else {
                    val speeds = listOf(0.5f, 1.0f, 1.25f, 1.5f, 2.0f)
                    val next = speeds[(speeds.indexOfFirst { it == speed } + 1) % speeds.size]
                    speed = next
                    exoPlayer.setPlaybackSpeed(next)
                }
            },
            onToggleAbLoop = {
                when {
                    loopStartMs == null -> loopStartMs = exoPlayer.currentPosition
                    loopEndMs == null -> {
                        val end = exoPlayer.currentPosition
                        if (end > (loopStartMs ?: 0L) + 500L) loopEndMs = end else loopStartMs = null
                    }
                    else -> {
                        loopStartMs = null
                        loopEndMs = null
                    }
                }
            }
        )
    }
}
