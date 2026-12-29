package com.zerotrace.vault.ui.gallery

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.MusicNote
import androidx.compose.material.icons.rounded.PlayCircle
import androidx.compose.material.icons.rounded.ViewAgenda
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.documentfile.provider.DocumentFile
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.container.ContainerMode
import com.zerotrace.vault.data.container.EncvBundleCodec
import com.zerotrace.vault.data.container.EncvExtractor
import com.zerotrace.vault.data.drive.LocalVaultStorageProvider
import com.zerotrace.vault.data.drive.StorageSourceType
import com.zerotrace.vault.data.drive.VaultItemDescriptor
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.components.formatBytes
import com.zerotrace.vault.ui.components.formatDuration
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * Screen 2 from Blueprint v4 (Section 8C):
 * Encrypted Cloud & Local Vault Gallery with storage chips (Local | Google Drive | WebDAV/S3),
 * RAM-only thumbnails, Privacy Blur, folder bundle inspection, single-entry random-access
 * decryption, and instant handoff to ZeroTracePlayerScreen for video/audio.
 */
@Composable
fun EncryptedCloudGalleryScreen(
    refreshToken: Int,
    onPlayMedia: (VaultItemDescriptor) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isDecoy by VaultSessionManager.isDecoyMode.collectAsState()
    val privacyBlur by VaultSessionManager.privacyBlurEnabled.collectAsState()

    var selectedSource by remember { mutableStateOf(StorageSourceType.LOCAL_VAULT) }
    var isGridView by remember { mutableStateOf(true) }
    var items by remember { mutableStateOf<List<VaultItemDescriptor>>(emptyList()) }
    var isLoading by remember { mutableStateOf(false) }
    var statusMessage by remember { mutableStateOf<String?>(null) }

    // Bundle folder dialog state
    var openBundleItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }
    var openBundleManifest by remember { mutableStateOf<EncvBundleCodec.BundleManifest?>(null) }

    // Pending SAF extraction target
    var pendingSingleExtract by remember { mutableStateOf<Pair<VaultItemDescriptor, EncvBundleCodec.BundleEntry?>?>(null) }
    var pendingFolderExtract by remember { mutableStateOf<Pair<VaultItemDescriptor, EncvBundleCodec.BundleManifest>?>(null) }

    // Delete confirm dialog
    var itemToDelete by remember { mutableStateOf<VaultItemDescriptor?>(null) }

    val localStore = remember(isDecoy) { LocalVaultStorageProvider(context, isDecoy) }

    suspend fun reload() {
        if (selectedSource != StorageSourceType.LOCAL_VAULT) {
            items = emptyList()
            return
        }
        isLoading = true
        val vmk = VaultSessionManager.borrowVmkCopy()
        if (vmk != null) {
            items = try {
                localStore.listDecryptedHeaders(vmk)
            } finally {
                RamZeroizer.zero(vmk)
            }
        }
        isLoading = false
    }

    LaunchedEffect(selectedSource, refreshToken, isDecoy) {
        reload()
    }

    // SAF CreateDocument for single file decryption
    val saveSingleLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { destUri: Uri? ->
        val pending = pendingSingleExtract
        pendingSingleExtract = null
        if (destUri == null || pending == null) return@rememberLauncherForActivityResult
        val (item, bundleEntry) = pending
        val vmk = VaultSessionManager.borrowVmkCopy() ?: return@rememberLauncherForActivityResult
        val header = item.header ?: run { RamZeroizer.zero(vmk); return@rememberLauncherForActivityResult }
        scope.launch {
            statusMessage = "Decrypting…"
            val msg = withContext(Dispatchers.IO) {
                try {
                    val reader = EncvExtractor.RangeReader { s, e -> localStore.readByteRange(item.id, s, e) }
                    val plainStart = bundleEntry?.plainOffset ?: 0L
                    val plainLen = bundleEntry?.sizeBytes ?: header.plainSize
                    val out = context.contentResolver.openOutputStream(destUri)
                        ?: error("Unable to open destination file")
                    val stats = out.use {
                        EncvExtractor.extractPlainRange(header, vmk, reader, plainStart, plainLen, it)
                    }
                    "Decrypted ${formatBytes(stats.bytesWritten)} via ${stats.backendUsed.shortLabel} (${String.format(Locale.US, "%.1f", stats.speedMBps)} MB/s)"
                } catch (t: Throwable) {
                    "Decrypt failed: ${t.message}"
                } finally {
                    RamZeroizer.zero(vmk)
                }
            }
            statusMessage = msg
        }
    }

    // SAF OpenDocumentTree for extracting entire folder bundle
    val saveFolderLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri: Uri? ->
        val pending = pendingFolderExtract
        pendingFolderExtract = null
        if (treeUri == null || pending == null) return@rememberLauncherForActivityResult
        val (item, manifest) = pending
        val vmk = VaultSessionManager.borrowVmkCopy() ?: return@rememberLauncherForActivityResult
        val header = item.header ?: run { RamZeroizer.zero(vmk); return@rememberLauncherForActivityResult }
        scope.launch {
            statusMessage = "Extracting folder (${manifest.entries.size} files)…"
            val msg = withContext(Dispatchers.IO) {
                try {
                    val rootDoc = DocumentFile.fromTreeUri(context, treeUri)
                        ?: error("Cannot access chosen folder")
                    val folderDoc = rootDoc.createDirectory(manifest.folderName) ?: rootDoc
                    val reader = EncvExtractor.RangeReader { s, e -> localStore.readByteRange(item.id, s, e) }
                    var totalWritten = 0L
                    manifest.entries.forEach { entry ->
                        val parts = entry.relativePath.split('/')
                        var currentDir = folderDoc
                        for (i in 0 until parts.size - 1) {
                            currentDir = currentDir.findFile(parts[i])
                                ?: currentDir.createDirectory(parts[i])
                                ?: currentDir
                        }
                        val fileName = parts.last()
                        val created = currentDir.createFile(entry.mimeType, fileName)
                            ?: error("Cannot create $fileName")
                        context.contentResolver.openOutputStream(created.uri)?.use { out ->
                            val st = EncvExtractor.extractPlainRange(
                                header, vmk, reader, entry.plainOffset, entry.sizeBytes, out
                            )
                            totalWritten += st.bytesWritten
                        }
                    }
                    "Extracted ${manifest.entries.size} files (${formatBytes(totalWritten)}) into ${manifest.folderName}/"
                } catch (t: Throwable) {
                    "Folder extract failed: ${t.message}"
                } finally {
                    RamZeroizer.zero(vmk)
                }
            }
            statusMessage = msg
        }
    }

    // SAF OpenDocument to import an external .encv container directly into local vault
    val importEncvLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val msg = withContext(Dispatchers.IO) {
                    runCatching {
                        val dest = localStore.allocateNewContainerFile()
                        context.contentResolver.openInputStream(uri)?.use { input ->
                            localStore.openContainerOutputStream(dest).use { out -> input.copyTo(out) }
                        } ?: error("Cannot read selected .encv file")
                        "Imported .encv container into Local Vault"
                    }.getOrElse { "Import failed: ${it.message}" }
                }
                statusMessage = msg
                reload()
            }
        }
    }

    fun openItem(item: VaultItemDescriptor) {
        val header = item.header ?: return
        val meta = header.metadata
        when {
            meta.mode == ContainerMode.BUNDLE_FOLDER -> {
                val vmk = VaultSessionManager.borrowVmkCopy() ?: return
                scope.launch {
                    val manifest = withContext(Dispatchers.IO) {
                        try {
                            val reader = EncvExtractor.RangeReader { s, e -> localStore.readByteRange(item.id, s, e) }
                            EncvExtractor.readBundleManifest(header, vmk, reader)
                        } catch (_: Throwable) {
                            null
                        } finally {
                            RamZeroizer.zero(vmk)
                        }
                    }
                    if (manifest != null) {
                        openBundleItem = item
                        openBundleManifest = manifest
                    } else {
                        statusMessage = "Unable to read encrypted folder manifest"
                    }
                }
            }
            meta.mimeType.startsWith("video/") || meta.mimeType.startsWith("audio/") -> {
                onPlayMedia(item)
            }
            else -> {
                pendingSingleExtract = item to null
                saveSingleLauncher.launch(meta.originalName)
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(horizontal = 12.dp)
    ) {
        // Storage source filter chips + Grid/List + Import .encv
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 8.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                StorageSourceType.entries.forEach { src ->
                    FilterChip(
                        selected = selectedSource == src,
                        onClick = { selectedSource = src },
                        label = { Text(src.label, style = CryptoBadgeTextStyle, maxLines = 1) },
                        modifier = Modifier.height(30.dp),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                            selectedLabelColor = MaterialTheme.colorScheme.primary
                        ),
                        border = FilterChipDefaults.filterChipBorder(
                            enabled = true,
                            selected = selectedSource == src,
                            borderColor = MaterialTheme.colorScheme.outline,
                            selectedBorderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)
                        )
                    )
                }
            }
            Row {
                IconButton(
                    onClick = { importEncvLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier.size(30.dp)
                ) {
                    Icon(
                        Icons.Rounded.FolderOpen,
                        contentDescription = "Import .encv file",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
                IconButton(
                    onClick = { isGridView = !isGridView },
                    modifier = Modifier.size(30.dp)
                ) {
                    Icon(
                        imageVector = if (isGridView) Icons.Rounded.ViewAgenda else Icons.Rounded.GridView,
                        contentDescription = "Switch layout",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        statusMessage?.let { msg ->
            VaultCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp),
                containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        msg,
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        "OK",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .clickable { statusMessage = null }
                            .padding(start = 8.dp)
                    )
                }
            }
        }

        if (selectedSource != StorageSourceType.LOCAL_VAULT) {
            VaultCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        Icons.Rounded.CloudOff,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(30.dp)
                    )
                    Text(
                        text = "${selectedSource.label} Adapter Ready",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                    )
                    Text(
                        text = "Direct HTTPS Range client (bytes=0-16459 header thumbnails + 256 KB stream chunks) is built in. Connect your OAuth2 token or WebDAV/S3 HTTPS endpoint to browse remote .encv containers with zero relay server.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else if (isLoading) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(strokeWidth = 2.dp)
            }
        } else if (items.isEmpty()) {
            VaultCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        Icons.Rounded.FolderZip,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(30.dp)
                    )
                    Text(
                        text = if (isDecoy) "Decoy Vault Empty" else "No Encrypted Files Yet",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                    )
                    Text(
                        text = "Open the Encrypt tab to choose multiple files of any format and encrypt them one by one or combined into a folder.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else if (isGridView) {
            LazyVerticalGrid(
                columns = GridCells.Adaptive(minSize = 152.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(bottom = 16.dp)
            ) {
                items(items, key = { it.id }) { item ->
                    GalleryGridCard(
                        item = item,
                        privacyBlur = privacyBlur,
                        onOpen = { openItem(item) },
                        onExtract = {
                            if (item.header?.metadata?.mode == ContainerMode.BUNDLE_FOLDER) {
                                openItem(item)
                            } else {
                                pendingSingleExtract = item to null
                                saveSingleLauncher.launch(item.header?.metadata?.originalName ?: "decrypted.bin")
                            }
                        },
                        onDelete = { itemToDelete = item }
                    )
                }
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(bottom = 16.dp)
            ) {
                items(items, key = { it.id }) { item ->
                    GalleryListRow(
                        item = item,
                        onOpen = { openItem(item) },
                        onExtract = {
                            if (item.header?.metadata?.mode == ContainerMode.BUNDLE_FOLDER) {
                                openItem(item)
                            } else {
                                pendingSingleExtract = item to null
                                saveSingleLauncher.launch(item.header?.metadata?.originalName ?: "decrypted.bin")
                            }
                        },
                        onDelete = { itemToDelete = item }
                    )
                }
            }
        }
    }

    // Encrypted Folder Bundle Viewer / Single-Entry Extractor
    if (openBundleItem != null && openBundleManifest != null) {
        val bundleItem = openBundleItem!!
        val manifest = openBundleManifest!!
        AlertDialog(
            onDismissRequest = {
                openBundleItem = null
                openBundleManifest = null
            },
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Column {
                    Text(manifest.folderName, style = MaterialTheme.typography.titleLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(
                        "${manifest.entries.size} encrypted entries • tap any file to extract only its chunks",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            text = {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(220.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    items(manifest.entries) { entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                                .clickable {
                                    openBundleItem = null
                                    openBundleManifest = null
                                    pendingSingleExtract = bundleItem to entry
                                    saveSingleLauncher.launch(entry.relativePath.substringAfterLast('/'))
                                }
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(Icons.Rounded.InsertDriveFile, contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary)
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(entry.relativePath, style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${entry.mimeType.substringAfter('/')} • ${formatBytes(entry.sizeBytes)}", style = CryptoBadgeTextStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Icon(Icons.Rounded.Download, contentDescription = "Extract file", modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            },
            dismissButton = {
                OutlinedButton(onClick = {
                    openBundleItem = null
                    openBundleManifest = null
                }) { Text("Close") }
            },
            confirmButton = {
                Button(onClick = {
                    openBundleItem = null
                    openBundleManifest = null
                    pendingFolderExtract = bundleItem to manifest
                    saveFolderLauncher.launch(null)
                }) {
                    Text("Extract All")
                }
            }
        )
    }

    // Delete confirmation
    itemToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { itemToDelete = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete Encrypted Container?") },
            text = {
                Text(
                    "Permanently remove \"${target.header?.metadata?.originalName ?: target.opaqueFileName}\" from this vault? This cannot be undone.",
                    style = MaterialTheme.typography.bodySmall
                )
            },
            dismissButton = {
                TextButton(onClick = { itemToDelete = null }) { Text("Cancel") }
            },
            confirmButton = {
                Button(onClick = {
                    itemToDelete = null
                    scope.launch {
                        localStore.deleteItem(target.id)
                        reload()
                    }
                }) { Text("Delete") }
            }
        )
    }
}

@Composable
private fun GalleryGridCard(
    item: VaultItemDescriptor,
    privacyBlur: Boolean,
    onOpen: () -> Unit,
    onExtract: () -> Unit,
    onDelete: () -> Unit
) {
    val meta = item.header?.metadata
    val thumbBitmap = remember(item.id, meta?.thumbnailWebp?.size) {
        RamThumbnailLoader.getOrDecode(item.id, meta?.thumbnailWebp)
    }
    val isVideo = meta?.mimeType?.startsWith("video/") == true
    val isAudio = meta?.mimeType?.startsWith("audio/") == true
    val isFolder = meta?.mode == ContainerMode.BUNDLE_FOLDER

    VaultCard(modifier = Modifier.fillMaxWidth(), onClick = onOpen) {
        Column {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(1.45f)
                    .background(MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center
            ) {
                if (thumbBitmap != null) {
                    Image(
                        bitmap = thumbBitmap.asImageBitmap(),
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .fillMaxSize()
                            .then(if (privacyBlur) Modifier.blur(18.dp) else Modifier)
                    )
                } else {
                    Icon(
                        imageVector = when {
                            isFolder -> Icons.Rounded.FolderZip
                            isVideo -> Icons.Rounded.PlayCircle
                            isAudio -> Icons.Rounded.MusicNote
                            else -> Icons.Rounded.Description
                        },
                        contentDescription = null,
                        tint = if (isFolder) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(30.dp)
                    )
                }

                if (isVideo && thumbBitmap != null) {
                    Icon(
                        Icons.Rounded.PlayCircle,
                        contentDescription = null,
                        tint = Color.White.copy(alpha = 0.92f),
                        modifier = Modifier.size(30.dp)
                    )
                }

                if (meta != null && (meta.durationMs > 0L || isFolder)) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(5.dp)
                            .clip(RoundedCornerShape(5.dp))
                            .background(Color.Black.copy(alpha = 0.65f))
                            .padding(horizontal = 5.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = if (isFolder) "${meta.itemCount} files" else formatDuration(meta.durationMs),
                            style = CryptoBadgeTextStyle,
                            color = Color.White
                        )
                    }
                }
            }

            Column(modifier = Modifier.padding(8.dp)) {
                Text(
                    text = meta?.originalName ?: item.opaqueFileName,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${formatBytes(item.encryptedSizeBytes)} • ${meta?.engineUsed ?: "AES"}",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Row {
                        IconButton(onClick = onExtract, modifier = Modifier.size(24.dp)) {
                            Icon(Icons.Rounded.Download, contentDescription = "Extract", modifier = Modifier.size(15.dp), tint = MaterialTheme.colorScheme.primary)
                        }
                        IconButton(onClick = onDelete, modifier = Modifier.size(24.dp)) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", modifier = Modifier.size(15.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GalleryListRow(
    item: VaultItemDescriptor,
    onOpen: () -> Unit,
    onExtract: () -> Unit,
    onDelete: () -> Unit
) {
    val meta = item.header?.metadata
    val isFolder = meta?.mode == ContainerMode.BUNDLE_FOLDER
    VaultCard(modifier = Modifier.fillMaxWidth(), onClick = onOpen) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (isFolder) Icons.Rounded.FolderZip else Icons.Rounded.InsertDriveFile,
                contentDescription = null,
                tint = if (isFolder) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(22.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = meta?.originalName ?: item.opaqueFileName,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = formatBytes(item.encryptedSizeBytes),
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (isFolder) {
                        StatusPill("${meta?.itemCount ?: 0} items", MaterialTheme.colorScheme.secondary, showDot = false)
                    }
                    StatusPill(meta?.engineUsed ?: "AES", MaterialTheme.colorScheme.primary, showDot = false)
                }
            }
            IconButton(onClick = onExtract, modifier = Modifier.size(30.dp)) {
                Icon(Icons.Rounded.Download, contentDescription = "Extract", modifier = Modifier.size(17.dp), tint = MaterialTheme.colorScheme.primary)
            }
            IconButton(onClick = onDelete, modifier = Modifier.size(30.dp)) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", modifier = Modifier.size(17.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
