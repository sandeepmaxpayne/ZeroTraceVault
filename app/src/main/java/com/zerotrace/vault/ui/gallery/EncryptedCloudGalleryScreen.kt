package com.zerotrace.vault.ui.gallery

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MusicNote
import androidx.compose.material.icons.rounded.PlayCircle
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.ViewAgenda
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.documentfile.provider.DocumentFile
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.container.ContainerMode
import com.zerotrace.vault.data.container.EncvBundleCodec
import com.zerotrace.vault.data.container.EncvChunkEncryptor
import com.zerotrace.vault.data.container.EncvExtractor
import com.zerotrace.vault.data.container.EncvFormat
import com.zerotrace.vault.data.container.EncvHeader
import com.zerotrace.vault.data.container.EncvHeaderParser
import com.zerotrace.vault.data.container.EncvKeyFooter
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.LocalVaultStorageProvider
import com.zerotrace.vault.data.drive.StorageProvider
import com.zerotrace.vault.data.drive.StorageSourceType
import com.zerotrace.vault.data.drive.VaultItemDescriptor
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.components.formatBytes
import com.zerotrace.vault.ui.components.formatDuration
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import com.zerotrace.vault.ui.viewer.DocumentPreviewSupport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * Encrypted Cloud & Local Vault Gallery with storage chips (Local | Google Drive | WebDAV/S3),
 * RAM-only thumbnails, Privacy Blur, folder bundle inspection, single-entry random-access
 * decryption, self-contained `.encv` (`ECKEYF01`) export/import cross-install unlock,
 * and instant handoff to ZeroTracePlayerScreen for video/audio.
 */
@Composable
fun EncryptedCloudGalleryScreen(
    refreshToken: Int,
    keyManager: VaultKeyManager,
    cloudRepository: CloudVaultRepository,
    selectedSource: StorageSourceType = StorageSourceType.LOCAL_VAULT,
    onSelectedSourceChange: (StorageSourceType) -> Unit = {},
    isPro: Boolean = false,
    onRequestProUpgrade: (reason: String?) -> Unit = {},
    onOpenCloudSettings: () -> Unit = {},
    onPlayMedia: (VaultItemDescriptor) -> Unit,
    onPreviewDocument: (VaultItemDescriptor) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isDecoy by VaultSessionManager.isDecoyMode.collectAsState()
    val privacyBlur by VaultSessionManager.privacyBlurEnabled.collectAsState()
    val cloudCfg by cloudRepository.cloudStore.config.collectAsState()

    var isGridView by remember { mutableStateOf(true) }
    var items by remember { mutableStateOf<List<VaultItemDescriptor>>(emptyList()) }
    var isLoading by remember { mutableStateOf(false) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var streamingGateItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }

    // Bundle folder dialog state (owns optional foreignVmk unwrapped from ECKEYF01 footer)
    var openBundleItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }
    var openBundleManifest by remember { mutableStateOf<EncvBundleCodec.BundleManifest?>(null) }
    var openBundleForeignVmk by remember { mutableStateOf<ByteArray?>(null) }

    // Pending SAF extraction target (3rd element = optional owned foreignVmk)
    var pendingSingleExtract by remember {
        mutableStateOf<Triple<VaultItemDescriptor, EncvBundleCodec.BundleEntry?, ByteArray?>?>(null)
    }
    var pendingFolderExtract by remember {
        mutableStateOf<Triple<VaultItemDescriptor, EncvBundleCodec.BundleManifest, ByteArray?>?>(null)
    }

    // Pending self-contained .encv export target
    var pendingExportEncv by remember { mutableStateOf<VaultItemDescriptor?>(null) }

    // Unlock self-contained .encv dialog state
    var unlockTargetItem by remember { mutableStateOf<VaultItemDescriptor?>(null) }
    var unlockCredential by remember { mutableStateOf("") }
    var unlockCredentialVisible by remember { mutableStateOf(false) }
    var unlockInProgress by remember { mutableStateOf(false) }
    var unlockError by remember { mutableStateOf<String?>(null) }

    // Unlocked single-file foreign session waiting for user confirmation to save
    var unlockedForeignSession by remember {
        mutableStateOf<Triple<VaultItemDescriptor, ByteArray, EncvHeader>?>(null)
    }

    // Delete confirm dialog
    var itemToDelete by remember { mutableStateOf<VaultItemDescriptor?>(null) }

    val localStore = remember(isDecoy) { LocalVaultStorageProvider(context, isDecoy) }

    suspend fun resolveProviderFor(source: StorageSourceType): StorageProvider? =
        if (source == StorageSourceType.LOCAL_VAULT) localStore
        else cloudRepository.getConfiguredProvider(source)

    val isSelectedCloudConfigured = when (selectedSource) {
        StorageSourceType.LOCAL_VAULT -> true
        StorageSourceType.GOOGLE_DRIVE -> cloudCfg.driveConnected
        StorageSourceType.WEBDAV_S3 -> cloudCfg.isRemoteConfigured
    }

    fun zeroForeignSession() {
        unlockedForeignSession?.let { RamZeroizer.zero(it.second) }
        unlockedForeignSession = null
    }

    fun closeBundleDialog(zeroForeignVmk: Boolean) {
        if (zeroForeignVmk) {
            openBundleForeignVmk?.let { RamZeroizer.zero(it) }
        }
        openBundleItem = null
        openBundleManifest = null
        openBundleForeignVmk = null
    }

    DisposableEffect(Unit) {
        onDispose {
            openBundleForeignVmk?.let { RamZeroizer.zero(it) }
            unlockedForeignSession?.let { RamZeroizer.zero(it.second) }
            pendingSingleExtract?.third?.let { RamZeroizer.zero(it) }
            pendingFolderExtract?.third?.let { RamZeroizer.zero(it) }
        }
    }

    suspend fun reload(): List<VaultItemDescriptor> {
        if (!isSelectedCloudConfigured) {
            items = emptyList()
            return emptyList()
        }
        isLoading = true
        val vmk = VaultSessionManager.borrowVmkCopy()
        var loaded: List<VaultItemDescriptor> = emptyList()
        if (vmk != null) {
            loaded = try {
                runCatching {
                    if (selectedSource == StorageSourceType.LOCAL_VAULT) {
                        localStore.listDecryptedHeaders(vmk)
                    } else {
                        cloudRepository.listDecryptedRemoteItems(selectedSource, vmk)
                    }
                }.getOrElse {
                    statusMessage = "Failed to load ${selectedSource.label}: ${it.message}"
                    emptyList()
                }
            } finally {
                RamZeroizer.zero(vmk)
            }
            items = loaded
        }
        isLoading = false
        return loaded
    }

    LaunchedEffect(selectedSource, refreshToken, isDecoy, cloudCfg.driveConnected, cloudCfg.driveFolderName, cloudCfg.remoteEndpointUrl, cloudCfg.remoteFolderName, cloudCfg.remoteProtocol) {
        reload()
    }

    // SAF CreateDocument for single file decryption (supports local & remote providers + foreignVmk)
    val saveSingleLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { destUri: Uri? ->
        val pending = pendingSingleExtract
        pendingSingleExtract = null
        if (pending == null) return@rememberLauncherForActivityResult
        val (item, bundleEntry, foreignVmk) = pending
        if (destUri == null) {
            foreignVmk?.let { RamZeroizer.zero(it) }
            return@rememberLauncherForActivityResult
        }
        val vmk = foreignVmk ?: VaultSessionManager.borrowVmkCopy()
            ?: return@rememberLauncherForActivityResult
        val header = item.header ?: run { RamZeroizer.zero(vmk); return@rememberLauncherForActivityResult }
        scope.launch {
            statusMessage = "Decrypting…"
            val msg = withContext(Dispatchers.IO) {
                try {
                    val provider = resolveProviderFor(item.source)
                        ?: error("${item.source.label} is not connected.")
                    val reader = EncvExtractor.RangeReader { s, e -> provider.readByteRange(item.id, s, e) }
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

    // SAF OpenDocumentTree for extracting entire folder bundle (supports active or owned foreignVmk)
    val saveFolderLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri: Uri? ->
        val pending = pendingFolderExtract
        pendingFolderExtract = null
        if (pending == null) return@rememberLauncherForActivityResult
        val (item, manifest, foreignVmk) = pending
        if (treeUri == null) {
            foreignVmk?.let { RamZeroizer.zero(it) }
            return@rememberLauncherForActivityResult
        }
        val vmk = foreignVmk ?: VaultSessionManager.borrowVmkCopy()
            ?: return@rememberLauncherForActivityResult
        val header = item.header ?: run { RamZeroizer.zero(vmk); return@rememberLauncherForActivityResult }
        scope.launch {
            statusMessage = "Extracting folder (${manifest.entries.size} files)…"
            val msg = withContext(Dispatchers.IO) {
                try {
                    val rootDoc = DocumentFile.fromTreeUri(context, treeUri)
                        ?: error("Cannot access chosen folder")
                    val folderDoc = rootDoc.createDirectory(manifest.folderName) ?: rootDoc
                    val provider = resolveProviderFor(item.source)
                        ?: error("${item.source.label} is not connected.")
                    val reader = EncvExtractor.RangeReader { s, e -> provider.readByteRange(item.id, s, e) }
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

    // SAF CreateDocument to export a self-contained .encv container (with ECKEYF01 footer)
    val exportEncvLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destUri: Uri? ->
        val item = pendingExportEncv
        pendingExportEncv = null
        if (destUri == null || item == null) return@rememberLauncherForActivityResult
        scope.launch {
            statusMessage = "Exporting self-contained .encv…"
            val msg = withContext(Dispatchers.IO) {
                runCatching {
                    val portableKey = if (!isDecoy) keyManager.exportPortableKeyJson() else null
                    val selfContained = if (item.source == StorageSourceType.LOCAL_VAULT) {
                        val srcFile = localStore.getFile(item.id)
                        context.contentResolver.openOutputStream(destUri)?.use { out ->
                            EncvKeyFooter.copyAsSelfContained(srcFile, out, portableKey)
                        } ?: error("Unable to open destination file")
                    } else {
                        val provider = resolveProviderFor(item.source)
                            ?: error("${item.source.label} is not connected.")
                        val hasFooter = item.hasKeyFooter || cloudRepository.hasRemoteKeyFooter(provider, item)
                        context.contentResolver.openOutputStream(destUri)?.use { out ->
                            var cursor = 0L
                            val step = 1024L * 1024L
                            while (cursor < item.encryptedSizeBytes) {
                                val end = minOf(cursor + step - 1L, item.encryptedSizeBytes - 1L)
                                val chunk = provider.readByteRange(item.id, cursor, end)
                                if (chunk.isEmpty()) break
                                out.write(chunk)
                                cursor += chunk.size
                            }
                            if (!hasFooter && portableKey != null) {
                                EncvKeyFooter.writeFooter(out, portableKey)
                                out.flush()
                                true
                            } else {
                                out.flush()
                                hasFooter
                            }
                        } ?: error("Unable to open destination file")
                    }
                    if (selfContained) {
                        "Exported self-contained .encv — decryptable after reinstall with your password or 12-word phrase."
                    } else {
                        "Exported .encv container."
                    }
                }.getOrElse { "Export failed: ${it.message}" }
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
                val (msg, importedName, needsFooterUnlock) = withContext(Dispatchers.IO) {
                    runCatching {
                        val dest = localStore.allocateNewContainerFile()
                        context.contentResolver.openInputStream(uri)?.use { input ->
                            localStore.openContainerOutputStream(dest).use { out -> input.copyTo(out) }
                        } ?: error("Cannot read selected .encv file")

                        val hasFooter = EncvKeyFooter.hasFooter(dest)
                        val sessionVmk = VaultSessionManager.borrowVmkCopy()
                        val parsedHeader = if (sessionVmk != null) {
                            try {
                                val hdrBytes = localStore.readByteRange(
                                    dest.name, 0L, (EncvFormat.HEADER_SIZE - 1).toLong()
                                )
                                EncvHeaderParser.parseHeader(hdrBytes, sessionVmk)
                            } catch (_: Throwable) {
                                null
                            } finally {
                                RamZeroizer.zero(sessionVmk)
                            }
                        } else {
                            null
                        }

                        when {
                            parsedHeader != null ->
                                Triple("Imported .encv container into Local Vault", dest.name, false)
                            hasFooter ->
                                Triple(
                                    "Imported self-contained .encv — enter its password or 12-word phrase to unlock.",
                                    dest.name,
                                    true
                                )
                            else ->
                                Triple(
                                    "Imported .encv (locked: encrypted with a different vault key and no ECKEYF01 footer).",
                                    dest.name,
                                    false
                                )
                        }
                    }.getOrElse { Triple("Import failed: ${it.message}", null, false) }
                }
                statusMessage = msg
                onSelectedSourceChange(StorageSourceType.LOCAL_VAULT)
                val refreshed = reload()
                if (needsFooterUnlock && importedName != null) {
                    refreshed.firstOrNull { it.id == importedName }?.let { importedItem ->
                        unlockCredential = ""
                        unlockCredentialVisible = false
                        unlockError = null
                        unlockTargetItem = importedItem
                    }
                }
            }
        }
    }

    fun openItem(item: VaultItemDescriptor) {
        val header = item.header
        if (header == null) {
            if (item.hasKeyFooter) {
                unlockCredential = ""
                unlockCredentialVisible = false
                unlockError = null
                unlockTargetItem = item
            } else {
                statusMessage = "This .encv belongs to another vault and does not include an ECKEYF01 key footer."
            }
            return
        }
        val meta = header.metadata
        when {
            meta.mode == ContainerMode.BUNDLE_FOLDER -> {
                val vmk = VaultSessionManager.borrowVmkCopy() ?: return
                scope.launch {
                    val manifest = withContext(Dispatchers.IO) {
                        try {
                            val provider = resolveProviderFor(item.source) ?: return@withContext null
                            val reader = EncvExtractor.RangeReader { s, e -> provider.readByteRange(item.id, s, e) }
                            EncvExtractor.readBundleManifest(header, vmk, reader)
                        } catch (_: Throwable) {
                            null
                        } finally {
                            RamZeroizer.zero(vmk)
                        }
                    }
                    if (manifest != null) {
                        openBundleForeignVmk?.let { RamZeroizer.zero(it) }
                        openBundleForeignVmk = null
                        openBundleItem = item
                        openBundleManifest = manifest
                    } else {
                        statusMessage = "Unable to read encrypted folder manifest"
                    }
                }
            }
            meta.mimeType.startsWith("video/") || meta.mimeType.startsWith("audio/") -> {
                if (isPro) {
                    onPlayMedia(item)
                } else {
                    streamingGateItem = item
                }
            }
            DocumentPreviewSupport.isPreviewable(meta.mimeType, meta.originalName) -> {
                onPreviewDocument(item)
            }
            else -> {
                pendingSingleExtract = Triple(item, null, null)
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
            Row(
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                StorageSourceType.entries.forEach { src ->
                    FilterChip(
                        selected = selectedSource == src,
                        onClick = { onSelectedSourceChange(src) },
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
                    onClick = { scope.launch { reload() } },
                    modifier = Modifier.size(30.dp)
                ) {
                    Icon(
                        Icons.Rounded.Refresh,
                        contentDescription = "Refresh vault",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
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

        if (!isSelectedCloudConfigured) {
            val isDrive = selectedSource == StorageSourceType.GOOGLE_DRIVE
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
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        Icons.Rounded.CloudOff,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(30.dp)
                    )
                    Text(
                        text = if (isDrive) "Connect Google Drive" else "Configure WebDAV / S3",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                    )
                    Text(
                        text = if (isDrive) {
                            "Uses least-privilege drive.file scope only — Zero-Trace Vault can access solely the encrypted .encv files inside your app-created folder (default ZeroTraceVault/). Zero plaintext or local copies kept."
                        } else {
                            "Connect Nextcloud, OwnCloud, Synology NAS, AWS S3, Cloudflare R2, Backblaze B2, or MinIO over HTTPS. Credentials are encrypted with Android Keystore AES-256-GCM."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                    Button(onClick = onOpenCloudSettings) {
                        Text("Configure ${selectedSource.label}")
                    }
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
                        showThumbnails = isPro,
                        canExport = item.header != null && !isDecoy,
                        onOpen = { openItem(item) },
                        onExport = {
                            val base = item.header?.metadata?.originalName
                                ?: item.opaqueFileName.removeSuffix(EncvFormat.FILE_EXTENSION)
                            pendingExportEncv = item
                            exportEncvLauncher.launch("${EncvChunkEncryptor.sanitizeFileName(base)}${EncvFormat.FILE_EXTENSION}")
                        },
                        onExtract = {
                            if (item.header == null || item.header.metadata.mode == ContainerMode.BUNDLE_FOLDER) {
                                openItem(item)
                            } else {
                                pendingSingleExtract = Triple(item, null, null)
                                saveSingleLauncher.launch(item.header.metadata.originalName)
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
                        canExport = item.header != null && !isDecoy,
                        onOpen = { openItem(item) },
                        onExport = {
                            val base = item.header?.metadata?.originalName
                                ?: item.opaqueFileName.removeSuffix(EncvFormat.FILE_EXTENSION)
                            pendingExportEncv = item
                            exportEncvLauncher.launch("${EncvChunkEncryptor.sanitizeFileName(base)}${EncvFormat.FILE_EXTENSION}")
                        },
                        onExtract = {
                            if (item.header == null || item.header.metadata.mode == ContainerMode.BUNDLE_FOLDER) {
                                openItem(item)
                            } else {
                                pendingSingleExtract = Triple(item, null, null)
                                saveSingleLauncher.launch(item.header.metadata.originalName)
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
            onDismissRequest = { closeBundleDialog(zeroForeignVmk = true) },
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
                                    val transferredVmk = openBundleForeignVmk
                                    closeBundleDialog(zeroForeignVmk = false)
                                    pendingSingleExtract = Triple(bundleItem, entry, transferredVmk)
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
                OutlinedButton(onClick = { closeBundleDialog(zeroForeignVmk = true) }) {
                    Text("Close")
                }
            },
            confirmButton = {
                Button(onClick = {
                    val transferredVmk = openBundleForeignVmk
                    closeBundleDialog(zeroForeignVmk = false)
                    pendingFolderExtract = Triple(bundleItem, manifest, transferredVmk)
                    saveFolderLauncher.launch(null)
                }) {
                    Text("Extract All")
                }
            }
        )
    }

    // Unlock Self-Contained .encv Dialog (cross-install decryption via ECKEYF01 footer)
    unlockTargetItem?.let { target ->
        AlertDialog(
            onDismissRequest = {
                if (!unlockInProgress) {
                    unlockCredential = ""
                    unlockError = null
                    unlockTargetItem = null
                }
            },
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Rounded.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Unlock Self-Contained .encv", style = MaterialTheme.typography.titleMedium)
                }
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "This file was exported from another vault install. Enter its original master password OR 12-word recovery phrase to decrypt it in RAM.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = unlockCredential,
                        onValueChange = {
                            unlockCredential = it
                            unlockError = null
                        },
                        enabled = !unlockInProgress,
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = false,
                        maxLines = 3,
                        label = {
                            Text("Password or 12-word recovery phrase", style = MaterialTheme.typography.bodySmall)
                        },
                        visualTransformation = if (unlockCredentialVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false
                        ),
                        trailingIcon = {
                            IconButton(onClick = { unlockCredentialVisible = !unlockCredentialVisible }) {
                                Icon(
                                    imageVector = if (unlockCredentialVisible) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = "Toggle visibility",
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    )
                    unlockError?.let { err ->
                        Text(
                            text = err,
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    if (unlockInProgress) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            Text("Verifying key via Argon2id…", style = CryptoBadgeTextStyle)
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !unlockInProgress,
                    onClick = {
                        unlockCredential = ""
                        unlockError = null
                        unlockTargetItem = null
                    }
                ) { Text("Cancel") }
            },
            confirmButton = {
                Button(
                    enabled = unlockCredential.isNotBlank() && !unlockInProgress,
                    onClick = {
                        val credChars = unlockCredential.toCharArray()
                        unlockInProgress = true
                        unlockError = null
                        scope.launch {
                            var unwrappedVmk: ByteArray? = null
                            var parsedHeader: EncvHeader? = null
                            var bundleManifest: EncvBundleCodec.BundleManifest? = null
                            val errMsg = withContext(Dispatchers.IO) {
                                try {
                                    val provider = resolveProviderFor(target.source)
                                        ?: return@withContext "${target.source.label} is not connected."
                                    val footerJson = if (target.source == StorageSourceType.LOCAL_VAULT) {
                                        EncvKeyFooter.readFooterJson(localStore.getFile(target.id))
                                    } else {
                                        cloudRepository.readRemoteFooterJson(provider, target)
                                    } ?: return@withContext "No valid ECKEYF01 key footer found."
                                    val vmk = EncvKeyFooter.unwrapVmkFromFooter(footerJson, credChars)
                                        ?: return@withContext "Password or 12-word phrase did not match this .encv file."
                                    val hdrBytes = provider.readByteRange(
                                        target.id, 0L, (EncvFormat.HEADER_SIZE - 1).toLong()
                                    )
                                    val header = try {
                                        EncvHeaderParser.parseHeader(hdrBytes, vmk)
                                    } catch (t: Throwable) {
                                        RamZeroizer.zero(vmk)
                                        return@withContext "Container header verification failed: ${t.message}"
                                    }
                                    if (header.metadata.mode == ContainerMode.BUNDLE_FOLDER) {
                                        val reader = EncvExtractor.RangeReader { s, e ->
                                            provider.readByteRange(target.id, s, e)
                                        }
                                        val manifest = try {
                                            EncvExtractor.readBundleManifest(header, vmk, reader)
                                        } catch (t: Throwable) {
                                            RamZeroizer.zero(vmk)
                                            return@withContext "Unable to read encrypted folder manifest: ${t.message}"
                                        }
                                        bundleManifest = manifest
                                    }
                                    unwrappedVmk = vmk
                                    parsedHeader = header
                                    null
                                } finally {
                                    RamZeroizer.zero(credChars)
                                }
                            }
                            unlockInProgress = false
                            if (errMsg != null || unwrappedVmk == null || parsedHeader == null) {
                                unwrappedVmk?.let { RamZeroizer.zero(it) }
                                unlockError = errMsg ?: "Unable to unlock container."
                            } else {
                                unlockCredential = ""
                                unlockCredentialVisible = false
                                unlockError = null
                                unlockTargetItem = null
                                val unlockedItem = target.copy(header = parsedHeader)
                                if (bundleManifest != null) {
                                    openBundleForeignVmk?.let { RamZeroizer.zero(it) }
                                    openBundleForeignVmk = unwrappedVmk
                                    openBundleItem = unlockedItem
                                    openBundleManifest = bundleManifest
                                } else {
                                    zeroForeignSession()
                                    unlockedForeignSession = Triple(unlockedItem, unwrappedVmk!!, parsedHeader!!)
                                }
                            }
                        }
                    }
                ) { Text("Unlock") }
            }
        )
    }

    // Unlocked single self-contained file prompt (save via SAF)
    unlockedForeignSession?.let { (unlockedItem, foreignVmk, header) ->
        val meta = header.metadata
        AlertDialog(
            onDismissRequest = { zeroForeignSession() },
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Text(
                    "Self-Contained File Unlocked",
                    style = MaterialTheme.typography.titleMedium
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        meta.originalName,
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "${meta.mimeType} • ${formatBytes(header.plainSize)} • ${meta.engineUsed}",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Tap Decrypt & Save to export the original file. The temporary key will be zeroed from RAM right after.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { zeroForeignSession() }) { Text("Cancel") }
            },
            confirmButton = {
                Button(onClick = {
                    unlockedForeignSession = null // Ownership transferred to pendingSingleExtract
                    pendingSingleExtract = Triple(unlockedItem, null, foreignVmk)
                    saveSingleLauncher.launch(meta.originalName)
                }) {
                    Text("Decrypt & Save")
                }
            }
        )
    }

    // Delete confirmation
    itemToDelete?.let { target ->
        val label = target.header?.metadata?.originalName
            ?: if (target.hasKeyFooter) "Self-Contained .encv" else target.opaqueFileName
        AlertDialog(
            onDismissRequest = { itemToDelete = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Delete Encrypted Container?") },
            text = {
                Text(
                    "Permanently remove \"$label\" from ${target.source.label}? This cannot be undone.",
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
                        val ok = withContext(Dispatchers.IO) {
                            runCatching {
                                resolveProviderFor(target.source)?.deleteItem(target.id) ?: false
                            }.getOrDefault(false)
                        }
                        if (!ok) {
                            statusMessage = "Could not delete \"$label\" from ${target.source.label}."
                        }
                        reload()
                    }
                }) { Text("Delete") }
            }
        )
    }
    // Free-tier streaming gate (always offers full-download decrypt as free alternative)
    streamingGateItem?.let { target ->
        val mediaName = target.header?.metadata?.originalName ?: target.opaqueFileName
        AlertDialog(
            onDismissRequest = { streamingGateItem = null },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Instant Streaming is a Pro Feature") },
            text = {
                Text(
                    "Upgrade to Zero-Trace Pro to stream \"$mediaName\" on-the-fly in RAM with zero disk writes. On the Free plan, you can always decrypt and save the full file to play offline.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            dismissButton = {
                OutlinedButton(
                    onClick = {
                        streamingGateItem = null
                        pendingSingleExtract = Triple(target, null, null)
                        saveSingleLauncher.launch(mediaName)
                    }
                ) {
                    Text("Decrypt & Save")
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        streamingGateItem = null
                        onRequestProUpgrade("Unlock Instant Encrypted Video & Audio Streaming with Pro")
                    }
                ) {
                    Text("Upgrade to Pro")
                }
            }
        )
    }
}

@Composable
private fun GalleryGridCard(
    item: VaultItemDescriptor,
    privacyBlur: Boolean,
    showThumbnails: Boolean,
    canExport: Boolean,
    onOpen: () -> Unit,
    onExport: () -> Unit,
    onExtract: () -> Unit,
    onDelete: () -> Unit
) {
    val meta = item.header?.metadata
    val isLockedForeign = item.header == null && item.hasKeyFooter
    val thumbBitmap = remember(item.id, meta?.thumbnailWebp?.size, showThumbnails) {
        if (showThumbnails) RamThumbnailLoader.getOrDecode(item.id, meta?.thumbnailWebp) else null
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
                            isLockedForeign -> Icons.Rounded.Lock
                            isFolder -> Icons.Rounded.FolderZip
                            isVideo -> Icons.Rounded.PlayCircle
                            isAudio -> Icons.Rounded.MusicNote
                            else -> Icons.Rounded.Description
                        },
                        contentDescription = null,
                        tint = if (isFolder || isLockedForeign) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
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

                if (isLockedForeign) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(5.dp)
                            .clip(RoundedCornerShape(5.dp))
                            .background(MaterialTheme.colorScheme.secondary.copy(alpha = 0.9f))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = "Unlock",
                            style = CryptoBadgeTextStyle,
                            color = Color.White
                        )
                    }
                } else if (meta != null && (meta.durationMs > 0L || isFolder)) {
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
                    text = meta?.originalName
                        ?: if (isLockedForeign) "Self-Contained .encv (Locked)" else item.opaqueFileName,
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
                        text = if (isLockedForeign) {
                            "${formatBytes(item.encryptedSizeBytes)} • Tap to unlock"
                        } else {
                            "${formatBytes(item.encryptedSizeBytes)} • ${meta?.engineUsed ?: "AES"}"
                        },
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Row {
                        if (canExport) {
                            IconButton(onClick = onExport, modifier = Modifier.size(24.dp)) {
                                Icon(Icons.Rounded.UploadFile, contentDescription = "Export self-contained .encv", modifier = Modifier.size(15.dp), tint = MaterialTheme.colorScheme.secondary)
                            }
                        }
                        if (!isLockedForeign && item.header != null) {
                            IconButton(onClick = onExtract, modifier = Modifier.size(24.dp)) {
                                Icon(Icons.Rounded.Download, contentDescription = "Extract", modifier = Modifier.size(15.dp), tint = MaterialTheme.colorScheme.primary)
                            }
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
    canExport: Boolean,
    onOpen: () -> Unit,
    onExport: () -> Unit,
    onExtract: () -> Unit,
    onDelete: () -> Unit
) {
    val meta = item.header?.metadata
    val isLockedForeign = item.header == null && item.hasKeyFooter
    val isFolder = meta?.mode == ContainerMode.BUNDLE_FOLDER
    VaultCard(modifier = Modifier.fillMaxWidth(), onClick = onOpen) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = when {
                    isLockedForeign -> Icons.Rounded.Lock
                    isFolder -> Icons.Rounded.FolderZip
                    else -> Icons.Rounded.InsertDriveFile
                },
                contentDescription = null,
                tint = if (isFolder || isLockedForeign) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(22.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = meta?.originalName
                        ?: if (isLockedForeign) "Self-Contained .encv (Locked)" else item.opaqueFileName,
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
                    if (isLockedForeign) {
                        StatusPill("Unlock", MaterialTheme.colorScheme.secondary, showDot = false)
                    } else {
                        if (isFolder) {
                            StatusPill("${meta?.itemCount ?: 0} items", MaterialTheme.colorScheme.secondary, showDot = false)
                        }
                        StatusPill(meta?.engineUsed ?: "AES", MaterialTheme.colorScheme.primary, showDot = false)
                    }
                }
            }
            if (canExport) {
                IconButton(onClick = onExport, modifier = Modifier.size(30.dp)) {
                    Icon(Icons.Rounded.UploadFile, contentDescription = "Export self-contained .encv", modifier = Modifier.size(17.dp), tint = MaterialTheme.colorScheme.secondary)
                }
            }
            if (!isLockedForeign && item.header != null) {
                IconButton(onClick = onExtract, modifier = Modifier.size(30.dp)) {
                    Icon(Icons.Rounded.Download, contentDescription = "Extract", modifier = Modifier.size(17.dp), tint = MaterialTheme.colorScheme.primary)
                }
            }
            IconButton(onClick = onDelete, modifier = Modifier.size(30.dp)) {
                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", modifier = Modifier.size(17.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}
