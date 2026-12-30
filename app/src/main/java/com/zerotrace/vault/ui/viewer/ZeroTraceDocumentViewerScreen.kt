package com.zerotrace.vault.ui.viewer

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.zerotrace.vault.core.security.FlagSecureEffect
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.data.container.EncvExtractor
import com.zerotrace.vault.data.drive.CloudVaultRepository
import com.zerotrace.vault.data.drive.LocalVaultStorageProvider
import com.zerotrace.vault.data.drive.StorageSourceType
import com.zerotrace.vault.data.drive.VaultItemDescriptor
import com.zerotrace.vault.ui.components.formatBytes
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.xml.sax.InputSource
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.StringReader
import java.util.Locale
import java.util.UUID
import java.util.zip.ZipInputStream
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

enum class PreviewKind {
    IMAGE,
    PDF,
    DOCX,
    HTML,
    TEXT
}

object DocumentPreviewSupport {
    private const val MAX_PREVIEW_BYTES = 20L * 1024L * 1024L // 20 MiB safety cap for in-app preview

    private val IMAGE_EXTS = setOf("jpg", "jpeg", "png", "webp", "gif", "bmp")
    private val HTML_EXTS = setOf("html", "htm")
    private val TEXT_EXTS = setOf(
        "txt", "md", "json", "csv", "xml", "log",
        "kt", "java", "py", "js", "ts", "css", "yaml", "yml", "ini", "conf", "sql"
    )

    fun classify(mimeType: String, fileName: String): PreviewKind? {
        val mime = mimeType.lowercase(Locale.US)
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.US)
        return when {
            mime.startsWith("image/") || ext in IMAGE_EXTS -> PreviewKind.IMAGE
            mime == "application/pdf" || ext == "pdf" -> PreviewKind.PDF
            ext == "docx" || mime.contains("wordprocessingml.document") -> PreviewKind.DOCX
            mime == "text/html" || ext in HTML_EXTS -> PreviewKind.HTML
            mime.startsWith("text/") || mime == "application/json" || mime == "application/xml" || ext in TEXT_EXTS -> PreviewKind.TEXT
            else -> null
        }
    }

    fun isPreviewable(mimeType: String, fileName: String): Boolean = classify(mimeType, fileName) != null

    fun maxPreviewBytes(): Long = MAX_PREVIEW_BYTES
}

private sealed interface ViewerState {
    data object Loading : ViewerState
    data class Error(val message: String) : ViewerState
    data class ImageReady(val bitmap: Bitmap) : ViewerState
    data class TextReady(val content: String, val monospace: Boolean) : ViewerState
    data class HtmlReady(val html: String) : ViewerState
    data class PdfReady(val tempFile: File, val renderer: PdfRenderer, val pfd: ParcelFileDescriptor) : ViewerState
}

/**
 * Zero-trace in-app document & image previewer for encrypted `.encv` containers
 * across Local Vault, Google Drive (`drive.file`), and WebDAV / S3-compatible HTTPS storage.
 *
 * - Enforces FLAG_SECURE screenshot/recording block.
 * - Decrypts TXT, JSON, CSV, HTML, DOCX, and images strictly in RAM.
 * - PDFs use a private cache file that is securely wiped/deleted on close.
 * - HTML renders in a locked-down WebView with JavaScript and external network blocked.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ZeroTraceDocumentViewerScreen(
    item: VaultItemDescriptor,
    cloudRepository: CloudVaultRepository,
    onClose: () -> Unit,
    onPanicLock: () -> Unit
) {
    FlagSecureEffect(enabled = true)

    val context = LocalContext.current
    val isDecoy by VaultSessionManager.isDecoyMode.collectAsState()
    val header = item.header ?: run {
        onClose()
        return
    }
    val meta = header.metadata
    val previewKind = remember(meta.mimeType, meta.originalName) {
        DocumentPreviewSupport.classify(meta.mimeType, meta.originalName) ?: PreviewKind.TEXT
    }
    val localStorage = remember(isDecoy) { LocalVaultStorageProvider(context, isDecoy) }

    var state by remember(item.id, item.source) { mutableStateOf<ViewerState>(ViewerState.Loading) }
    var pdfPageIndex by remember(item.id, item.source) { mutableIntStateOf(0) }

    DisposableEffect(state) {
        val current = state
        onDispose {
            when (current) {
                is ViewerState.ImageReady -> {
                    if (!current.bitmap.isRecycled) current.bitmap.recycle()
                }
                is ViewerState.PdfReady -> {
                    runCatching { current.renderer.close() }
                    runCatching { current.pfd.close() }
                    runCatching { current.tempFile.delete() }
                }
                else -> Unit
            }
        }
    }

    LaunchedEffect(item.id, item.source) {
        if (header.plainSize > DocumentPreviewSupport.maxPreviewBytes()) {
            state = ViewerState.Error(
                "File is ${formatBytes(header.plainSize)} — exceeds the 20 MB in-app preview limit. " +
                    "Use Extract from the Vault menu to save it."
            )
            return@LaunchedEffect
        }

        val vmk = VaultSessionManager.borrowVmkCopy()
        if (vmk == null) {
            state = ViewerState.Error("Vault is locked.")
            return@LaunchedEffect
        }

        state = withContext(Dispatchers.IO) {
            var plainBytes: ByteArray? = null
            try {
                val provider = if (item.source == StorageSourceType.LOCAL_VAULT) {
                    localStorage
                } else {
                    cloudRepository.getConfiguredProvider(item.source)
                        ?: return@withContext ViewerState.Error("${item.source.label} is not connected.")
                }

                val out = ByteArrayOutputStream(header.plainSize.toInt().coerceIn(256, 20 * 1024 * 1024))
                val reader = EncvExtractor.RangeReader { s, e -> provider.readByteRange(item.id, s, e) }
                EncvExtractor.extractPlainRange(header, vmk, reader, 0L, header.plainSize, out)
                plainBytes = out.toByteArray()

                when (previewKind) {
                    PreviewKind.IMAGE -> {
                        val bmp = BitmapFactory.decodeByteArray(plainBytes, 0, plainBytes.size)
                            ?: return@withContext ViewerState.Error("Unable to decode image.")
                        ViewerState.ImageReady(bmp)
                    }
                    PreviewKind.TEXT -> {
                        val text = String(plainBytes, Charsets.UTF_8)
                        val ext = meta.originalName.substringAfterLast('.', "").lowercase(Locale.US)
                        val isMono = ext in setOf("json", "csv", "xml", "log", "kt", "java", "py", "js", "ts", "css", "yaml", "yml", "sql")
                        ViewerState.TextReady(text, monospace = isMono)
                    }
                    PreviewKind.HTML -> {
                        ViewerState.HtmlReady(String(plainBytes, Charsets.UTF_8))
                    }
                    PreviewKind.DOCX -> {
                        val text = extractDocxPlainText(plainBytes)
                            ?: return@withContext ViewerState.Error("Unable to parse DOCX document content.")
                        ViewerState.TextReady(text, monospace = false)
                    }
                    PreviewKind.PDF -> {
                        val tmpDir = File(context.cacheDir, "doc_preview_tmp").apply { mkdirs() }
                        val tmpFile = File(tmpDir, "preview_${UUID.randomUUID()}.pdf")
                        FileOutputStream(tmpFile).use { it.write(plainBytes) }
                        val pfd = ParcelFileDescriptor.open(tmpFile, ParcelFileDescriptor.MODE_READ_ONLY)
                        val renderer = PdfRenderer(pfd)
                        ViewerState.PdfReady(tmpFile, renderer, pfd)
                    }
                }
            } catch (t: Throwable) {
                ViewerState.Error("Preview failed: ${t.message ?: t::class.simpleName}")
            } finally {
                plainBytes?.let { RamZeroizer.zero(it) }
                RamZeroizer.zero(vmk)
            }
        }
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
                navigationIcon = {
                    IconButton(onClick = onClose) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                    }
                },
                title = {
                    Column {
                        Text(
                            text = meta.originalName,
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "${previewKind.name} • ${formatBytes(header.plainSize)} • Zero-Trace",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onPanicLock) {
                        Icon(
                            Icons.Rounded.Lock,
                            contentDescription = "Panic lock",
                            tint = MaterialTheme.colorScheme.error
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .navigationBarsPadding(),
            contentAlignment = Alignment.Center
        ) {
            when (val cur = state) {
                is ViewerState.Loading -> {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        CircularProgressIndicator(strokeWidth = 2.dp)
                        Text(
                            "Decrypting into RAM…",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                is ViewerState.Error -> {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            cur.message,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error
                        )
                        TextButton(onClick = onClose) { Text("Back to Vault") }
                    }
                }
                is ViewerState.ImageReady -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(Color.Black),
                        contentAlignment = Alignment.Center
                    ) {
                        Image(
                            bitmap = cur.bitmap.asImageBitmap(),
                            contentDescription = meta.originalName,
                            contentScale = ContentScale.Fit,
                            modifier = Modifier.fillMaxSize()
                        )
                    }
                }
                is ViewerState.TextReady -> {
                    SelectionContainer {
                        Text(
                            text = cur.content.ifBlank { "(Empty document)" },
                            style = MaterialTheme.typography.bodySmall.copy(
                                fontFamily = if (cur.monospace) FontFamily.Monospace else FontFamily.Default,
                                fontSize = 13.sp,
                                lineHeight = 19.sp
                            ),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                                .padding(14.dp)
                        )
                    }
                }
                is ViewerState.HtmlReady -> {
                    LockedHtmlWebView(html = cur.html)
                }
                is ViewerState.PdfReady -> {
                    val pageCount = cur.renderer.pageCount
                    val safeIdx = pdfPageIndex.coerceIn(0, (pageCount - 1).coerceAtLeast(0))
                    var pageBitmap by remember(safeIdx, cur.renderer) { mutableStateOf<Bitmap?>(null) }

                    DisposableEffect(safeIdx, cur.renderer) {
                        val rendered = if (pageCount > 0) {
                            runCatching {
                                cur.renderer.openPage(safeIdx).use { page ->
                                    val w = (page.width * 2).coerceAtMost(2048)
                                    val h = (page.height * 2).coerceAtMost(2896)
                                    Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { bmp ->
                                        bmp.eraseColor(android.graphics.Color.WHITE)
                                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                                    }
                                }
                            }.getOrNull()
                        } else null
                        pageBitmap = rendered
                        onDispose {
                            if (rendered != null && !rendered.isRecycled) rendered.recycle()
                        }
                    }

                    Column(modifier = Modifier.fillMaxSize()) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .background(Color(0xFFE2E8F0)),
                            contentAlignment = Alignment.Center
                        ) {
                            val bmp = pageBitmap
                            if (bmp != null) {
                                Image(
                                    bitmap = bmp.asImageBitmap(),
                                    contentDescription = "PDF page ${safeIdx + 1}",
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(8.dp)
                                )
                            } else {
                                CircularProgressIndicator(strokeWidth = 2.dp)
                            }
                        }
                        Surface(
                            tonalElevation = 1.dp,
                            color = MaterialTheme.colorScheme.surface,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                IconButton(
                                    enabled = safeIdx > 0,
                                    onClick = { pdfPageIndex = safeIdx - 1 }
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowLeft, contentDescription = "Previous page")
                                }
                                Text(
                                    text = if (pageCount > 0) "Page ${safeIdx + 1} of $pageCount" else "Empty PDF",
                                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium)
                                )
                                IconButton(
                                    enabled = safeIdx < pageCount - 1,
                                    onClick = { pdfPageIndex = safeIdx + 1 }
                                ) {
                                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = "Next page")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun LockedHtmlWebView(html: String) {
    AndroidView(
        modifier = Modifier.fillMaxSize(),
        factory = { ctx ->
            WebView(ctx).apply {
                settings.javaScriptEnabled = false
                settings.allowFileAccess = false
                settings.allowContentAccess = false
                settings.domStorageEnabled = false
                settings.blockNetworkLoads = true
                webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView?,
                        request: WebResourceRequest?
                    ): Boolean = true
                }
                loadDataWithBaseURL(null, html, "text/html", "UTF-8", null)
            }
        }
    )
}

/**
 * Pure-Kotlin, XXE-safe DOCX paragraph text extractor reading `word/document.xml` in RAM.
 */
private fun extractDocxPlainText(docxBytes: ByteArray): String? {
    var docXmlBytes: ByteArray? = null
    ZipInputStream(ByteArrayInputStream(docxBytes)).use { zip ->
        var entry = zip.nextEntry
        while (entry != null) {
            if (entry.name.equals("word/document.xml", ignoreCase = true)) {
                val buf = ByteArrayOutputStream()
                val tmp = ByteArray(8192)
                while (true) {
                    val n = zip.read(tmp)
                    if (n <= 0) break
                    buf.write(tmp, 0, n)
                    if (buf.size() > 16 * 1024 * 1024) break
                }
                docXmlBytes = buf.toByteArray()
                break
            }
            zip.closeEntry()
            entry = zip.nextEntry
        }
    }
    val xml = docXmlBytes?.toString(Charsets.UTF_8) ?: return null
    val factory = DocumentBuilderFactory.newInstance().apply {
        isNamespaceAware = true
        isExpandEntityReferences = false
        runCatching { setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
        runCatching { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
        runCatching { setFeature("http://xml.org/sax/features/external-general-entities", false) }
        runCatching { setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
    }
    val doc = factory.newDocumentBuilder().parse(InputSource(StringReader(xml)))
    val paragraphs = doc.getElementsByTagNameNS("*", "p")
    val out = StringBuilder()
    for (i in 0 until paragraphs.length) {
        val pNode = paragraphs.item(i) as? org.w3c.dom.Element ?: continue
        val runs = pNode.getElementsByTagNameNS("*", "t")
        if (runs.length == 0) continue
        val line = StringBuilder()
        for (j in 0 until runs.length) {
            line.append(runs.item(j)?.textContent.orEmpty())
        }
        if (line.isNotEmpty()) {
            out.append(line).append("\n\n")
        }
    }
    return out.toString().trim()
}
