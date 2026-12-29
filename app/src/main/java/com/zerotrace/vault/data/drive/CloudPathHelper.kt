package com.zerotrace.vault.data.drive

import com.zerotrace.vault.data.container.EncvFormat
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.UUID
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element
import org.xml.sax.InputSource
import java.io.StringReader

/**
 * Pure-Kotlin helpers for safe cloud folder naming, opaque `.encv` filenames,
 * strict HTTPS validation, and XXE-safe WebDAV / S3 XML directory parsing.
 */
object CloudPathHelper {
    const val DEFAULT_CLOUD_FOLDER = "ZeroTraceVault"

    fun sanitizeFolderName(raw: String): String {
        val cleaned = raw.trim()
            .replace('\\', '/')
            .split('/')
            .map { seg ->
                seg.trim()
                    .replace(Regex("[^A-Za-z0-9._ -]"), "_")
                    .trim('.')
            }
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
        return cleaned.ifBlank { DEFAULT_CLOUD_FOLDER }
    }

    /**
     * Generates a random opaque `.encv` filename so cloud providers never learn
     * original file names (real names remain AEAD-encrypted inside the 16 KB header).
     */
    fun generateOpaqueEncvName(): String =
        "ztv_${UUID.randomUUID().toString().replace("-", "")}${EncvFormat.FILE_EXTENSION}"

    /**
     * Validates and normalizes a WebDAV or S3-compatible endpoint URL.
     * Enforces HTTPS strictly to match `usesCleartextTraffic="false"`.
     */
    fun normalizeHttpsEndpoint(raw: String): String {
        val trimmed = raw.trim().trimEnd('/')
        require(trimmed.startsWith("https://", ignoreCase = true)) {
            "Only HTTPS endpoints are allowed (must start with https://)"
        }
        val uri = runCatching { URI(trimmed) }.getOrNull()
            ?: throw IllegalArgumentException("Invalid HTTPS endpoint URL")
        require(!uri.host.isNullOrBlank()) { "Endpoint URL must contain a valid hostname" }
        require(uri.userInfo.isNullOrBlank()) {
            "Do not embed username/password in the URL; use the dedicated credential fields."
        }
        return trimmed
    }

    /**
     * Encodes each path segment per RFC 3986 while keeping `/` separators.
     */
    fun encodePathSegments(path: String): String =
        path.trim('/')
            .split('/')
            .filter { it.isNotBlank() }
            .joinToString("/") { seg ->
                URLEncoder.encode(seg, "UTF-8")
                    .replace("+", "%20")
                    .replace("%7E", "~")
            }

    /**
     * Parses a WebDAV `PROPFIND` (Depth: 1) multistatus XML response and returns only
     * `.encv` file entries inside the configured folder.
     */
    fun parseWebDavPropfindXml(
        xml: String,
        source: StorageSourceType = StorageSourceType.WEBDAV_S3
    ): List<VaultItemDescriptor> {
        if (xml.isBlank()) return emptyList()
        val doc = parseXmlSafe(xml) ?: return emptyList()
        val responses = doc.getElementsByTagNameNS("*", "response")
        val results = mutableListOf<VaultItemDescriptor>()
        for (i in 0 until responses.length) {
            val resp = responses.item(i) as? Element ?: continue
            val hrefRaw = firstChildTextNS(resp, "href") ?: continue
            val decodedPath = runCatching {
                val pathOnly = runCatching { URI(hrefRaw).rawPath }.getOrNull() ?: hrefRaw
                URLDecoder.decode(pathOnly, "UTF-8")
            }.getOrDefault(hrefRaw)
            if (decodedPath.endsWith("/")) continue
            val fileName = decodedPath.substringAfterLast('/')
            if (!fileName.endsWith(EncvFormat.FILE_EXTENSION, ignoreCase = true)) continue

            val sizeText = firstDescendantTextNS(resp, "getcontentlength")
            val sizeBytes = sizeText?.trim()?.toLongOrNull() ?: 0L
            results.add(
                VaultItemDescriptor(
                    id = fileName,
                    source = source,
                    opaqueFileName = fileName,
                    encryptedSizeBytes = sizeBytes.coerceAtLeast(0L)
                )
            )
        }
        return results
    }

    /**
     * Parses an S3 `ListObjectsV2` XML response and returns only `.encv` object entries.
     */
    fun parseS3ListObjectsXml(
        xml: String,
        prefix: String,
        source: StorageSourceType = StorageSourceType.WEBDAV_S3
    ): List<VaultItemDescriptor> {
        if (xml.isBlank()) return emptyList()
        val doc = parseXmlSafe(xml) ?: return emptyList()
        val cleanPrefix = prefix.trim('/')
        val contents = doc.getElementsByTagNameNS("*", "Contents")
        val results = mutableListOf<VaultItemDescriptor>()
        for (i in 0 until contents.length) {
            val node = contents.item(i) as? Element ?: continue
            val key = firstChildTextNS(node, "Key") ?: continue
            if (key.endsWith("/")) continue
            val relName = if (cleanPrefix.isNotBlank() && key.startsWith("$cleanPrefix/")) {
                key.removePrefix("$cleanPrefix/")
            } else {
                key.substringAfterLast('/')
            }
            if (!relName.endsWith(EncvFormat.FILE_EXTENSION, ignoreCase = true)) continue
            val sizeBytes = firstChildTextNS(node, "Size")?.trim()?.toLongOrNull() ?: 0L
            results.add(
                VaultItemDescriptor(
                    id = key,
                    source = source,
                    opaqueFileName = relName.substringAfterLast('/'),
                    encryptedSizeBytes = sizeBytes.coerceAtLeast(0L)
                )
            )
        }
        return results
    }

    private fun parseXmlSafe(xml: String) = runCatching {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            isExpandEntityReferences = false
            runCatching { setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) }
            runCatching { setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
            runCatching { setFeature("http://xml.org/sax/features/external-general-entities", false) }
            runCatching { setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
        }
        factory.newDocumentBuilder().parse(InputSource(StringReader(xml)))
    }.getOrNull()

    private fun firstChildTextNS(parent: Element, localName: String): String? {
        val list = parent.getElementsByTagNameNS("*", localName)
        return if (list.length > 0) list.item(0)?.textContent?.trim() else null
    }

    private fun firstDescendantTextNS(parent: Element, localName: String): String? =
        firstChildTextNS(parent, localName)
}
