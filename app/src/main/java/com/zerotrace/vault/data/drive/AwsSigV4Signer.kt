package com.zerotrace.vault.data.drive

import java.net.URLEncoder
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin AWS Signature Version 4 (SigV4) signer for S3-compatible HTTPS storage
 * (AWS S3, Cloudflare R2, Backblaze B2, MinIO, Wasabi, DigitalOcean Spaces).
 *
 * Zero AWS SDK dependency bloat; uses `UNSIGNED-PAYLOAD` so large encrypted `.encv`
 * streams upload cleanly without double-reading or buffering in RAM.
 */
object AwsSigV4Signer {
    const val UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"

    private val AMZ_DATE_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'", Locale.US).withZone(ZoneOffset.UTC)
    private val DATE_STAMP_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyyMMdd", Locale.US).withZone(ZoneOffset.UTC)

    data class SignedHeaders(
        val amzDate: String,
        val payloadHash: String,
        val authorization: String
    )

    fun signRequest(
        method: String,
        hostHeader: String,
        canonicalPath: String,
        queryParams: Map<String, String> = emptyMap(),
        region: String,
        accessKey: String,
        secretKey: String,
        payloadHash: String = UNSIGNED_PAYLOAD,
        extraSignedHeaders: Map<String, String> = emptyMap(),
        instant: Instant = Instant.now()
    ): SignedHeaders {
        val amzDate = AMZ_DATE_FMT.format(instant)
        val dateStamp = DATE_STAMP_FMT.format(instant)
        val cleanRegion = region.trim().ifBlank { "us-east-1" }

        val headersLower = sortedMapOf<String, String>()
        headersLower["host"] = hostHeader.trim()
        headersLower["x-amz-content-sha256"] = payloadHash
        headersLower["x-amz-date"] = amzDate
        extraSignedHeaders.forEach { (k, v) ->
            headersLower[k.lowercase(Locale.US).trim()] = v.trim().replace(Regex("\\s+"), " ")
        }

        val canonicalHeaders = headersLower.entries.joinToString("") { (k, v) -> "$k:$v\n" }
        val signedHeaderNames = headersLower.keys.joinToString(";")
        val canonicalQuery = queryParams.entries
            .map { (k, v) -> rfc3986Encode(k) to rfc3986Encode(v) }
            .sortedWith(compareBy({ it.first }, { it.second }))
            .joinToString("&") { (k, v) -> "$k=$v" }
        val normalizedUri = normalizeCanonicalUri(canonicalPath)

        val canonicalRequest = buildString {
            append(method.uppercase(Locale.US)).append('\n')
            append(normalizedUri).append('\n')
            append(canonicalQuery).append('\n')
            append(canonicalHeaders).append('\n')
            append(signedHeaderNames).append('\n')
            append(payloadHash)
        }

        val credentialScope = "$dateStamp/$cleanRegion/s3/aws4_request"
        val stringToSign = buildString {
            append("AWS4-HMAC-SHA256\n")
            append(amzDate).append('\n')
            append(credentialScope).append('\n')
            append(sha256Hex(canonicalRequest.toByteArray(Charsets.UTF_8)))
        }

        val signingKey = deriveSigningKey(secretKey, dateStamp, cleanRegion, "s3")
        val signature = hmacSha256(signingKey, stringToSign).toHex()
        val authorization = "AWS4-HMAC-SHA256 Credential=${accessKey.trim()}/$credentialScope, " +
            "SignedHeaders=$signedHeaderNames, Signature=$signature"

        return SignedHeaders(
            amzDate = amzDate,
            payloadHash = payloadHash,
            authorization = authorization
        )
    }

    internal fun normalizeCanonicalUri(rawPath: String): String {
        if (rawPath.isBlank() || rawPath == "/") return "/"
        val leadingSlash = rawPath.startsWith("/")
        val trailingSlash = rawPath.endsWith("/")
        val encoded = rawPath.trim('/').split('/').joinToString("/") { seg -> rfc3986Encode(seg) }
        return buildString {
            if (leadingSlash || encoded.isNotEmpty()) append('/')
            append(encoded)
            if (trailingSlash && encoded.isNotEmpty()) append('/')
        }
    }

    internal fun rfc3986Encode(value: String): String =
        URLEncoder.encode(value, "UTF-8")
            .replace("+", "%20")
            .replace("*", "%2A")
            .replace("%7E", "~")

    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()

    private fun deriveSigningKey(
        secretKey: String,
        dateStamp: String,
        region: String,
        service: String
    ): ByteArray {
        val kDate = hmacSha256("AWS4$secretKey".toByteArray(Charsets.UTF_8), dateStamp)
        val kRegion = hmacSha256(kDate, region)
        val kService = hmacSha256(kRegion, service)
        return hmacSha256(kService, "aws4_request")
    }

    private fun hmacSha256(key: ByteArray, data: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data.toByteArray(Charsets.UTF_8))
    }

    private fun ByteArray.toHex(): String = buildString(size * 2) {
        for (b in this@toHex) {
            val v = b.toInt() and 0xFF
            append(HEX[v ushr 4])
            append(HEX[v and 0x0F])
        }
    }

    private const val HEX = "0123456789abcdef"
}
