package com.zerotrace.vault

import com.zerotrace.vault.data.drive.AwsSigV4Signer
import com.zerotrace.vault.data.drive.CloudPathHelper
import com.zerotrace.vault.data.drive.CloudVaultConfig
import com.zerotrace.vault.data.drive.RemoteProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class CloudStorageTest {

    @Test
    fun sanitizeFolderNameAndOpaqueEncvGeneration() {
        assertEquals("ZeroTraceVault", CloudPathHelper.sanitizeFolderName(""))
        assertEquals("ZeroTraceVault", CloudPathHelper.sanitizeFolderName("   ../..   "))
        assertEquals("My_Vault/Backups 2026", CloudPathHelper.sanitizeFolderName("My:Vault/Backups 2026/"))
        val opaque = CloudPathHelper.generateOpaqueEncvName()
        assertTrue(opaque.startsWith("ztv_"))
        assertTrue(opaque.endsWith(".encv"))
        assertEquals(41, opaque.length) // "ztv_" (4) + 32 hex + ".encv" (5)
    }

    @Test
    fun normalizeHttpsEndpointEnforcesHttpsAndNoEmbeddedCreds() {
        assertEquals(
            "https://cloud.example.com/dav",
            CloudPathHelper.normalizeHttpsEndpoint("  https://cloud.example.com/dav/  ")
        )
        assertThrowsIllegalArg { CloudPathHelper.normalizeHttpsEndpoint("http://cloud.example.com/dav") }
        assertThrowsIllegalArg { CloudPathHelper.normalizeHttpsEndpoint("https://user:pass@cloud.example.com/dav") }
        assertThrowsIllegalArg { CloudPathHelper.normalizeHttpsEndpoint("ftp://cloud.example.com") }
    }

    @Test
    fun cloudVaultConfigValidatesRequiredFieldsPerProtocol() {
        assertFalse(CloudVaultConfig(remoteProtocol = RemoteProtocol.WEBDAV, remoteEndpointUrl = "http://bad").isRemoteConfigured)
        assertTrue(CloudVaultConfig(remoteProtocol = RemoteProtocol.WEBDAV, remoteEndpointUrl = "https://nas.local/dav").isRemoteConfigured)
        assertFalse(
            CloudVaultConfig(
                remoteProtocol = RemoteProtocol.S3,
                remoteEndpointUrl = "https://s3.us-east-1.amazonaws.com",
                s3Bucket = "my-bucket"
            ).isRemoteConfigured
        )
        assertTrue(
            CloudVaultConfig(
                remoteProtocol = RemoteProtocol.S3,
                remoteEndpointUrl = "https://s3.us-east-1.amazonaws.com",
                s3Bucket = "my-bucket",
                s3AccessKey = "AKIAEXAMPLE",
                s3SecretKey = "SECRETEXAMPLE"
            ).isRemoteConfigured
        )
    }

    @Test
    fun awsSigV4ProducesDeterministicAuthorizationHeader() {
        val instant = Instant.parse("2026-12-29T12:00:00Z")
        val signed1 = AwsSigV4Signer.signRequest(
            method = "PUT",
            hostHeader = "s3.us-east-1.amazonaws.com",
            canonicalPath = "/my-bucket/ZeroTraceVault/ztv_abc.encv",
            region = "us-east-1",
            accessKey = "AKIAIOSFODNN7EXAMPLE",
            secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            extraSignedHeaders = mapOf("content-type" to "application/octet-stream"),
            instant = instant
        )
        val signed2 = AwsSigV4Signer.signRequest(
            method = "PUT",
            hostHeader = "s3.us-east-1.amazonaws.com",
            canonicalPath = "/my-bucket/ZeroTraceVault/ztv_abc.encv",
            region = "us-east-1",
            accessKey = "AKIAIOSFODNN7EXAMPLE",
            secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            extraSignedHeaders = mapOf("content-type" to "application/octet-stream"),
            instant = instant
        )
        assertEquals("20261229T120000Z", signed1.amzDate)
        assertEquals("UNSIGNED-PAYLOAD", signed1.payloadHash)
        assertEquals(signed1.authorization, signed2.authorization)
        assertTrue(
            signed1.authorization.startsWith(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261229/us-east-1/s3/aws4_request, " +
                    "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature="
            )
        )
        assertEquals(64, signed1.authorization.substringAfter("Signature=").length)
    }

    @Test
    fun parseWebDavPropfindXmlFiltersOnlyEncvFiles() {
        val xml = """
            <?xml version="1.0" encoding="utf-8"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/dav/ZeroTraceVault/</d:href>
                <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
              </d:response>
              <d:response>
                <d:href>/dav/ZeroTraceVault/notes.txt</d:href>
                <d:propstat><d:prop><d:getcontentlength>42</d:getcontentlength></d:prop></d:propstat>
              </d:response>
              <d:response>
                <d:href>/dav/ZeroTraceVault/ztv_1234%20copy.encv</d:href>
                <d:propstat><d:prop><d:getcontentlength>278620</d:getcontentlength></d:prop></d:propstat>
              </d:response>
            </d:multistatus>
        """.trimIndent()
        val parsed = CloudPathHelper.parseWebDavPropfindXml(xml)
        assertEquals(1, parsed.size)
        assertEquals("ztv_1234 copy.encv", parsed[0].opaqueFileName)
        assertEquals(278620L, parsed[0].encryptedSizeBytes)
    }

    @Test
    fun parseS3ListObjectsXmlFiltersOnlyEncvObjects() {
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
              <Name>my-bucket</Name>
              <Prefix>ZeroTraceVault/</Prefix>
              <Contents>
                <Key>ZeroTraceVault/</Key>
                <Size>0</Size>
              </Contents>
              <Contents>
                <Key>ZeroTraceVault/readme.md</Key>
                <Size>120</Size>
              </Contents>
              <Contents>
                <Key>ZeroTraceVault/ztv_deadbeef.encv</Key>
                <Size>1048576</Size>
              </Contents>
            </ListBucketResult>
        """.trimIndent()
        val parsed = CloudPathHelper.parseS3ListObjectsXml(xml, "ZeroTraceVault/")
        assertEquals(1, parsed.size)
        assertEquals("ZeroTraceVault/ztv_deadbeef.encv", parsed[0].id)
        assertEquals("ztv_deadbeef.encv", parsed[0].opaqueFileName)
        assertEquals(1048576L, parsed[0].encryptedSizeBytes)
    }

    private fun assertThrowsIllegalArg(block: () -> Unit) {
        var threw = false
        try {
            block()
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Expected IllegalArgumentException", threw)
    }
}
