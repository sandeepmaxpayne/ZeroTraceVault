package com.zerotrace.vault

import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.Argon2idKdf
import com.zerotrace.vault.core.crypto.ChunkCipher
import com.zerotrace.vault.core.crypto.ExifStripper
import com.zerotrace.vault.core.crypto.RecoveryPhraseGenerator
import com.zerotrace.vault.data.container.EncvBundleCodec
import com.zerotrace.vault.data.container.EncvFormat
import com.zerotrace.vault.data.container.EncvKeyFooter
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.Base64
import javax.crypto.AEADBadTagException

class EncvContainerTest {

    @Test
    fun chunkMathMatchesBlueprintSpecExactly() {
        assertEquals(16_460, EncvFormat.HEADER_SIZE)
        assertEquals(262_144, EncvFormat.DEFAULT_PLAIN_CHUNK_SIZE)
        assertEquals(262_160, EncvFormat.DEFAULT_ENC_CHUNK_SIZE)
        assertEquals(16_460L, EncvFormat.encryptedOffsetForChunk(0L))
        assertEquals(16_460L + 262_160L * 5L, EncvFormat.encryptedOffsetForChunk(5L))
        assertEquals(2L, EncvFormat.chunkIndexForOffset(524_288L))
        assertEquals(100, EncvFormat.intraChunkOffset(262_144L + 100L))
    }

    @Test
    fun chunkEncryptDecryptRoundTripAndTamperDetection() {
        val vmk = ByteArray(32) { (it * 7 + 1).toByte() }
        val salt = ByteArray(32) { (it * 3 + 5).toByte() }
        val nonce = ByteArray(24) { (it + 11).toByte() }
        val fileKey = ChunkCipher.deriveFileKey(vmk, salt)
        val plain = "Hello Zero-Trace Vault AES-256-GCM Chunk!".repeat(100).toByteArray()

        val enc = ChunkCipher.encryptChunk(fileKey, nonce, chunkIndex = 4L, plaintext = plain, allowGpu = false)
        assertEquals(plain.size + 16, enc.bytes.size)

        val dec = ChunkCipher.decryptChunk(fileKey, nonce, chunkIndex = 4L, ciphertextWithTag = enc.bytes, allowGpu = false)
        assertArrayEquals(plain, dec.bytes)

        // Wrong chunk index must fail GCM tag verification (anti-reordering)
        var failed = false
        try {
            ChunkCipher.decryptChunk(fileKey, nonce, chunkIndex = 5L, ciphertextWithTag = enc.bytes, allowGpu = false)
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Expected AEADBadTagException on swapped chunk index", failed)
    }

    @Test
    fun bundleManifestOffsetsAreStableAndSeekable() {
        val specs = listOf(
            Triple("docs/report.pdf", "application/pdf", 1_000L),
            Triple("photos/cat.jpg", "image/jpeg", 55_000L),
            Triple("video/clip.mp4", "video/mp4", 900_000L)
        )
        val (bytes, built) = EncvBundleCodec.buildManifest("Trip_2026", specs, createdAtMs = 123456L)
        val parsed = EncvBundleCodec.parseManifestFromBytes(bytes)
        assertEquals("Trip_2026", parsed.folderName)
        assertEquals(3, parsed.entries.size)
        assertEquals(bytes.size.toLong(), parsed.entries[0].plainOffset)
        assertEquals(parsed.entries[0].plainOffset + 1_000L, parsed.entries[1].plainOffset)
        assertEquals(parsed.entries[1].plainOffset + 55_000L, parsed.entries[2].plainOffset)
        assertEquals(built.totalStreamBytes, parsed.entries[2].plainOffset + 900_000L)
    }

    @Test
    fun recoveryPhraseValidationAndChecksum() {
        val words = RecoveryPhraseGenerator.generate12Words()
        assertEquals(12, words.size)
        val normalized = RecoveryPhraseGenerator.normalizeAndValidate(words.joinToString("  ").uppercase())
        assertNotNull(normalized)

        val mutated = words.toMutableList().also { it[0] = if (it[0] == "anchor") "alpine" else "anchor" }
        assertNull(RecoveryPhraseGenerator.normalizeAndValidate(mutated.joinToString(" ")))
    }

    @Test
    fun jpegExifStripperRemovesApp1Segment() {
        // Minimal fake JPEG: SOI + APP1(len=6, "EXIF") + SOS + payload + EOI
        val fakeJpeg = byteArrayOf(
            0xFF.toByte(), 0xD8.toByte(),
            0xFF.toByte(), 0xE1.toByte(), 0x00, 0x06, 'E'.code.toByte(), 'X'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(),
            0xFF.toByte(), 0xDA.toByte(), 0x00, 0x02, 0x11, 0x22,
            0xFF.toByte(), 0xD9.toByte()
        )
        val (stripped, changed) = ExifStripper.stripIfJpeg(fakeJpeg, "image/jpeg")
        assertTrue(changed)
        assertEquals(fakeJpeg.size - 8, stripped.size)
        assertEquals(0xFF.toByte(), stripped[0])
        assertEquals(0xD8.toByte(), stripped[1])
        assertEquals(0xFF.toByte(), stripped[2])
        assertEquals(0xDA.toByte(), stripped[3])

        val (_, nonJpegChanged) = ExifStripper.stripIfJpeg(byteArrayOf(1, 2, 3, 4, 5), "application/pdf")
        assertFalse(nonJpegChanged)
    }

    @Test
    fun nistGcmTestCase16MatchesCpuJca() {
        fun hex(s: String): ByteArray = ByteArray(s.length / 2) {
            s.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }
        val key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        val iv = hex("cafebabefacedbaddecaf888")
        val aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        val pt = hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        val expectedCt = hex("522dc1f099567d07f47f37a32a84427d643a8cdcbf e5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662".replace(" ", ""))
        val expectedTag = hex("76fc6ece0f4e1768cddf8853bb2d551b")

        val actual = AesGcmGpuEngine.cpuEncryptGcm(key, iv, aad, pt)
        assertArrayEquals(expectedCt + expectedTag, actual)
    }

    @Test
    fun keyFooterSanitizesSensitiveDeviceAndDecoyFields() {
        val fullVaultJson = JSONObject().apply {
            put("version", 2)
            put("kdfAlg", Argon2idKdf.Algorithm.PBKDF2_SHA256_FALLBACK.tag)
            put("pwSalt", "cHdTYWx0")
            put("pwIv", "cHdJdg==")
            put("pwWrappedVmk", "cHdXcmFwcGVk")
            put("recSalt", "cmVjU2FsdA==")
            put("recIv", "cmVjSXY=")
            put("recWrappedVmk", "cmVjV3JhcHBlZA==")
            put("bioWrappedVmk", "c2VjcmV0Qmlv")
            put("bioIv", "YmlvSXY=")
            put("decoySalt", "ZGVjb3lTYWx0")
            put("decoyIv", "ZGVjb3lJdg==")
            put("decoyWrappedVmk", "ZGVjb3lXcmFwcGVk")
            put("failedAttempts", 4)
        }

        val portableBytes = EncvKeyFooter.buildPortableKeyJson(fullVaultJson)
        val parsed = JSONObject(String(portableBytes, Charsets.UTF_8))

        assertTrue(parsed.has("pwWrappedVmk"))
        assertTrue(parsed.has("recWrappedVmk"))
        assertFalse(parsed.has("bioWrappedVmk"))
        assertFalse(parsed.has("bioIv"))
        assertFalse(parsed.has("decoySalt"))
        assertFalse(parsed.has("decoyIv"))
        assertFalse(parsed.has("decoyWrappedVmk"))
        assertFalse(parsed.has("failedAttempts"))
    }

    @Test
    fun keyFooterBinaryTrailerRoundTripAndCorruptionRejection() {
        val sampleJson = """{"version":2,"kdfAlg":"pbkdf2-sha256-310k","pwSalt":"aa","pwIv":"bb","pwWrappedVmk":"cc"}"""
            .toByteArray(Charsets.UTF_8)
        val fakeBody = ByteArray(1024) { (it and 0xFF).toByte() }
        val stream = ByteArrayOutputStream()
        stream.write(fakeBody)
        EncvKeyFooter.writeFooter(stream, sampleJson)
        val combined = stream.toByteArray()

        assertArrayEquals(sampleJson, EncvKeyFooter.readFooterJsonFromBytes(combined))

        val tmp = File.createTempFile("ztv_footer_test", ".encv")
        try {
            tmp.writeBytes(combined)
            assertTrue(EncvKeyFooter.hasFooter(tmp))
            assertArrayEquals(sampleJson, EncvKeyFooter.readFooterJson(tmp))

            // Truncated or corrupted magic must be rejected cleanly
            tmp.writeBytes(fakeBody)
            assertFalse(EncvKeyFooter.hasFooter(tmp))
            assertNull(EncvKeyFooter.readFooterJson(tmp))

            val corrupted = combined.copyOf()
            corrupted[corrupted.size - 1] = '9'.code.toByte()
            tmp.writeBytes(corrupted)
            assertFalse(EncvKeyFooter.hasFooter(tmp))
            assertNull(EncvKeyFooter.readFooterJson(tmp))
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun selfContainedFooterUnwrapsVmkAndDecryptsAcrossInstalls() {
        val enc = Base64.getEncoder()
        val vault1Vmk = ByteArray(32) { (it * 5 + 3).toByte() }
        val pw = "OldVaultPass!2026"
        val pwSalt = ByteArray(32) { (it + 1).toByte() }
        val pwIv = ByteArray(12) { (it + 17).toByte() }
        val recoveryWords = RecoveryPhraseGenerator.generate12Words()
        val recChars = RecoveryPhraseGenerator.phraseToChars(recoveryWords)
        val recSalt = ByteArray(32) { (it + 33).toByte() }
        val recIv = ByteArray(12) { (it + 49).toByte() }

        val pwDerived = Argon2idKdf.derive(pw.toCharArray(), pwSalt)
        val recDerived = Argon2idKdf.derive(recChars, recSalt)
        val pwWrapped = AesGcmGpuEngine.cpuEncryptGcm(
            pwDerived.key, pwIv, "VMK_PW_PRIMARY".toByteArray(Charsets.UTF_8), vault1Vmk
        )
        val recWrapped = AesGcmGpuEngine.cpuEncryptGcm(
            recDerived.key, recIv, "VMK_RECOVERY_PRIMARY".toByteArray(Charsets.UTF_8), vault1Vmk
        )

        val fullJson = JSONObject().apply {
            put("version", 2)
            put("kdfAlg", pwDerived.algorithm.tag)
            put("pwSalt", enc.encodeToString(pwSalt))
            put("pwIv", enc.encodeToString(pwIv))
            put("pwWrappedVmk", enc.encodeToString(pwWrapped))
            put("recSalt", enc.encodeToString(recSalt))
            put("recIv", enc.encodeToString(recIv))
            put("recWrappedVmk", enc.encodeToString(recWrapped))
        }

        // Encrypt payload chunk under Vault 1 VMK and append portable ECKEYF01 footer
        val fileSalt = ByteArray(32) { (it * 9 + 2).toByte() }
        val nonce = ByteArray(24) { (it + 7).toByte() }
        val fileKey = ChunkCipher.deriveFileKey(vault1Vmk, fileSalt)
        val originalPlain = "Cross-install recoverable file bytes!".repeat(32).toByteArray(Charsets.UTF_8)
        val encryptedChunk = ChunkCipher.encryptChunk(fileKey, nonce, 0L, originalPlain, allowGpu = false).bytes

        val exportedBytes = ByteArrayOutputStream().use { out ->
            out.write(encryptedChunk)
            EncvKeyFooter.writeFooter(out, EncvKeyFooter.buildPortableKeyJson(fullJson))
            out.toByteArray()
        }

        // Simulate reinstall: unwrap VMK using only the exported file + original password
        val footerRead = EncvKeyFooter.readFooterJsonFromBytes(exportedBytes)
        assertNotNull(footerRead)
        val recoveredByPw = EncvKeyFooter.unwrapVmkFromFooter(footerRead!!, pw.toCharArray())
        assertNotNull(recoveredByPw)
        assertArrayEquals(vault1Vmk, recoveredByPw)

        // Also unwrap using the 12-word recovery phrase with mixed case & extra spaces
        val noisyPhrase = recoveryWords.joinToString("  ").uppercase()
        val recoveredByPhrase = EncvKeyFooter.unwrapVmkFromFooter(footerRead, noisyPhrase.toCharArray())
        assertNotNull(recoveredByPhrase)
        assertArrayEquals(vault1Vmk, recoveredByPhrase)

        // Wrong password must fail cleanly
        assertNull(EncvKeyFooter.unwrapVmkFromFooter(footerRead, "WrongPassword123".toCharArray()))

        // Decrypt the chunk using the recovered VMK
        val recoveredFileKey = ChunkCipher.deriveFileKey(recoveredByPw!!, fileSalt)
        val decrypted = ChunkCipher.decryptChunk(recoveredFileKey, nonce, 0L, encryptedChunk, allowGpu = false).bytes
        assertArrayEquals(originalPlain, decrypted)
    }
}
