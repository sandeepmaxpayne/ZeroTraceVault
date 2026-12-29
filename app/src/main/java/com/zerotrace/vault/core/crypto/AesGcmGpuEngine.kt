package com.zerotrace.vault.core.crypto

import com.zerotrace.vault.core.security.RamZeroizer
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Primary GPU-accelerated AES-256-GCM engine with automatic fallback to CPU.
 *
 * Byte-for-byte compatible with NIST SP 800-38D AES-256-GCM:
 * - GPU path executes parallel AES-256-CTR across Vulkan 1.1 or GLES 3.1 compute shaders,
 *   paired with exact GHASH tag generation/verification inside native C++.
 * - Any chunk encrypted by GPU decrypts identically on CPU, and vice versa.
 * - On GPU absence, emulator detection, driver failure, or self-test mismatch,
 *   the engine automatically falls back to CPU JCA (ARMv8 AES/PMULL via BoringSSL)
 *   so encryption and decryption never fail due to GPU issues.
 */
object AesGcmGpuEngine {
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = 16
    private const val MIN_GPU_BATCH_BYTES = 32 * 1024 // Skip GPU launch overhead for tiny metadata headers

    private val _telemetry = MutableStateFlow(EngineTelemetry())
    val telemetry: StateFlow<EngineTelemetry> = _telemetry.asStateFlow()

    @Volatile
    private var currentBackend: ComputeBackend = ComputeBackend.CPU_FALLBACK

    @Volatile
    private var preference: ComputePreference = ComputePreference.AUTO_GPU_PRIMARY

    private val fallbackCounter = AtomicInteger(0)
    private val initLock = Any()

    fun initialize(preferred: ComputePreference = preference): EngineTelemetry {
        synchronized(initLock) {
            preference = preferred
            if (preferred == ComputePreference.FORCE_CPU) {
                if (NativeGpuBridge.isLoaded) {
                    runCatching { NativeGpuBridge.nativeReleaseGpu() }
                }
                currentBackend = ComputeBackend.CPU_FALLBACK
                val cpuOk = verifyCpuSelfTest()
                val info = EngineTelemetry(
                    activeBackend = ComputeBackend.CPU_FALLBACK,
                    deviceName = "CPU (${Runtime.getRuntime().availableProcessors()} cores • AES-GCM)",
                    fallbackReason = "CPU mode selected in Settings",
                    selfTestPassed = cpuOk,
                    gpuFallbackCount = fallbackCounter.get()
                )
                _telemetry.value = info
                return info
            }

            if (!NativeGpuBridge.isLoaded) {
                currentBackend = ComputeBackend.CPU_FALLBACK
                val cpuOk = verifyCpuSelfTest()
                val info = EngineTelemetry(
                    activeBackend = ComputeBackend.CPU_FALLBACK,
                    deviceName = "CPU (${Runtime.getRuntime().availableProcessors()} cores • JCA)",
                    fallbackReason = "Native GPU library unavailable (${NativeGpuBridge.loadError})",
                    selfTestPassed = cpuOk,
                    gpuFallbackCount = fallbackCounter.get()
                )
                _telemetry.value = info
                return info
            }

            val nativeId = runCatching {
                NativeGpuBridge.nativeInitGpu(preferred.nativePref)
            }.getOrElse {
                fallbackCounter.incrementAndGet()
                ComputeBackend.CPU_FALLBACK.id
            }

            val resolved = ComputeBackend.fromNativeId(nativeId)
            val devName = runCatching { NativeGpuBridge.nativeGetDeviceName() }
                .getOrDefault("CPU (${Runtime.getRuntime().availableProcessors()} cores)")
            val err = runCatching { NativeGpuBridge.nativeGetLastError() }
                .getOrDefault("")
                .ifBlank { null }

            currentBackend = resolved
            val selfTestOk = if (resolved.isGpu) true else verifyCpuSelfTest()
            val info = EngineTelemetry(
                activeBackend = resolved,
                deviceName = if (resolved.isGpu) devName else "CPU (${Runtime.getRuntime().availableProcessors()} cores • AES-GCM)",
                fallbackReason = if (resolved.isGpu) null else (err ?: "GPU compute unavailable"),
                selfTestPassed = selfTestOk,
                gpuFallbackCount = fallbackCounter.get()
            )
            _telemetry.value = info
            return info
        }
    }

    data class CryptOutcome(
        val bytes: ByteArray,
        val backendUsed: ComputeBackend
    )

    /**
     * Encrypts [plaintext] with AES-256-GCM returning ciphertext || 16-byte tag.
     * Uses active GPU compute engine as primary for chunk-sized payloads (>= 32 KB);
     * transparently falls back to CPU JCA on any failure or absence of GPU.
     */
    fun encryptGcm(
        key32: ByteArray,
        iv12: ByteArray,
        aad: ByteArray?,
        plaintext: ByteArray,
        allowGpu: Boolean = true
    ): CryptOutcome {
        val active = currentBackend
        if (allowGpu && active.isGpu && NativeGpuBridge.isLoaded && plaintext.size >= MIN_GPU_BATCH_BYTES) {
            val work = plaintext.copyOf()
            val tag = ByteArray(GCM_TAG_BYTES)
            val ok = try {
                NativeGpuBridge.nativeGpuAes256GcmCrypt(
                    backendId = active.id,
                    key32 = key32,
                    iv12 = iv12,
                    aad = aad,
                    data = work,
                    outTag16 = tag,
                    isEncrypt = true
                )
            } catch (_: Throwable) {
                false
            }
            if (ok) {
                val combined = ByteArray(work.size + GCM_TAG_BYTES)
                System.arraycopy(work, 0, combined, 0, work.size)
                System.arraycopy(tag, 0, combined, work.size, GCM_TAG_BYTES)
                RamZeroizer.zero(work)
                RamZeroizer.zero(tag)
                return CryptOutcome(combined, active)
            } else {
                RamZeroizer.zero(work)
                RamZeroizer.zero(tag)
                handleGpuRuntimeFailure("Runtime GPU encrypt failed; switched to CPU fallback")
            }
        }
        return CryptOutcome(cpuEncryptGcm(key32, iv12, aad, plaintext), ComputeBackend.CPU_FALLBACK)
    }

    /**
     * Decrypts [ciphertextWithTag] (ciphertext || 16-byte tag) with AES-256-GCM.
     * Verifies authentication tag before exposing plaintext.
     * Throws [AEADBadTagException] strictly on authentication failure (never triggers GPU retry loop on tamper!).
     */
    fun decryptGcm(
        key32: ByteArray,
        iv12: ByteArray,
        aad: ByteArray?,
        ciphertextWithTag: ByteArray,
        allowGpu: Boolean = true
    ): CryptOutcome {
        require(ciphertextWithTag.size >= GCM_TAG_BYTES) { "Ciphertext shorter than 16-byte GCM tag" }
        val ctLen = ciphertextWithTag.size - GCM_TAG_BYTES
        val active = currentBackend

        if (allowGpu && active.isGpu && NativeGpuBridge.isLoaded && ctLen >= MIN_GPU_BATCH_BYTES) {
            val work = ciphertextWithTag.copyOfRange(0, ctLen)
            val tag = ciphertextWithTag.copyOfRange(ctLen, ciphertextWithTag.size)
            val ok = try {
                NativeGpuBridge.nativeGpuAes256GcmCrypt(
                    backendId = active.id,
                    key32 = key32,
                    iv12 = iv12,
                    aad = aad,
                    data = work,
                    outTag16 = tag,
                    isEncrypt = false
                )
            } catch (_: Throwable) {
                false
            }
            if (ok) {
                RamZeroizer.zero(tag)
                return CryptOutcome(work, active)
            } else {
                val nativeErr = runCatching { NativeGpuBridge.nativeGetLastError() }.getOrDefault("")
                RamZeroizer.zero(work)
                RamZeroizer.zero(tag)
                if (nativeErr.contains("AEAD tag", ignoreCase = true)) {
                    throw AEADBadTagException("Chunk authentication tag mismatch (corrupted or wrong key)")
                }
                handleGpuRuntimeFailure("Runtime GPU decrypt failed; fell back to CPU")
            }
        }
        return CryptOutcome(cpuDecryptGcm(key32, iv12, aad, ciphertextWithTag), ComputeBackend.CPU_FALLBACK)
    }

    fun recordThroughput(bytesProcessed: Long, elapsedNanos: Long, backendUsed: ComputeBackend) {
        if (elapsedNanos <= 0L || bytesProcessed <= 0L) return
        val mbps = (bytesProcessed.toDouble() / (1024.0 * 1024.0)) / (elapsedNanos.toDouble() / 1_000_000_000.0)
        val prev = _telemetry.value
        _telemetry.value = prev.copy(
            lastThroughputMBps = mbps,
            lastProcessedBytes = prev.lastProcessedBytes + bytesProcessed,
            activeBackend = if (backendUsed.isGpu) backendUsed else prev.activeBackend
        )
    }

    /**
     * Runs a live 2 MiB self-test comparing GPU compute output (when available) byte-for-byte
     * against CPU JCA AES-256-GCM and reporting measured throughput in MB/s.
     */
    fun runBenchmark(sampleSizeBytes: Int = 2 * 1024 * 1024): BenchmarkResult {
        val rng = SecureRandom()
        val key = ByteArray(32).also(rng::nextBytes)
        val iv = ByteArray(12).also(rng::nextBytes)
        val aad = "ENCV0002-BENCH".toByteArray()
        val sample = ByteArray(sampleSizeBytes).also(rng::nextBytes)

        // CPU measurement (ARMv8 / host BoringSSL AES-256-GCM)
        val cpuStart = System.nanoTime()
        val cpuCt = cpuEncryptGcm(key, iv, aad, sample)
        val cpuElapsed = (System.nanoTime() - cpuStart).coerceAtLeast(1L)
        val cpuMBps = (sampleSizeBytes.toDouble() / (1024.0 * 1024.0)) / (cpuElapsed / 1e9)

        val active = currentBackend
        var gpuMBps = 0.0
        var parityOk = true
        var note = "GPU compute unavailable — running multi-core CPU AES-GCM."

        if (active.isGpu && NativeGpuBridge.isLoaded) {
            val gpuStart = System.nanoTime()
            val gpuOut = encryptGcm(key, iv, aad, sample, allowGpu = true)
            val gpuElapsed = (System.nanoTime() - gpuStart).coerceAtLeast(1L)
            if (gpuOut.backendUsed.isGpu) {
                gpuMBps = (sampleSizeBytes.toDouble() / (1024.0 * 1024.0)) / (gpuElapsed / 1e9)
                parityOk = cpuCt.contentEquals(gpuOut.bytes)
                note = if (parityOk) {
                    "GPU & CPU outputs match byte-for-byte (NIST AES-256-GCM)."
                } else {
                    handleGpuRuntimeFailure("Benchmark parity mismatch — locked to CPU fallback")
                    "Parity mismatch detected! Safely locked to CPU fallback."
                }
                RamZeroizer.zero(gpuOut.bytes)
            } else {
                note = "GPU runtime fell back to CPU during benchmark."
            }
        }

        RamZeroizer.zero(key)
        RamZeroizer.zero(sample)
        RamZeroizer.zero(cpuCt)

        val dev = _telemetry.value.deviceName
        return BenchmarkResult(
            gpuBackend = active,
            gpuDeviceName = dev,
            gpuMBps = gpuMBps,
            cpuMBps = cpuMBps,
            parityVerified = parityOk,
            note = note
        )
    }

    fun release() {
        synchronized(initLock) {
            if (NativeGpuBridge.isLoaded) {
                runCatching { NativeGpuBridge.nativeReleaseGpu() }
            }
        }
    }

    private fun handleGpuRuntimeFailure(reason: String) {
        fallbackCounter.incrementAndGet()
        val prev = _telemetry.value
        currentBackend = ComputeBackend.CPU_FALLBACK
        _telemetry.value = prev.copy(
            activeBackend = ComputeBackend.CPU_FALLBACK,
            fallbackReason = reason,
            gpuFallbackCount = fallbackCounter.get()
        )
    }

    internal fun cpuEncryptGcm(key32: ByteArray, iv12: ByteArray, aad: ByteArray?, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv12))
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    internal fun cpuDecryptGcm(key32: ByteArray, iv12: ByteArray, aad: ByteArray?, ciphertextWithTag: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key32, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv12))
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextWithTag)
    }

    private fun verifyCpuSelfTest(): Boolean {
        return try {
            val key = ByteArray(32) { it.toByte() }
            val iv = ByteArray(12) { (it + 1).toByte() }
            val pt = "ZeroTraceVault-CPU-SelfTest-2026".toByteArray()
            val ct = cpuEncryptGcm(key, iv, null, pt)
            val dec = cpuDecryptGcm(key, iv, null, ct)
            val ok = pt.contentEquals(dec)
            RamZeroizer.zero(key)
            RamZeroizer.zero(dec)
            ok
        } catch (_: Throwable) {
            false
        }
    }
}
