package com.zerotrace.vault.core.crypto

/**
 * Hardware compute backend used to accelerate AES-256-GCM encryption/decryption.
 *
 * Hierarchy (per user specification):
 * 1. Vulkan 1.1+ GPU compute shader (primary)
 * 2. OpenGL ES 3.1+ GPU compute shader (secondary GPU fallback)
 * 3. Multi-threaded CPU via JCA AES/GCM/NoPadding (ARMv8 Crypto Extensions / BoringSSL)
 */
enum class ComputeBackend(
    val id: Int,
    val shortLabel: String,
    val displayLabel: String,
    val isGpu: Boolean
) {
    UNKNOWN(0, "INIT", "Initializing", false),
    VULKAN_GPU(1, "GPU • VK", "Vulkan Compute GPU", true),
    GLES_GPU(2, "GPU • GL", "OpenGL ES 3.1 GPU", true),
    CPU_FALLBACK(3, "CPU • AES", "Multi-Core CPU (AES-GCM)", false);

    companion object {
        fun fromNativeId(id: Int): ComputeBackend =
            entries.firstOrNull { it.id == id } ?: CPU_FALLBACK
    }
}

enum class ComputePreference(val label: String, val nativePref: Int) {
    AUTO_CPU_TO_GPU("Auto: CPU → GPU if Busy (Recommended)", 0),
    AUTO_GPU_PRIMARY("GPU Primary → CPU Fallback", 0),
    PREFER_VULKAN("Vulkan Compute GPU", 1),
    PREFER_GLES("OpenGL ES 3.1 GPU", 2),
    FORCE_CPU("CPU Only (ARMv8 AES)", 3)
}

data class EngineTelemetry(
    val activeBackend: ComputeBackend = ComputeBackend.UNKNOWN,
    val deviceName: String = "Detecting…",
    val fallbackReason: String? = null,
    val selfTestPassed: Boolean = false,
    val cpuCores: Int = Runtime.getRuntime().availableProcessors().coerceAtLeast(1),
    val lastThroughputMBps: Double = 0.0,
    val lastProcessedBytes: Long = 0L,
    val gpuFallbackCount: Int = 0
)

data class BenchmarkResult(
    val gpuBackend: ComputeBackend,
    val gpuDeviceName: String,
    val gpuMBps: Double,
    val cpuMBps: Double,
    val parityVerified: Boolean,
    val note: String
)
