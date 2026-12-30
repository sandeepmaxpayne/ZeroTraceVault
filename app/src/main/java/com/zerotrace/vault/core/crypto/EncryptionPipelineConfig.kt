package com.zerotrace.vault.core.crypto

/**
 * Honest encryption pipeline performance modes (Subscription Plan v4 Section 4).
 *
 * All modes use full unthrottled AES-256-GCM zero-knowledge encryption (Auto CPU primary
 * with automatic Vulkan/GLES GPU offload when multitasking slows CPU speed). Tiers strictly tune I/O buffer size,
 * multi-file concurrency, and foreground/background execution.
 */
enum class EncryptionSpeedMode(
    val title: String,
    val shortLabel: String,
    val subtitle: String,
    val requiresPro: Boolean
) {
    BATTERY_SAVER(
        title = "Battery Saver Mode",
        shortLabel = "64 KB",
        subtitle = "64 KB I/O buffer • Low RAM & thermal load (1 file at a time)",
        requiresPro = false
    ),
    HARDWARE_FAST(
        title = "Hardware Fast Mode",
        shortLabel = "256 KB",
        subtitle = "256 KB I/O buffer • Full native hardware AES speed (1 file at a time)",
        requiresPro = false
    ),
    TURBO_BATCH(
        title = "Turbo Batch & Background",
        shortLabel = "2 MB ×3",
        subtitle = "2 MB I/O buffer • 3 parallel files + background encryption service",
        requiresPro = true
    )
}

data class EncryptionConfig(
    val effectiveMode: EncryptionSpeedMode,
    val bufferSizeBytes: Int,
    val maxConcurrentFiles: Int,
    val allowBackgroundService: Boolean
)

/**
 * Safely resolves the active pipeline configuration so non-Pro or expired users always
 * fall back cleanly to Hardware Fast Mode without blocking core encryption or decryption.
 */
fun resolveEncryptionConfig(
    selectedMode: EncryptionSpeedMode,
    isPro: Boolean
): EncryptionConfig {
    val effectiveMode = if (selectedMode.requiresPro && !isPro) {
        EncryptionSpeedMode.HARDWARE_FAST
    } else {
        selectedMode
    }
    return when (effectiveMode) {
        EncryptionSpeedMode.BATTERY_SAVER -> EncryptionConfig(
            effectiveMode = effectiveMode,
            bufferSizeBytes = 64 * 1024,
            maxConcurrentFiles = 1,
            allowBackgroundService = false
        )
        EncryptionSpeedMode.HARDWARE_FAST -> EncryptionConfig(
            effectiveMode = effectiveMode,
            bufferSizeBytes = 256 * 1024,
            maxConcurrentFiles = 1,
            allowBackgroundService = false
        )
        EncryptionSpeedMode.TURBO_BATCH -> EncryptionConfig(
            effectiveMode = effectiveMode,
            bufferSizeBytes = 2 * 1024 * 1024,
            maxConcurrentFiles = 3,
            allowBackgroundService = true
        )
    }
}
