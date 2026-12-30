package com.zerotrace.vault

import com.zerotrace.vault.billing.SubscriptionEntitlements
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.ComputePreference
import com.zerotrace.vault.data.prefs.VaultSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoCryptoAndPrivacyTest {

    @Test
    fun privacyPolicyUsesHostedHtmlInsteadOfSourceRepo() {
        val url = SubscriptionEntitlements.PRIVACY_POLICY_URL
        assertEquals("https://sandeepmaxpayne.github.io/ZeroTraceVault/privacy.html", url)
        assertFalse("Privacy URL must not expose GitHub source repo", url.contains("github.com/"))
        assertTrue(url.endsWith("/privacy.html"))
    }

    @Test
    fun computePreferencesOrderedFastestRecommendedFirst() {
        assertEquals(ComputePreference.AUTO_CPU_TO_GPU, ComputePreference.entries.first())
        assertEquals(ComputePreference.FORCE_CPU, ComputePreference.entries.last())
        assertEquals(ComputePreference.AUTO_CPU_TO_GPU, VaultSettings().computePreference)
    }

    @Test
    fun cpuToGpuOffloadTriggersOnlyOnSustainedSlowdownWithGpuReady() {
        // Fast CPU never offloads
        assertFalse(AesGcmGpuEngine.shouldOffloadCpuToGpu(measuredMBps = 450.0, consecutiveSlowCount = 5, gpuStandbyReady = true))
        // Single slow chunk (e.g., GC pause) does not trigger offload
        assertFalse(AesGcmGpuEngine.shouldOffloadCpuToGpu(measuredMBps = 20.0, consecutiveSlowCount = 1, gpuStandbyReady = true))
        // Sustained slowdown without standby GPU stays on CPU
        assertFalse(AesGcmGpuEngine.shouldOffloadCpuToGpu(measuredMBps = 20.0, consecutiveSlowCount = 2, gpuStandbyReady = false))
        // Sustained slowdown with standby GPU offloads to GPU
        assertTrue(AesGcmGpuEngine.shouldOffloadCpuToGpu(measuredMBps = 20.0, consecutiveSlowCount = 2, gpuStandbyReady = true))
        // Throughput helper check: 1 MiB in 10 ms = 100 MB/s
        val mbps = AesGcmGpuEngine.computeThroughputMBps(1024 * 1024, 10_000_000L)
        assertEquals(100.0, mbps, 0.01)
    }
}
