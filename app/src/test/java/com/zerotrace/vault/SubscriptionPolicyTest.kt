package com.zerotrace.vault

import com.zerotrace.vault.billing.SubscriptionEntitlements
import com.zerotrace.vault.billing.SubscriptionState
import com.zerotrace.vault.core.crypto.EncryptionSpeedMode
import com.zerotrace.vault.core.crypto.resolveEncryptionConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.TimeUnit

class SubscriptionPolicyTest {

    @Test
    fun encryptionPipelineEnforcesFreeFallbackAndProTurboBatch() {
        val freeBattery = resolveEncryptionConfig(EncryptionSpeedMode.BATTERY_SAVER, isPro = false)
        assertEquals(64 * 1024, freeBattery.bufferSizeBytes)
        assertEquals(1, freeBattery.maxConcurrentFiles)
        assertFalse(freeBattery.allowBackgroundService)

        val freeFast = resolveEncryptionConfig(EncryptionSpeedMode.HARDWARE_FAST, isPro = false)
        assertEquals(256 * 1024, freeFast.bufferSizeBytes)
        assertEquals(1, freeFast.maxConcurrentFiles)
        assertFalse(freeFast.allowBackgroundService)

        // Non-Pro or expired users selecting TURBO_BATCH must safely fall back to HARDWARE_FAST
        val downgraded = resolveEncryptionConfig(EncryptionSpeedMode.TURBO_BATCH, isPro = false)
        assertEquals(EncryptionSpeedMode.HARDWARE_FAST, downgraded.effectiveMode)
        assertEquals(256 * 1024, downgraded.bufferSizeBytes)
        assertEquals(1, downgraded.maxConcurrentFiles)
        assertFalse(downgraded.allowBackgroundService)

        // Pro users unlock full 2 MB buffer, 3 parallel files, and background service
        val proTurbo = resolveEncryptionConfig(EncryptionSpeedMode.TURBO_BATCH, isPro = true)
        assertEquals(EncryptionSpeedMode.TURBO_BATCH, proTurbo.effectiveMode)
        assertEquals(2 * 1024 * 1024, proTurbo.bufferSizeBytes)
        assertEquals(3, proTurbo.maxConcurrentFiles)
        assertTrue(proTurbo.allowBackgroundService)
    }

    @Test
    fun freeFileSizeLimitEnforces500MiBCap() {
        val exactly500MiB = 500L * 1024L * 1024L
        assertTrue(SubscriptionEntitlements.isFileSizeAllowed(0L, isPro = false))
        assertTrue(SubscriptionEntitlements.isFileSizeAllowed(exactly500MiB, isPro = false))
        assertFalse(SubscriptionEntitlements.isFileSizeAllowed(exactly500MiB + 1L, isPro = false))
        assertTrue(SubscriptionEntitlements.isFileSizeAllowed(5L * 1024L * 1024L * 1024L, isPro = true))
    }

    @Test
    fun offlineCacheGraceWindowValidationAndClockSkewGuard() {
        val now = 1_767_000_000_000L
        val sixDaysAgo = now - TimeUnit.DAYS.toMillis(6)
        val exactlySevenDaysAgo = now - TimeUnit.DAYS.toMillis(7)
        val eightDaysAgo = now - TimeUnit.DAYS.toMillis(8)
        val futureTimestamp = now + TimeUnit.MINUTES.toMillis(5)

        assertTrue(SubscriptionEntitlements.isOfflineCacheValid(true, sixDaysAgo, now))
        assertTrue(SubscriptionEntitlements.isOfflineCacheValid(true, exactlySevenDaysAgo, now))
        assertFalse(SubscriptionEntitlements.isOfflineCacheValid(true, eightDaysAgo, now))
        assertFalse(SubscriptionEntitlements.isOfflineCacheValid(true, futureTimestamp, now))
        assertFalse(SubscriptionEntitlements.isOfflineCacheValid(false, sixDaysAgo, now))
        assertFalse(SubscriptionEntitlements.isOfflineCacheValid(true, 0L, now))
    }

    @Test
    fun suspendedSubscriptionDoesNotGrantPro() {
        assertTrue(SubscriptionEntitlements.shouldGrantPro(isPurchasedState = true, isSuspended = false))
        assertFalse(SubscriptionEntitlements.shouldGrantPro(isPurchasedState = true, isSuspended = true))
        assertFalse(SubscriptionEntitlements.shouldGrantPro(isPurchasedState = false, isSuspended = false))
    }

    @Test
    fun isoBillingPeriodsAndPlanLabelsFormatCleanly() {
        assertEquals("7-day", SubscriptionEntitlements.formatIsoPeriod("P7D"))
        assertEquals("7-day", SubscriptionEntitlements.formatIsoPeriod("P1W"))
        assertEquals("month", SubscriptionEntitlements.formatIsoPeriod("P1M"))
        assertEquals("year", SubscriptionEntitlements.formatIsoPeriod("P1Y"))

        assertEquals("Free", SubscriptionState(isPro = false).activePlanLabel)
        assertFalse(SubscriptionState(isPro = false).isLifetimePro)
        assertEquals(
            "Pro • Yearly",
            SubscriptionState(isPro = true, activeBasePlanId = SubscriptionEntitlements.PLAN_YEARLY).activePlanLabel
        )
        assertEquals(
            "Pro • Monthly",
            SubscriptionState(isPro = true, activeBasePlanId = SubscriptionEntitlements.PLAN_MONTHLY).activePlanLabel
        )
        val lifetimeState = SubscriptionState(isPro = true, activeBasePlanId = SubscriptionEntitlements.PLAN_LIFETIME)
        assertEquals("Pro • Lifetime", lifetimeState.activePlanLabel)
        assertTrue(lifetimeState.isLifetimePro)
        assertFalse(SubscriptionState(isPro = true, activeBasePlanId = SubscriptionEntitlements.PLAN_YEARLY).isLifetimePro)
    }

    @Test
    fun yearlySavingsPercentageComputesAccuratelyAndGuardsCurrencyMismatch() {
        val monthlyInr = com.zerotrace.vault.billing.PlanOfferInfo(
            basePlanId = SubscriptionEntitlements.PLAN_MONTHLY,
            offerToken = "tok_m",
            formattedRecurringPrice = "₹119",
            billingPeriodIso = "P1M",
            hasFreeTrial = true,
            trialPeriodLabel = "7-day",
            priceAmountMicros = 119_000_000L,
            priceCurrencyCode = "INR"
        )
        val yearlyInr = com.zerotrace.vault.billing.PlanOfferInfo(
            basePlanId = SubscriptionEntitlements.PLAN_YEARLY,
            offerToken = "tok_y",
            formattedRecurringPrice = "₹799",
            billingPeriodIso = "P1Y",
            hasFreeTrial = true,
            trialPeriodLabel = "7-day",
            priceAmountMicros = 799_000_000L,
            priceCurrencyCode = "INR"
        )
        val yearlyUsd = yearlyInr.copy(priceAmountMicros = 19_990_000L, priceCurrencyCode = "USD")

        // (119*12 - 799) / (119*12) = 629 / 1428 = 44.04% -> 44
        assertEquals(44, SubscriptionEntitlements.computeYearlySavingsPercent(monthlyInr, yearlyInr))
        assertEquals(null, SubscriptionEntitlements.computeYearlySavingsPercent(monthlyInr, yearlyUsd))
        assertEquals(null, SubscriptionEntitlements.computeYearlySavingsPercent(monthlyInr, null))
    }
}
