package com.zerotrace.vault.billing

import java.util.concurrent.TimeUnit

/**
 * Single source of truth for Zero-Trace Vault Free vs. Pro subscription products,
 * entitlement limits, and pure lifecycle helpers (Subscription Plan v4).
 *
 * Security & Trust Principle:
 * - Core AES-256-GCM encryption, decryption, recovery phrase, and self-contained `.encv`
 *   export/unlock are ALWAYS free — users never lose access to their encrypted files if
 *   a subscription expires or cancels.
 */
object SubscriptionEntitlements {
    const val PRO_SUBSCRIPTION_ID = "vault_pro_subscription"
    const val PLAN_MONTHLY = "monthly-plan"
    const val PLAN_YEARLY = "yearly-plan"
    const val PRO_LIFETIME_PRODUCT_ID = "vault_pro_lifetime"
    const val LIFETIME_PURCHASE_OPTION_ID = "buy-lifetime"
    const val PLAN_LIFETIME = "lifetime"

    const val FREE_MAX_FILE_BYTES = 500L * 1024L * 1024L // 500 MiB per file/video on Free tier
    val OFFLINE_GRACE_MS: Long = TimeUnit.DAYS.toMillis(7)

    // Currency-neutral placeholders shown only before Play Billing returns live localized prices
    const val LOADING_PRICE_LABEL = "Loading localized price…"
    const val UNAVAILABLE_PRICE_LABEL = "Shown at Google Play checkout"

    const val PRIVACY_POLICY_URL =
        "https://github.com/sandeepmaxpayne/ZeroTraceVault/blob/main/PRIVACY_POLICY.md"

    fun manageSubscriptionsUrl(packageName: String): String =
        "https://play.google.com/store/account/subscriptions?sku=$PRO_SUBSCRIPTION_ID&package=$packageName"

    /**
     * Dynamically computes the annual discount percentage compared to 12 monthly renewals
     * when both live offers share the same currency code.
     */
    fun computeYearlySavingsPercent(monthly: PlanOfferInfo?, yearly: PlanOfferInfo?): Int? {
        if (monthly == null || yearly == null) return null
        if (monthly.priceAmountMicros <= 0L || yearly.priceAmountMicros <= 0L) return null
        if (!monthly.priceCurrencyCode.equals(yearly.priceCurrencyCode, ignoreCase = true)) return null
        val annualMonthlyCost = monthly.priceAmountMicros * 12L
        if (yearly.priceAmountMicros >= annualMonthlyCost) return null
        val pct = (((annualMonthlyCost - yearly.priceAmountMicros) * 100.0) / annualMonthlyCost).toInt()
        return pct.takeIf { it in 1..95 }
    }

    /**
     * Checks whether a single file size is permitted under the user's current plan.
     * Unknown size (0L) is allowed during selection and enforced if resolved later.
     */
    fun isFileSizeAllowed(fileBytes: Long, isPro: Boolean): Boolean {
        if (isPro) return true
        return fileBytes <= FREE_MAX_FILE_BYTES
    }

    /**
     * Validates a cached Pro entitlement within the 7-day offline grace window.
     * Rejects future timestamps (basic clock-skew tamper guard).
     */
    fun isOfflineCacheValid(
        cachedPro: Boolean,
        lastVerifiedMs: Long,
        nowMs: Long,
        maxGraceMs: Long = OFFLINE_GRACE_MS
    ): Boolean {
        if (!cachedPro || lastVerifiedMs <= 0L) return false
        val elapsed = nowMs - lastVerifiedMs
        return elapsed in 0L..maxGraceMs
    }

    /**
     * Evaluates whether a Play Billing subscription purchase grants active Pro entitlement.
     * Suspended subscriptions (e.g., declined renewal in PBL 8.1+/9.x) do NOT grant Pro.
     */
    fun shouldGrantPro(isPurchasedState: Boolean, isSuspended: Boolean): Boolean =
        isPurchasedState && !isSuspended

    /**
     * Converts ISO-8601 Play Billing period strings (e.g., P7D, P1W, P1M, P1Y) to friendly labels.
     */
    fun formatIsoPeriod(isoPeriod: String): String = when (isoPeriod.uppercase()) {
        "P7D", "P1W" -> "7-day"
        "P14D", "P2W" -> "14-day"
        "P30D", "P1M" -> "month"
        "P3M" -> "3 months"
        "P6M" -> "6 months"
        "P1Y" -> "year"
        else -> isoPeriod.lowercase()
    }
}

data class PlanOfferInfo(
    val basePlanId: String,
    val offerToken: String,
    val formattedRecurringPrice: String,
    val billingPeriodIso: String,
    val hasFreeTrial: Boolean,
    val trialPeriodLabel: String? = null,
    val priceAmountMicros: Long = 0L,
    val priceCurrencyCode: String = ""
) {
    val cycleLabel: String
        get() = SubscriptionEntitlements.formatIsoPeriod(billingPeriodIso)
}

data class LifetimeOfferInfo(
    val formattedPrice: String,
    val offerToken: String? = null,
    val priceAmountMicros: Long = 0L,
    val priceCurrencyCode: String = ""
)

data class SubscriptionState(
    val isPro: Boolean = false,
    val activeBasePlanId: String? = null,
    val isUsingOfflineCache: Boolean = false,
    val isSuspended: Boolean = false,
    val billingReady: Boolean = false,
    val offersLoaded: Boolean = false,
    val isLoading: Boolean = false,
    val monthlyPlan: PlanOfferInfo? = null,
    val yearlyPlan: PlanOfferInfo? = null,
    val lifetimePlan: LifetimeOfferInfo? = null,
    val unfetchedStatusCode: Int? = null,
    val statusMessage: String? = null,
    val errorMessage: String? = null
) {
    val isLifetimePro: Boolean
        get() = isPro && activeBasePlanId == SubscriptionEntitlements.PLAN_LIFETIME

    val activePlanLabel: String
        get() = when {
            !isPro -> "Free"
            activeBasePlanId == SubscriptionEntitlements.PLAN_LIFETIME -> "Pro • Lifetime"
            activeBasePlanId == SubscriptionEntitlements.PLAN_YEARLY -> "Pro • Yearly"
            activeBasePlanId == SubscriptionEntitlements.PLAN_MONTHLY -> "Pro • Monthly"
            else -> "Pro Active"
        }
}
