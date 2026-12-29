package com.zerotrace.vault.billing

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.AcknowledgePurchaseParams
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.PurchasesUpdatedListener
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams
import com.android.billingclient.api.acknowledgePurchase
import com.android.billingclient.api.queryPurchasesAsync
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * Application-scoped Google Play Billing Library 9.2.1 manager (Subscription Plan v4).
 *
 * Upgrades over baseline snippet:
 * - Single app-scoped BillingClient instance (prevents duplicate PurchasesUpdatedListener callbacks)
 * - Uses Android Keystore + DataStore SubscriptionCache (zero deprecated security-crypto)
 * - Fetches live localized prices, billing periods, and free-trial eligibility from ProductDetails
 * - Enforces `!purchase.isSuspended` (PBL 8.1+/9.x suspended/paused renewal protection)
 * - Handles PENDING (e.g., UPI AutoPay), USER_CANCELED, ITEM_ALREADY_OWNED, and connection errors
 * - Always acknowledges purchases within 3 days via BillingClient.acknowledgePurchase()
 * - Exposes structured SubscriptionState with no mock/fake purchase fallbacks
 */
class BillingManager(context: Context) : PurchasesUpdatedListener {

    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val cache = SubscriptionCache(appContext)

    private val _state = MutableStateFlow(SubscriptionState())
    val state: StateFlow<SubscriptionState> = _state.asStateFlow()

    @Volatile
    private var latestProductDetails: ProductDetails? = null

    @Volatile
    private var latestLifetimeProductDetails: ProductDetails? = null

    private val billingClient: BillingClient = BillingClient.newBuilder(appContext)
        .setListener(this)
        .enablePendingPurchases(
            PendingPurchasesParams.newBuilder()
                .enableOneTimeProducts()
                .enablePrepaidPlans()
                .build()
        )
        .enableAutoServiceReconnection()
        .build()

    init {
        scope.launch {
            val cached = cache.readCachedEntitlement()
            if (cached != null && cached.isValidOffline()) {
                _state.update {
                    it.copy(
                        isPro = true,
                        activeBasePlanId = cached.basePlanId,
                        isUsingOfflineCache = true
                    )
                }
            }
            startConnectionAndRefresh()
        }
    }

    fun startConnectionAndRefresh() {
        if (billingClient.isReady) {
            scope.launch {
                querySubscriptionOffers()
                queryLifetimeOffer()
                refreshPurchases()
            }
            return
        }
        billingClient.startConnection(object : BillingClientStateListener {
            override fun onBillingSetupFinished(billingResult: BillingResult) {
                if (billingResult.responseCode == BillingClient.BillingResponseCode.OK) {
                    _state.update { it.copy(billingReady = true, errorMessage = null) }
                    scope.launch {
                        querySubscriptionOffers()
                        queryLifetimeOffer()
                        refreshPurchases()
                    }
                } else {
                    _state.update { it.copy(billingReady = false) }
                    scope.launch { applyOfflineFallback() }
                }
            }

            override fun onBillingServiceDisconnected() {
                // enableAutoServiceReconnection() automatically retries on the next Billing API call.
                _state.update { it.copy(billingReady = false) }
            }
        })
    }

    suspend fun querySubscriptionOffers() {
        if (!billingClient.isReady) return
        val params = QueryProductDetailsParams.newBuilder()
            .setProductList(
                listOf(
                    QueryProductDetailsParams.Product.newBuilder()
                        .setProductId(SubscriptionEntitlements.PRO_SUBSCRIPTION_ID)
                        .setProductType(BillingClient.ProductType.SUBS)
                        .build()
                )
            )
            .build()

        val (billingResult, queryResult) = suspendCancellableCoroutine { cont ->
            billingClient.queryProductDetailsAsync(params) { result, detailsResult ->
                if (cont.isActive) {
                    cont.resume(result to detailsResult)
                }
            }
        }
        if (billingResult.responseCode != BillingClient.BillingResponseCode.OK) {
            _state.update {
                it.copy(
                    offersLoaded = true,
                    errorMessage = "Could not load subscription plans (code ${billingResult.responseCode})."
                )
            }
            return
        }

        val unfetched = queryResult.unfetchedProductList.firstOrNull {
            it.productId == SubscriptionEntitlements.PRO_SUBSCRIPTION_ID
        }
        val details = queryResult.productDetailsList.firstOrNull {
            it.productId == SubscriptionEntitlements.PRO_SUBSCRIPTION_ID
        }
        if (details == null) {
            latestProductDetails = null
            _state.update {
                it.copy(
                    monthlyPlan = null,
                    yearlyPlan = null,
                    offersLoaded = true,
                    unfetchedStatusCode = unfetched?.statusCode
                )
            }
            return
        }
        latestProductDetails = details

        val monthly = resolveBestOffer(details, SubscriptionEntitlements.PLAN_MONTHLY)
        val yearly = resolveBestOffer(details, SubscriptionEntitlements.PLAN_YEARLY)
        _state.update {
            it.copy(
                monthlyPlan = monthly,
                yearlyPlan = yearly,
                billingReady = true,
                offersLoaded = true,
                unfetchedStatusCode = null
            )
        }
    }

    suspend fun queryLifetimeOffer() {
        if (!billingClient.isReady) return
        val params = QueryProductDetailsParams.newBuilder()
            .setProductList(
                listOf(
                    QueryProductDetailsParams.Product.newBuilder()
                        .setProductId(SubscriptionEntitlements.PRO_LIFETIME_PRODUCT_ID)
                        .setProductType(BillingClient.ProductType.INAPP)
                        .build()
                )
            )
            .build()

        val (billingResult, queryResult) = suspendCancellableCoroutine { cont ->
            billingClient.queryProductDetailsAsync(params) { result, detailsResult ->
                if (cont.isActive) {
                    cont.resume(result to detailsResult)
                }
            }
        }
        if (billingResult.responseCode != BillingClient.BillingResponseCode.OK) return

        val details = queryResult.productDetailsList.firstOrNull {
            it.productId == SubscriptionEntitlements.PRO_LIFETIME_PRODUCT_ID
        }
        latestLifetimeProductDetails = details
        val lifetimeOffer = details?.let { resolveLifetimeOffer(it) }
        _state.update {
            it.copy(
                lifetimePlan = lifetimeOffer,
                billingReady = true
            )
        }
    }

    suspend fun refreshPurchases(showFeedback: Boolean = false) {
        if (!billingClient.isReady) {
            applyOfflineFallback()
            if (showFeedback) {
                _state.update { it.copy(errorMessage = "Google Play Store is not reachable right now.") }
            }
            return
        }

        val subsResult = billingClient.queryPurchasesAsync(
            QueryPurchasesParams.newBuilder()
                .setProductType(BillingClient.ProductType.SUBS)
                .build()
        )
        val inAppResult = billingClient.queryPurchasesAsync(
            QueryPurchasesParams.newBuilder()
                .setProductType(BillingClient.ProductType.INAPP)
                .build()
        )

        val subsOk = subsResult.billingResult.responseCode == BillingClient.BillingResponseCode.OK
        val inAppOk = inAppResult.billingResult.responseCode == BillingClient.BillingResponseCode.OK
        if (!subsOk && !inAppOk) {
            applyOfflineFallback()
            if (showFeedback) {
                val errResult = subsResult.billingResult
                _state.update {
                    it.copy(errorMessage = "Unable to verify purchases: ${errResult.debugMessage.ifBlank { "error ${errResult.responseCode}" }}")
                }
            }
            return
        }

        var hasActivePro = false
        var hasLifetime = false
        var hasSuspended = false
        var detectedPlanId: String? = null

        if (inAppOk) {
            for (purchase in inAppResult.purchasesList) {
                if (!purchase.products.contains(SubscriptionEntitlements.PRO_LIFETIME_PRODUCT_ID)) continue
                if (purchase.purchaseState == Purchase.PurchaseState.PURCHASED) {
                    hasActivePro = true
                    hasLifetime = true
                    detectedPlanId = SubscriptionEntitlements.PLAN_LIFETIME
                    if (!purchase.isAcknowledged) {
                        acknowledgePurchase(purchase)
                    }
                }
            }
        }

        if (subsOk) {
            for (purchase in subsResult.purchasesList) {
                if (!purchase.products.contains(SubscriptionEntitlements.PRO_SUBSCRIPTION_ID)) continue
                val isPurchased = purchase.purchaseState == Purchase.PurchaseState.PURCHASED
                if (isPurchased && purchase.isSuspended) {
                    hasSuspended = true
                    continue
                }
                if (SubscriptionEntitlements.shouldGrantPro(isPurchased, purchase.isSuspended)) {
                    hasActivePro = true
                    if (!hasLifetime) {
                        detectedPlanId = detectedPlanId ?: cache.readCachedEntitlement()?.basePlanId
                    }
                    if (!purchase.isAcknowledged) {
                        acknowledgePurchase(purchase)
                    }
                }
            }
        }

        cache.saveVerifiedState(hasActivePro, if (hasActivePro) detectedPlanId else null)
        _state.update {
            it.copy(
                isPro = hasActivePro,
                activeBasePlanId = if (hasActivePro) detectedPlanId else null,
                isUsingOfflineCache = false,
                isSuspended = hasSuspended && !hasLifetime,
                isLoading = false,
                errorMessage = if (hasSuspended && !hasActivePro) {
                    "Your subscription payment is paused or declined. Update payment in Google Play to restore Pro."
                } else null,
                statusMessage = when {
                    showFeedback && hasLifetime -> "Zero-Trace Pro Lifetime unlocked!"
                    showFeedback && hasActivePro -> "Zero-Trace Pro subscription restored!"
                    showFeedback && !hasActivePro -> "No active Pro purchase found for this Google Play account."
                    else -> it.statusMessage
                }
            )
        }
    }

    fun restorePurchases() {
        scope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
            if (!billingClient.isReady) {
                startConnectionAndRefresh()
                _state.update { it.copy(isLoading = false) }
            } else {
                refreshPurchases(showFeedback = true)
            }
        }
    }

    fun launchSubscriptionFlow(activity: Activity, basePlanId: String) {
        scope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }

            // Refresh ProductDetails before checkout so offerTokens are never stale
            if (billingClient.isReady) {
                querySubscriptionOffers()
            } else {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Google Play Billing is unavailable on this device or build. Sign in to Google Play and try again."
                    )
                }
                return@launch
            }

            val details = latestProductDetails
            if (details == null) {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Subscription plans are not configured in Google Play Console yet (product: ${SubscriptionEntitlements.PRO_SUBSCRIPTION_ID})."
                    )
                }
                return@launch
            }

            val selectedOffer = resolveBestOffer(details, basePlanId)
                ?: details.subscriptionOfferDetails?.firstOrNull()?.let { offer ->
                    val recurring = offer.pricingPhases.pricingPhaseList.lastOrNull()
                    if (recurring != null) {
                        PlanOfferInfo(
                            basePlanId = offer.basePlanId,
                            offerToken = offer.offerToken,
                            formattedRecurringPrice = recurring.formattedPrice,
                            billingPeriodIso = recurring.billingPeriod,
                            hasFreeTrial = false
                        )
                    } else null
                }

            if (selectedOffer == null) {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "No eligible offer found for $basePlanId."
                    )
                }
                return@launch
            }

            val productParams = BillingFlowParams.ProductDetailsParams.newBuilder()
                .setProductDetails(details)
                .setOfferToken(selectedOffer.offerToken)
                .build()
            val flowParams = BillingFlowParams.newBuilder()
                .setProductDetailsParamsList(listOf(productParams))
                .build()

            pendingPurchasePlanId = selectedOffer.basePlanId
            withContext(Dispatchers.Main) {
                val launchResult = billingClient.launchBillingFlow(activity, flowParams)
                if (launchResult.responseCode == BillingClient.BillingResponseCode.OK) {
                    _state.update { it.copy(isLoading = false) }
                } else {
                    pendingPurchasePlanId = null
                    _state.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = when (launchResult.responseCode) {
                                BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED -> {
                                    scope.launch { refreshPurchases(showFeedback = true) }
                                    null
                                }
                                BillingClient.BillingResponseCode.USER_CANCELED -> null
                                BillingClient.BillingResponseCode.BILLING_UNAVAILABLE ->
                                    "Google Play Billing is unavailable on this device."
                                else ->
                                    "Checkout could not start (code ${launchResult.responseCode})."
                            }
                        )
                    }
                }
            }
        }
    }

    fun launchLifetimeFlow(activity: Activity) {
        scope.launch {
            _state.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }

            if (billingClient.isReady) {
                queryLifetimeOffer()
            } else {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Google Play Billing is unavailable on this device or build. Sign in to Google Play and try again."
                    )
                }
                return@launch
            }

            val details = latestLifetimeProductDetails
            val offer = details?.let { resolveLifetimeOffer(it) }
            if (details == null || offer == null) {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Lifetime unlock is not configured in Google Play Console yet (product: ${SubscriptionEntitlements.PRO_LIFETIME_PRODUCT_ID})."
                    )
                }
                return@launch
            }

            val productParamsBuilder = BillingFlowParams.ProductDetailsParams.newBuilder()
                .setProductDetails(details)
            // PBL 9.2+ throws if an empty offerToken is passed; only set when non-blank.
            if (!offer.offerToken.isNullOrBlank()) {
                productParamsBuilder.setOfferToken(offer.offerToken)
            }
            val flowParams = BillingFlowParams.newBuilder()
                .setProductDetailsParamsList(listOf(productParamsBuilder.build()))
                .build()

            pendingPurchasePlanId = SubscriptionEntitlements.PLAN_LIFETIME
            withContext(Dispatchers.Main) {
                val launchResult = billingClient.launchBillingFlow(activity, flowParams)
                if (launchResult.responseCode == BillingClient.BillingResponseCode.OK) {
                    _state.update { it.copy(isLoading = false) }
                } else {
                    pendingPurchasePlanId = null
                    _state.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = when (launchResult.responseCode) {
                                BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED -> {
                                    scope.launch { refreshPurchases(showFeedback = true) }
                                    null
                                }
                                BillingClient.BillingResponseCode.USER_CANCELED -> null
                                BillingClient.BillingResponseCode.BILLING_UNAVAILABLE ->
                                    "Google Play Billing is unavailable on this device."
                                else ->
                                    "Checkout could not start (code ${launchResult.responseCode})."
                            }
                        )
                    }
                }
            }
        }
    }

    @Volatile
    private var pendingPurchasePlanId: String? = null

    override fun onPurchasesUpdated(billingResult: BillingResult, purchases: List<Purchase>?) {
        when (billingResult.responseCode) {
            BillingClient.BillingResponseCode.OK -> {
                if (purchases.isNullOrEmpty()) return
                scope.launch {
                    var grantedAny = false
                    var grantedLifetime = false
                    var pendingAny = false
                    val planId = pendingPurchasePlanId
                    pendingPurchasePlanId = null

                    for (purchase in purchases) {
                        val isSub = purchase.products.contains(SubscriptionEntitlements.PRO_SUBSCRIPTION_ID)
                        val isLifetime = purchase.products.contains(SubscriptionEntitlements.PRO_LIFETIME_PRODUCT_ID)
                        if (!isSub && !isLifetime) continue
                        when (purchase.purchaseState) {
                            Purchase.PurchaseState.PURCHASED -> {
                                if (isSub && !isLifetime && purchase.isSuspended) continue
                                if (!purchase.isAcknowledged) {
                                    acknowledgePurchase(purchase)
                                }
                                grantedAny = true
                                if (isLifetime) grantedLifetime = true
                            }
                            Purchase.PurchaseState.PENDING -> {
                                pendingAny = true
                            }
                            else -> Unit
                        }
                    }

                    if (grantedAny) {
                        val resolvedPlanId = if (grantedLifetime) {
                            SubscriptionEntitlements.PLAN_LIFETIME
                        } else {
                            planId
                        }
                        cache.saveVerifiedState(true, resolvedPlanId)
                        _state.update {
                            it.copy(
                                isPro = true,
                                activeBasePlanId = resolvedPlanId ?: it.activeBasePlanId,
                                isUsingOfflineCache = false,
                                isSuspended = false,
                                isLoading = false,
                                statusMessage = if (grantedLifetime) {
                                    "Welcome to Zero-Trace Pro Lifetime!"
                                } else {
                                    "Welcome to Zero-Trace Pro!"
                                },
                                errorMessage = null
                            )
                        }
                    } else if (pendingAny) {
                        _state.update {
                            it.copy(
                                isLoading = false,
                                statusMessage = "Payment pending confirmation (e.g., UPI mandate). Pro will unlock automatically once Google Play confirms it."
                            )
                        }
                    }
                }
            }
            BillingClient.BillingResponseCode.USER_CANCELED -> {
                pendingPurchasePlanId = null
                _state.update { it.copy(isLoading = false) }
            }
            BillingClient.BillingResponseCode.ITEM_ALREADY_OWNED -> {
                pendingPurchasePlanId = null
                scope.launch { refreshPurchases(showFeedback = true) }
            }
            else -> {
                pendingPurchasePlanId = null
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = "Purchase failed (code ${billingResult.responseCode}): ${billingResult.debugMessage.ifBlank { "please try again." }}"
                    )
                }
            }
        }
    }

    fun clearFeedback() {
        _state.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun release() {
        runCatching { billingClient.endConnection() }
        scope.cancel()
    }

    private suspend fun applyOfflineFallback() {
        val cached = cache.readCachedEntitlement()
        val valid = cached != null && cached.isValidOffline()
        _state.update {
            it.copy(
                isPro = valid,
                activeBasePlanId = if (valid) cached?.basePlanId else null,
                isUsingOfflineCache = valid
            )
        }
    }

    private suspend fun acknowledgePurchase(purchase: Purchase): Boolean {
        val ackParams = AcknowledgePurchaseParams.newBuilder()
            .setPurchaseToken(purchase.purchaseToken)
            .build()
        val res = billingClient.acknowledgePurchase(ackParams)
        return res.responseCode == BillingClient.BillingResponseCode.OK
    }

    /**
     * Picks the best eligible offer for [basePlanId]: prefers a free-trial offer if Google Play
     * returns one for this user, otherwise falls back to the base plan offer.
     */
    private fun resolveBestOffer(details: ProductDetails, basePlanId: String): PlanOfferInfo? {
        val offers = details.subscriptionOfferDetails?.filter { it.basePlanId == basePlanId }
            .orEmpty()
        if (offers.isEmpty()) return null

        val trialOffer = offers.firstOrNull { offer ->
            offer.pricingPhases.pricingPhaseList.any { it.priceAmountMicros == 0L }
        }
        val chosen = trialOffer ?: offers.firstOrNull { it.offerId == null } ?: offers.first()
        val phases = chosen.pricingPhases.pricingPhaseList
        val recurring = phases.lastOrNull() ?: return null
        val freePhase = phases.firstOrNull { it.priceAmountMicros == 0L }

        return PlanOfferInfo(
            basePlanId = chosen.basePlanId,
            offerToken = chosen.offerToken,
            formattedRecurringPrice = recurring.formattedPrice,
            billingPeriodIso = recurring.billingPeriod,
            hasFreeTrial = freePhase != null,
            trialPeriodLabel = freePhase?.let { SubscriptionEntitlements.formatIsoPeriod(it.billingPeriod) },
            priceAmountMicros = recurring.priceAmountMicros,
            priceCurrencyCode = recurring.priceCurrencyCode
        )
    }

    /**
     * Resolves the one-time purchase option for `vault_pro_lifetime` (PBL 9.2+ multi-purchase-option
     * list with legacy single-offer fallback). Never emits an empty offerToken.
     */
    private fun resolveLifetimeOffer(details: ProductDetails): LifetimeOfferInfo? {
        val multiOffers = details.oneTimePurchaseOfferDetailsList.orEmpty()
        val chosen = multiOffers.firstOrNull {
            it.purchaseOptionId == SubscriptionEntitlements.LIFETIME_PURCHASE_OPTION_ID
        } ?: multiOffers.firstOrNull() ?: details.oneTimePurchaseOfferDetails ?: return null

        return LifetimeOfferInfo(
            formattedPrice = chosen.formattedPrice,
            offerToken = chosen.offerToken?.takeIf { it.isNotBlank() },
            priceAmountMicros = chosen.priceAmountMicros,
            priceCurrencyCode = chosen.priceCurrencyCode
        )
    }
}
