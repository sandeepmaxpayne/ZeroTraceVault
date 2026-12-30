package com.zerotrace.vault.ui.paywall

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.zerotrace.vault.billing.BillingManager
import com.zerotrace.vault.billing.SubscriptionEntitlements
import com.zerotrace.vault.core.security.findActivity
import com.zerotrace.vault.ui.components.PrivacyPolicyDialog
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle

/**
 * Play-Policy-compliant subscription paywall (Subscription Plan v4 Section 3 & 6.2).
 *
 * Improvements over baseline:
 * - Reads live localized pricing, billing periods, and free-trial eligibility from Play Billing
 * - Never promises a free trial when Google Play says the selected offer has no trial phase
 * - Displays clear auto-renewal and cancellation terms required by Google Play Subscriptions policy
 * - Provides Restore Purchases and direct Play Store Manage Subscription link
 * - Styled in Zero-Trace Vault's compact Light Daylight / Dark OLED Material 3 palette
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProPaywallScreen(
    billingManager: BillingManager,
    triggerReason: String? = null,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val subState by billingManager.state.collectAsState()
    var selectedPlanId by remember { mutableStateOf(SubscriptionEntitlements.PLAN_YEARLY) }
    var showPrivacyDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        billingManager.clearFeedback()
        billingManager.startConnectionAndRefresh()
    }

    val yearlyOffer = subState.yearlyPlan
    val monthlyOffer = subState.monthlyPlan
    val lifetimeOffer = subState.lifetimePlan
    val isLifetimeSelected = selectedPlanId == SubscriptionEntitlements.PLAN_LIFETIME
    val selectedSubOffer = when (selectedPlanId) {
        SubscriptionEntitlements.PLAN_YEARLY -> yearlyOffer
        SubscriptionEntitlements.PLAN_MONTHLY -> monthlyOffer
        else -> null
    }
    val hasLiveTrial = selectedSubOffer?.hasFreeTrial == true
    val isSelectedOfferAvailable = if (isLifetimeSelected) lifetimeOffer != null else selectedSubOffer != null
    val yearlySavingsPct = SubscriptionEntitlements.computeYearlySavingsPercent(monthlyOffer, yearlyOffer)

    val fallbackLabel = if (subState.offersLoaded) {
        SubscriptionEntitlements.UNAVAILABLE_PRICE_LABEL
    } else {
        SubscriptionEntitlements.LOADING_PRICE_LABEL
    }
    val yearlyPriceLabel = yearlyOffer?.let { "${it.formattedRecurringPrice} / ${it.cycleLabel}" }
        ?: fallbackLabel
    val monthlyPriceLabel = monthlyOffer?.let { "${it.formattedRecurringPrice} / ${it.cycleLabel}" }
        ?: fallbackLabel
    val lifetimePriceLabel = lifetimeOffer?.formattedPrice ?: fallbackLabel

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                modifier = Modifier.statusBarsPadding(),
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                ),
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("Zero-Trace Pro", style = MaterialTheme.typography.titleLarge)
                        if (subState.isPro) {
                            StatusPill("ACTIVE", MaterialTheme.colorScheme.secondary, showDot = true)
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = "Close")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(56.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(30.dp)
                )
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = "Stream & Protect Without Limits",
                    style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Bold),
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Upgrade convenience, throughput, and stealth while core AES-256-GCM stays free forever.",
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (!triggerReason.isNullOrBlank()) {
                StatusPill(
                    label = triggerReason,
                    accentColor = MaterialTheme.colorScheme.primary,
                    showDot = false
                )
            }

            // Trust-First strip
            VaultCard(
                modifier = Modifier.fillMaxWidth(),
                containerColor = MaterialTheme.colorScheme.secondary.copy(alpha = 0.08f),
                borderColor = MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Always Free: AES-256-GCM encryption, recovery phrase, and decrypting or exporting existing .encv files — even after cancellation.",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }

            // Pro Features List
            VaultCard(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Included in Pro",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold)
                    )
                    val proFeatures = listOf(
                        "Instant on-the-fly chunked video & audio streaming (0 B on disk)",
                        "Turbo Batch Mode: 2 MB buffer, 3 parallel files + background service",
                        "Unlimited file & 4K video sizes (Free capped at 500 MB per file)",
                        "Hardware Biometric Unlock (Class 3 StrongBox / TEE)",
                        "Decoy / Duress Vault PIN & Calculator Disguise app icon",
                        "Embedded encrypted thumbnails, playback speed & custom auto-lock"
                    )
                    proFeatures.forEach { feature ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.secondary,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = feature,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline, thickness = 0.5.dp)
                    Text(
                        text = "Free Tier includes: Hardware Fast (256 KB) & Battery Saver (64 KB) modes, sequential multi-file & folder encryption (≤ 500 MB/file), master password + 12-word recovery, full-file decrypt/save, and self-contained .encv export.",
                        style = CryptoBadgeTextStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Status / Error feedback
            subState.errorMessage?.let { err ->
                VaultCard(
                    modifier = Modifier.fillMaxWidth(),
                    containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.08f),
                    borderColor = MaterialTheme.colorScheme.error.copy(alpha = 0.4f)
                ) {
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
            subState.statusMessage?.let { msg ->
                VaultCard(
                    modifier = Modifier.fillMaxWidth(),
                    containerColor = MaterialTheme.colorScheme.secondary.copy(alpha = 0.08f),
                    borderColor = MaterialTheme.colorScheme.secondary.copy(alpha = 0.4f)
                ) {
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            if (subState.isPro) {
                VaultCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StatusPill(subState.activePlanLabel, MaterialTheme.colorScheme.secondary, showDot = true)
                        Text(
                            text = when {
                                subState.isUsingOfflineCache ->
                                    "Verified offline cache active (7-day grace window)."
                                subState.isLifetimePro ->
                                    "Lifetime Pro is permanently unlocked on this Google Play account."
                                else ->
                                    "All Pro features are unlocked on this device."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                        if (!subState.isLifetimePro) {
                            OutlinedButton(
                                onClick = {
                                    val intent = Intent(
                                        Intent.ACTION_VIEW,
                                        Uri.parse(SubscriptionEntitlements.manageSubscriptionsUrl(context.packageName))
                                    )
                                    runCatching { context.startActivity(intent) }
                                }
                            ) {
                                Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Manage Subscription on Play")
                            }
                        }
                    }
                }
            } else {
                if (subState.offersLoaded && yearlyOffer == null && monthlyOffer == null && lifetimeOffer == null) {
                    VaultCard(
                        modifier = Modifier.fillMaxWidth(),
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
                    ) {
                        val codeHint = subState.unfetchedStatusCode?.let { " (code $it)" } ?: ""
                        Text(
                            text = "Pro plans are currently unavailable from Google Play$codeHint. Please check your connection or try again shortly.",
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                // Plan Cards
                PlanOptionCard(
                    title = "Yearly Plan",
                    badge = if (yearlySavingsPct != null) "SAVE $yearlySavingsPct%" else "BEST VALUE",
                    price = yearlyPriceLabel,
                    subtitle = buildString {
                        if (yearlyOffer?.hasFreeTrial == true && yearlyOffer.trialPeriodLabel != null) {
                            append("${yearlyOffer.trialPeriodLabel} free trial • ")
                        }
                        append("Auto-renews yearly • Cancel anytime")
                    },
                    selected = selectedPlanId == SubscriptionEntitlements.PLAN_YEARLY,
                    onClick = { selectedPlanId = SubscriptionEntitlements.PLAN_YEARLY }
                )

                PlanOptionCard(
                    title = "Monthly Plan",
                    badge = null,
                    price = monthlyPriceLabel,
                    subtitle = buildString {
                        if (monthlyOffer?.hasFreeTrial == true && monthlyOffer.trialPeriodLabel != null) {
                            append("${monthlyOffer.trialPeriodLabel} free trial • ")
                        }
                        append("Auto-renews monthly • Cancel anytime")
                    },
                    selected = selectedPlanId == SubscriptionEntitlements.PLAN_MONTHLY,
                    onClick = { selectedPlanId = SubscriptionEntitlements.PLAN_MONTHLY }
                )

                PlanOptionCard(
                    title = "Lifetime Unlock",
                    badge = "ONE-TIME",
                    price = lifetimePriceLabel,
                    subtitle = "Pay once • Forever Pro • No renewal",
                    selected = isLifetimeSelected,
                    onClick = { selectedPlanId = SubscriptionEntitlements.PLAN_LIFETIME }
                )

                Button(
                    onClick = {
                        context.findActivity()?.let { activity ->
                            if (isLifetimeSelected) {
                                billingManager.launchLifetimeFlow(activity)
                            } else {
                                billingManager.launchSubscriptionFlow(activity, selectedPlanId)
                            }
                        }
                    },
                    enabled = !subState.isLoading && isSelectedOfferAvailable,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    )
                ) {
                    if (subState.isLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                    } else {
                        val ctaText = when {
                            !isSelectedOfferAvailable && !subState.offersLoaded -> "Loading Google Play Plans…"
                            !isSelectedOfferAvailable -> "Plan Not Yet Available"
                            isLifetimeSelected -> "Unlock Pro Lifetime"
                            hasLiveTrial && selectedSubOffer?.trialPeriodLabel != null ->
                                "Start ${selectedSubOffer.trialPeriodLabel} Free Trial"
                            else ->
                                "Continue with ${if (selectedPlanId == SubscriptionEntitlements.PLAN_YEARLY) "Yearly" else "Monthly"} Pro"
                        }
                        Text(ctaText, fontWeight = FontWeight.SemiBold)
                    }
                }

                // Required Google Play subscription auto-renewal & pricing disclosure
                Text(
                    text = "Payment is charged to your Google Play account. Monthly & Yearly subscriptions auto-renew unless canceled at least 24 hours before the end of the current period in Google Play > Payments & subscriptions. Lifetime Unlock is a single one-time purchase with no renewal. Exact localized price and trial eligibility are shown by Google Play before confirmation. Your Google Play billing account is independent from any cloud storage account.",
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 4.dp)
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    enabled = !subState.isLoading,
                    onClick = { billingManager.restorePurchases() }
                ) {
                    Text("Restore Purchases", style = MaterialTheme.typography.bodySmall)
                }
                TextButton(
                    onClick = { showPrivacyDialog = true }
                ) {
                    Text("Privacy Policy", style = MaterialTheme.typography.bodySmall)
                }
                if (subState.isSuspended) {
                    TextButton(
                        onClick = {
                            val intent = Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse(SubscriptionEntitlements.manageSubscriptionsUrl(context.packageName))
                            )
                            runCatching { context.startActivity(intent) }
                        }
                    ) {
                        Text("Fix Payment", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }

    if (showPrivacyDialog) {
        PrivacyPolicyDialog(onDismiss = { showPrivacyDialog = false })
    }
}

@Composable
private fun PlanOptionCard(
    title: String,
    badge: String?,
    price: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val borderColor = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
    val containerColor = if (selected) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)
    } else {
        MaterialTheme.colorScheme.surface
    }
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
        color = containerColor,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            RadioButton(selected = selected, onClick = onClick)
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    if (badge != null) {
                        StatusPill(badge, MaterialTheme.colorScheme.secondary, showDot = false)
                    }
                }
                Text(
                    text = price,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = subtitle,
                    style = CryptoBadgeTextStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
