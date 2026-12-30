package com.zerotrace.vault.ui.components

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.zerotrace.vault.billing.SubscriptionEntitlements

/**
 * Displays the bundled offline `assets/privacy.html` inside a locked-down WebView dialog
 * (JavaScript disabled, file/content access disabled, no redirect to source code repositories).
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun PrivacyPolicyDialog(
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val policyHtml = remember(context) {
        runCatching {
            context.assets.open("privacy.html").bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrElse {
            "<html><body style='font-family:sans-serif;padding:16px;'>" +
                "<h3>Zero-Trace Vault Privacy Policy</h3>" +
                "<p>All encryption runs locally on your device. No developer servers receive your files or keys.</p>" +
                "</body></html>"
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("Privacy Policy", style = MaterialTheme.typography.titleLarge)
        },
        text = {
            AndroidView(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(420.dp)
                    .clip(RoundedCornerShape(10.dp)),
                factory = { ctx ->
                    WebView(ctx).apply {
                        settings.javaScriptEnabled = false
                        settings.allowFileAccess = false
                        settings.allowContentAccess = false
                        settings.domStorageEnabled = false
                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(
                                view: WebView?,
                                request: WebResourceRequest?
                            ): Boolean {
                                val target = request?.url ?: return true
                                if (target.scheme == "https" && target.host == "policies.google.com") {
                                    runCatching {
                                        ctx.startActivity(Intent(Intent.ACTION_VIEW, target))
                                    }
                                }
                                return true
                            }
                        }
                        loadDataWithBaseURL(null, policyHtml, "text/html", "UTF-8", null)
                    }
                }
            )
        },
        dismissButton = {
            TextButton(
                onClick = {
                    val intent = Intent(
                        Intent.ACTION_VIEW,
                        Uri.parse(SubscriptionEntitlements.PRIVACY_POLICY_URL)
                    )
                    runCatching { context.startActivity(intent) }
                }
            ) {
                Text("Web Copy")
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}
