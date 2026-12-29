package com.zerotrace.vault.core.security

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext

/**
 * Applies WindowManager.LayoutParams.FLAG_SECURE while the enclosing composable is active,
 * preventing screenshots, screen recording, and recent-apps preview thumbnails.
 */
@Composable
fun FlagSecureEffect(enabled: Boolean = true) {
    val context = LocalContext.current
    DisposableEffect(context, enabled) {
        val window = context.findActivity()?.window
        if (enabled && window != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            // Keep FLAG_SECURE managed by MainActivity if global hardening is on;
            // only clear if explicitly toggled off by a non-hardened caller.
            if (!enabled && window != null) {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
}

tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}
