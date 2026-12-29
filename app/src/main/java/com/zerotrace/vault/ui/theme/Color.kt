package com.zerotrace.vault.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color

// Exact semantic color tokens from Zero-Knowledge Encrypted Vault Blueprint v4 (Section 7A)
val DarkBackground = Color(0xFF090B0E)      // Deep Obsidian
val DarkSurface = Color(0xFF12161F)         // Midnight Slate
val DarkSurfaceElevated = Color(0xFF1A202E) // Steel Slate
val DarkBorder = Color(0xFF1E2636)          // Muted Navy
val DarkSecurityEmerald = Color(0xFF10B981) // Verified Emerald
val DarkStreamCyan = Color(0xFF38BDF8)      // Electric Cyan
val DarkTextPrimary = Color(0xFFF1F5F9)     // Ice White
val DarkTextSecondary = Color(0xFF94A3B8)   // Cool Gray
val DarkPanicRed = Color(0xFFF43F5E)        // Crimson Rose

val LightBackground = Color(0xFFF8FAFC)      // Cool Alabaster
val LightSurface = Color(0xFFFFFFFF)         // Pure White
val LightSurfaceElevated = Color(0xFFF1F5F9) // Soft Mist
val LightBorder = Color(0xFFE2E8F0)          // Crisp Slate
val LightSecurityEmerald = Color(0xFF059669) // Deep Emerald
val LightStreamBlue = Color(0xFF0284C7)      // Ocean Blue
val LightTextPrimary = Color(0xFF0F172A)     // Ink Slate
val LightTextSecondary = Color(0xFF475569)   // Muted Slate
val LightPanicRed = Color(0xFFE11D48)        // Signal Red

val DarkVaultColorScheme = darkColorScheme(
    primary = DarkStreamCyan,
    onPrimary = Color(0xFF041520),
    secondary = DarkSecurityEmerald,
    onSecondary = Color(0xFF031F16),
    background = DarkBackground,
    onBackground = DarkTextPrimary,
    surface = DarkSurface,
    onSurface = DarkTextPrimary,
    surfaceVariant = DarkSurfaceElevated,
    onSurfaceVariant = DarkTextSecondary,
    outline = DarkBorder,
    error = DarkPanicRed,
    onError = Color.White
)

val LightVaultColorScheme = lightColorScheme(
    primary = LightStreamBlue,
    onPrimary = Color.White,
    secondary = LightSecurityEmerald,
    onSecondary = Color.White,
    background = LightBackground,
    onBackground = LightTextPrimary,
    surface = LightSurface,
    onSurface = LightTextPrimary,
    surfaceVariant = LightSurfaceElevated,
    onSurfaceVariant = LightTextSecondary,
    outline = LightBorder,
    error = LightPanicRed,
    onError = Color.White
)
