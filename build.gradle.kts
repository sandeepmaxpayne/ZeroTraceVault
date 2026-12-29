// Top-level build file — AGP 9.5.3 enables built-in Kotlin by default (no kotlin-android plugin).
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
