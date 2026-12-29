package com.zerotrace.vault.data.prefs

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.zerotrace.vault.core.crypto.ComputePreference
import com.zerotrace.vault.core.crypto.EncryptionSpeedMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.vaultDataStore by preferencesDataStore(name = "zerotrace_settings")

data class VaultSettings(
    // User explicitly requested a compact Light design as default; Dark OLED toggle preserved per Blueprint v4!
    val darkMode: Boolean = false,
    val computePreference: ComputePreference = ComputePreference.AUTO_GPU_PRIMARY,
    val encryptionSpeedMode: EncryptionSpeedMode = EncryptionSpeedMode.HARDWARE_FAST,
    val autoLockTimeoutSeconds: Int = 60,
    val panicSensorsEnabled: Boolean = true,
    val calculatorDisguiseEnabled: Boolean = false,
    val calculatorSecretFormula: String = "1337=",
    val stripExifByDefault: Boolean = true,
    val fastStartMp4ByDefault: Boolean = true,
    val maxFailedAttemptsWipe: Int = 0 // 0 = disabled
)

class VaultPreferences(private val context: Context) {
    private object Keys {
        val DARK_MODE = booleanPreferencesKey("dark_mode")
        val COMPUTE_PREF = stringPreferencesKey("compute_pref")
        val SPEED_MODE = stringPreferencesKey("speed_mode")
        val AUTO_LOCK_SEC = intPreferencesKey("auto_lock_sec")
        val PANIC_SENSORS = booleanPreferencesKey("panic_sensors")
        val CALC_DISGUISE = booleanPreferencesKey("calc_disguise")
        val CALC_FORMULA = stringPreferencesKey("calc_formula")
        val STRIP_EXIF = booleanPreferencesKey("strip_exif")
        val FAST_START_MP4 = booleanPreferencesKey("fast_start_mp4")
        val MAX_FAIL_WIPE = intPreferencesKey("max_fail_wipe")
    }

    val settingsFlow: Flow<VaultSettings> = context.vaultDataStore.data.map { p ->
        val compute = runCatching {
            ComputePreference.valueOf(p[Keys.COMPUTE_PREF] ?: ComputePreference.AUTO_GPU_PRIMARY.name)
        }.getOrDefault(ComputePreference.AUTO_GPU_PRIMARY)
        val speedMode = runCatching {
            EncryptionSpeedMode.valueOf(p[Keys.SPEED_MODE] ?: EncryptionSpeedMode.HARDWARE_FAST.name)
        }.getOrDefault(EncryptionSpeedMode.HARDWARE_FAST)
        VaultSettings(
            darkMode = p[Keys.DARK_MODE] ?: false,
            computePreference = compute,
            encryptionSpeedMode = speedMode,
            autoLockTimeoutSeconds = p[Keys.AUTO_LOCK_SEC] ?: 60,
            panicSensorsEnabled = p[Keys.PANIC_SENSORS] ?: true,
            calculatorDisguiseEnabled = p[Keys.CALC_DISGUISE] ?: false,
            calculatorSecretFormula = p[Keys.CALC_FORMULA] ?: "1337=",
            stripExifByDefault = p[Keys.STRIP_EXIF] ?: true,
            fastStartMp4ByDefault = p[Keys.FAST_START_MP4] ?: true,
            maxFailedAttemptsWipe = p[Keys.MAX_FAIL_WIPE] ?: 0
        )
    }

    suspend fun setDarkMode(enabled: Boolean) {
        context.vaultDataStore.edit { it[Keys.DARK_MODE] = enabled }
    }

    suspend fun setComputePreference(pref: ComputePreference) {
        context.vaultDataStore.edit { it[Keys.COMPUTE_PREF] = pref.name }
    }

    suspend fun setEncryptionSpeedMode(mode: EncryptionSpeedMode) {
        context.vaultDataStore.edit { it[Keys.SPEED_MODE] = mode.name }
    }

    suspend fun setAutoLockSeconds(seconds: Int) {
        context.vaultDataStore.edit { it[Keys.AUTO_LOCK_SEC] = seconds }
    }

    suspend fun setPanicSensors(enabled: Boolean) {
        context.vaultDataStore.edit { it[Keys.PANIC_SENSORS] = enabled }
    }

    suspend fun setCalculatorDisguise(enabled: Boolean) {
        context.vaultDataStore.edit { it[Keys.CALC_DISGUISE] = enabled }
    }

    suspend fun setCalculatorFormula(formula: String) {
        context.vaultDataStore.edit { it[Keys.CALC_FORMULA] = formula.ifBlank { "1337=" } }
    }

    suspend fun setStripExif(enabled: Boolean) {
        context.vaultDataStore.edit { it[Keys.STRIP_EXIF] = enabled }
    }

    suspend fun setFastStartMp4(enabled: Boolean) {
        context.vaultDataStore.edit { it[Keys.FAST_START_MP4] = enabled }
    }
}
