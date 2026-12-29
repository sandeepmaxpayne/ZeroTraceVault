package com.zerotrace.vault.ui.components

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager

/**
 * Switches Android launcher activity-alias between Zero-Trace Vault and disguised Calculator app
 * (Blueprint v4 Section 9B).
 */
object LauncherAliasHelper {
    private const val VAULT_ALIAS = "com.zerotrace.vault.VaultLauncherAlias"
    private const val CALC_ALIAS = "com.zerotrace.vault.CalculatorLauncherAlias"

    fun setCalculatorDisguise(context: Context, enabled: Boolean) {
        val pm = context.packageManager
        val vaultComp = ComponentName(context.packageName, VAULT_ALIAS)
        val calcComp = ComponentName(context.packageName, CALC_ALIAS)

        val enableState = PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        val disableState = PackageManager.COMPONENT_ENABLED_STATE_DISABLED

        pm.setComponentEnabledSetting(
            calcComp,
            if (enabled) enableState else disableState,
            PackageManager.DONT_KILL_APP
        )
        pm.setComponentEnabledSetting(
            vaultComp,
            if (enabled) disableState else enableState,
            PackageManager.DONT_KILL_APP
        )
    }
}
