package com.zerotrace.vault.ui.unlock

import androidx.biometric.AuthenticationRequest
import androidx.biometric.AuthenticationRequest.Biometric
import androidx.biometric.AuthenticationResult
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.biometric.compose.rememberAuthenticationLauncher
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zerotrace.vault.core.crypto.AesGcmGpuEngine
import com.zerotrace.vault.core.crypto.RecoveryPhraseGenerator
import com.zerotrace.vault.core.crypto.VaultKeyManager
import com.zerotrace.vault.core.keystore.BiometricKeystoreHelper
import com.zerotrace.vault.core.security.RamZeroizer
import com.zerotrace.vault.core.security.VaultSessionManager
import com.zerotrace.vault.ui.components.ComputeEnginePill
import com.zerotrace.vault.ui.components.StatusPill
import com.zerotrace.vault.ui.components.VaultCard
import com.zerotrace.vault.ui.theme.CryptoBadgeTextStyle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Screen 1 from Blueprint v4 (Section 8B):
 * Uses androidx.biometric:biometric-compose:1.4.0 rememberAuthenticationLauncher with
 * Class 3 CryptoObject bound to StrongBox / Hardware TEE Android Keystore.
 * First launch creates the vault + 12-word recovery phrase + optional biometric enrollment.
 */
@Composable
fun VaultUnlockScreen(
    keyManager: VaultKeyManager,
    darkMode: Boolean,
    isPro: Boolean = false,
    onRequestProUpgrade: (reason: String?) -> Unit = {},
    onToggleTheme: () -> Unit,
    onUnlocked: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val telemetry by AesGcmGpuEngine.telemetry.collectAsState()

    val isInitialized = remember { mutableStateOf(keyManager.isVaultInitialized()) }
    val securityLevel = remember { BiometricKeystoreHelper.detectSecurityLevel(context) }
    val strongBioAvailable = remember {
        BiometricKeystoreHelper.checkStrongBiometricStatus(context) == BiometricManager.BIOMETRIC_SUCCESS
    }
    var hasBioCopy by remember { mutableStateOf(keyManager.hasBiometricCopy()) }

    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var isWorking by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var autoBioLaunched by rememberSaveable { mutableStateOf(false) }

    // First-run recovery phrase modal
    var generatedRecoveryWords by remember { mutableStateOf<List<String>?>(null) }
    var pendingUnlockVmk by remember { mutableStateOf<ByteArray?>(null) }
    var pendingEnrollBio by remember { mutableStateOf(false) }

    // Recovery dialog
    var showRecoveryDialog by remember { mutableStateOf(false) }
    var recoveryInput by remember { mutableStateOf("") }
    var recoveryNewPassword by remember { mutableStateOf("") }

    // AndroidX Biometric Compose 1.4.0 launcher (no FragmentActivity required!)
    val bioUnlockLauncher = rememberAuthenticationLauncher { result ->
        when (result) {
            is AuthenticationResult.Success -> {
                val cipher = result.crypto?.cipher
                if (cipher != null) {
                    if (pendingEnrollBio && pendingUnlockVmk != null) {
                        val saved = keyManager.saveBiometricWrappedVmk(pendingUnlockVmk!!, cipher)
                        hasBioCopy = saved
                        pendingEnrollBio = false
                        val vmk = pendingUnlockVmk!!
                        pendingUnlockVmk = null
                        VaultSessionManager.unlock(vmk, decoy = false)
                        onUnlocked()
                    } else {
                        when (val unlockRes = keyManager.unlockWithBiometric(cipher)) {
                            is VaultKeyManager.UnlockResult.Unlocked -> {
                                VaultSessionManager.unlock(unlockRes.vmk, unlockRes.isDecoy)
                                onUnlocked()
                            }
                            is VaultKeyManager.UnlockResult.BiometricInvalidated -> {
                                hasBioCopy = false
                                errorMsg = "Biometrics changed. Unlock once with your master password."
                            }
                            is VaultKeyManager.UnlockResult.Failed -> {
                                errorMsg = unlockRes.reason
                            }
                            VaultKeyManager.UnlockResult.WrongPassword -> {
                                errorMsg = "Biometric key unwrap failed."
                            }
                        }
                    }
                }
            }
            is AuthenticationResult.CustomFallbackSelected -> {
                if (pendingEnrollBio && pendingUnlockVmk != null) {
                    pendingEnrollBio = false
                    val vmk = pendingUnlockVmk!!
                    pendingUnlockVmk = null
                    VaultSessionManager.unlock(vmk, decoy = false)
                    onUnlocked()
                }
            }
            is AuthenticationResult.Error -> {
                if (pendingEnrollBio && pendingUnlockVmk != null) {
                    pendingEnrollBio = false
                    val vmk = pendingUnlockVmk!!
                    pendingUnlockVmk = null
                    VaultSessionManager.unlock(vmk, decoy = false)
                    onUnlocked()
                } else if (result.errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                    result.errorCode != BiometricPrompt.ERROR_CANCELED &&
                    result.errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                ) {
                    errorMsg = result.errString.toString()
                }
            }
        }
    }

    fun launchBiometricUnlock() {
        val iv = keyManager.getBiometricIvOrNull() ?: return
        when (val cipherRes = BiometricKeystoreHelper.initDecryptCipher(iv)) {
            is BiometricKeystoreHelper.DecryptCipherResult.Ready -> {
                val request = AuthenticationRequest.biometricRequest(
                    title = "Unlock Zero-Trace Vault",
                    Biometric.Fallback.CustomOption("Use password", Biometric.Fallback.ICON_TYPE_PASSWORD)
                ) {
                    setSubtitle("Hardware-enforced Class 3 biometric")
                    setMinStrength(Biometric.Strength.Class3(BiometricPrompt.CryptoObject(cipherRes.cipher)))
                }
                bioUnlockLauncher.launch(request)
            }
            BiometricKeystoreHelper.DecryptCipherResult.KeyInvalidated -> {
                keyManager.clearBiometricCopy()
                hasBioCopy = false
                errorMsg = "Biometric key invalidated (new enrollment detected). Enter master password."
            }
            BiometricKeystoreHelper.DecryptCipherResult.MissingOrError -> {
                errorMsg = "Biometric key unavailable. Use master password."
            }
        }
    }

    fun launchBiometricEnroll(vmk: ByteArray) {
        if (!isPro) {
            VaultSessionManager.unlock(vmk, decoy = false)
            onUnlocked()
            return
        }
        val encCipher = BiometricKeystoreHelper.initEncryptCipherOrNull(context)
        if (encCipher == null) {
            VaultSessionManager.unlock(vmk, decoy = false)
            onUnlocked()
            return
        }
        pendingUnlockVmk = vmk
        pendingEnrollBio = true
        val request = AuthenticationRequest.biometricRequest(
            title = "Enable Biometric Unlock",
            Biometric.Fallback.CustomOption("Skip for now", Biometric.Fallback.ICON_TYPE_PASSWORD)
        ) {
            setSubtitle("Binds Vault Master Key to ${securityLevel.badgeLabel}")
            setMinStrength(Biometric.Strength.Class3(BiometricPrompt.CryptoObject(encCipher)))
        }
        bioUnlockLauncher.launch(request)
    }

    // Auto-launch BiometricPrompt once on startup if initialized, Pro, & enrolled
    LaunchedEffect(isInitialized.value, hasBioCopy, strongBioAvailable, isPro) {
        if (!autoBioLaunched && isPro && isInitialized.value && hasBioCopy && strongBioAvailable) {
            autoBioLaunched = true
            launchBiometricUnlock()
        }
    }

    val pulseTransition = rememberInfiniteTransition(label = "bioPulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1f,
        targetValue = 1.14f,
        animationSpec = infiniteRepeatable(tween(1400, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "pulseScale"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Compact top bar with GPU pill & Light/Dark toggle
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            ComputeEnginePill(backend = telemetry.activeBackend)
            Row(verticalAlignment = Alignment.CenterVertically) {
                StatusPill(
                    label = securityLevel.badgeLabel,
                    accentColor = if (strongBioAvailable) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.width(4.dp))
                IconButton(onClick = onToggleTheme, modifier = Modifier.size(34.dp)) {
                    Icon(
                        imageVector = if (darkMode) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                        contentDescription = "Toggle theme",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        Spacer(Modifier.height(28.dp))

        // Pulsing emerald shield / biometric emblem
        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(92.dp)) {
            Box(
                modifier = Modifier
                    .size(86.dp)
                    .scale(pulseScale)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.secondary.copy(alpha = 0.10f))
                    .border(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.25f), CircleShape)
            )
            Box(
                modifier = Modifier
                    .size(62.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surface)
                    .border(1.5.dp, MaterialTheme.colorScheme.secondary, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (isInitialized.value && hasBioCopy && strongBioAvailable) {
                        Icons.Rounded.Fingerprint
                    } else {
                        Icons.Rounded.Shield
                    },
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.size(30.dp)
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        Text(
            text = if (isInitialized.value) "ZERO-TRACE VAULT" else "Create Your Vault",
            style = MaterialTheme.typography.displaySmall,
            color = MaterialTheme.colorScheme.onBackground,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = if (isInitialized.value) {
                "AES-256-GCM • ENCV0002 • 0 B plaintext on disk"
            } else {
                "Set a master password to generate your 256-bit VMK & 12-word recovery phrase."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )

        Spacer(Modifier.height(22.dp))

        VaultCard(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp)) {
                if (isInitialized.value && hasBioCopy && strongBioAvailable) {
                    Button(
                        onClick = {
                            errorMsg = null
                            if (isPro) {
                                launchBiometricUnlock()
                            } else {
                                onRequestProUpgrade("Unlock Hardware Biometric Unlock with Pro")
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(44.dp),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isPro) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onSecondary
                        )
                    ) {
                        Icon(Icons.Rounded.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isPro) "Unlock with Biometrics" else "Biometric Unlock (PRO)",
                            fontWeight = FontWeight.SemiBold
                        )
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(Modifier.weight(1f).height(1.dp).background(MaterialTheme.colorScheme.outline))
                        Text(
                            "  or master key  ",
                            style = CryptoBadgeTextStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Box(Modifier.weight(1f).height(1.dp).background(MaterialTheme.colorScheme.outline))
                    }
                }

                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        errorMsg = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = {
                        Text(
                            if (isInitialized.value) "Master Password / Decoy PIN" else "Master Password (min 6 chars)",
                            style = MaterialTheme.typography.bodySmall
                        )
                    },
                    visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    trailingIcon = {
                        IconButton(onClick = { passwordVisible = !passwordVisible }) {
                            Icon(
                                imageVector = if (passwordVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = "Show or hide password"
                            )
                        }
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
                    ),
                    shape = RoundedCornerShape(10.dp)
                )

                if (!isInitialized.value) {
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = {
                            confirmPassword = it
                            errorMsg = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text("Confirm Master Password", style = MaterialTheme.typography.bodySmall) },
                        visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false
                        ),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
                        ),
                        shape = RoundedCornerShape(10.dp)
                    )
                }

                errorMsg?.let { err ->
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                Spacer(Modifier.height(14.dp))

                Button(
                    onClick = {
                        if (isWorking) return@Button
                        if (!isInitialized.value) {
                            if (password.length < 6) {
                                errorMsg = "Use at least 6 characters for your master password."
                                return@Button
                            }
                            if (password != confirmPassword) {
                                errorMsg = "Passwords do not match."
                                return@Button
                            }
                            isWorking = true
                            val chars = password.toCharArray()
                            password = ""
                            confirmPassword = ""
                            scope.launch {
                                val setup = withContext(Dispatchers.Default) {
                                    try {
                                        keyManager.createVault(chars)
                                    } finally {
                                        RamZeroizer.zero(chars)
                                    }
                                }
                                isWorking = false
                                isInitialized.value = true
                                pendingUnlockVmk = setup.vmk
                                generatedRecoveryWords = setup.recoveryWords
                            }
                        } else {
                            if (password.isEmpty()) {
                                errorMsg = "Enter your master password."
                                return@Button
                            }
                            isWorking = true
                            val chars = password.toCharArray()
                            password = ""
                            scope.launch {
                                val result = withContext(Dispatchers.Default) {
                                    try {
                                        keyManager.unlockWithPassword(chars)
                                    } finally {
                                        RamZeroizer.zero(chars)
                                    }
                                }
                                isWorking = false
                                when (result) {
                                    is VaultKeyManager.UnlockResult.Unlocked -> {
                                        VaultSessionManager.unlock(result.vmk, result.isDecoy)
                                        onUnlocked()
                                    }
                                    VaultKeyManager.UnlockResult.WrongPassword -> {
                                        errorMsg = "Incorrect password or decoy PIN."
                                    }
                                    VaultKeyManager.UnlockResult.BiometricInvalidated -> {
                                        errorMsg = "Biometrics reset; try again."
                                    }
                                    is VaultKeyManager.UnlockResult.Failed -> {
                                        errorMsg = result.reason
                                    }
                                }
                            }
                        }
                    },
                    enabled = !isWorking,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    if (isWorking) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Deriving Argon2id Key…")
                    } else {
                        Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (isInitialized.value) "Unlock Vault" else "Create Encrypted Vault",
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                if (isInitialized.value) {
                    Spacer(Modifier.height(6.dp))
                    TextButton(
                        onClick = { showRecoveryDialog = true },
                        modifier = Modifier.align(Alignment.CenterHorizontally)
                    ) {
                        Text(
                            "Recover via 12-Word Phrase",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        Text(
            text = "KDF: Argon2id (64 MiB, t=3) • Cipher: AES-256-GCM\nEngine: ${telemetry.deviceName}",
            style = CryptoBadgeTextStyle,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            lineHeight = 16.sp
        )
    }

    // Recovery phrase backup modal on vault creation
    generatedRecoveryWords?.let { words ->
        AlertDialog(
            onDismissRequest = {},
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Save Your 12-Word Recovery Phrase", style = MaterialTheme.typography.titleLarge) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Write these words down offline. Without your password or this phrase, encrypted files cannot be recovered.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant)
                            .border(1.dp, MaterialTheme.colorScheme.outline, RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        words.chunked(3).forEachIndexed { rowIdx, row ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                row.forEachIndexed { colIdx, w ->
                                    val num = rowIdx * 3 + colIdx + 1
                                    Text(
                                        text = "$num. $w",
                                        style = CryptoBadgeTextStyle,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    val vmk = pendingUnlockVmk
                    generatedRecoveryWords = null
                    if (vmk != null && strongBioAvailable) {
                        launchBiometricEnroll(vmk)
                    } else if (vmk != null) {
                        pendingUnlockVmk = null
                        VaultSessionManager.unlock(vmk, decoy = false)
                        onUnlocked()
                    }
                }) {
                    Text(if (strongBioAvailable) "Saved • Setup Biometrics" else "I Saved It • Open Vault")
                }
            }
        )
    }

    // 12-word recovery dialog
    if (showRecoveryDialog) {
        AlertDialog(
            onDismissRequest = { showRecoveryDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("Recover Vault", style = MaterialTheme.typography.titleLarge) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "Enter your 12 space-separated recovery words and choose a new master password.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = { recoveryInput = it },
                        label = { Text("12-Word Phrase") },
                        minLines = 2,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = recoveryNewPassword,
                        onValueChange = { recoveryNewPassword = it },
                        label = { Text("New Master Password") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { showRecoveryDialog = false }) { Text("Cancel") }
            },
            confirmButton = {
                Button(onClick = {
                    val words = RecoveryPhraseGenerator.normalizeAndValidate(recoveryInput)
                    if (words == null) {
                        errorMsg = "Invalid 12-word recovery phrase or checksum."
                        showRecoveryDialog = false
                        return@Button
                    }
                    if (recoveryNewPassword.length < 6) {
                        errorMsg = "New password must be at least 6 characters."
                        showRecoveryDialog = false
                        return@Button
                    }
                    val chars = recoveryNewPassword.toCharArray()
                    recoveryInput = ""
                    recoveryNewPassword = ""
                    showRecoveryDialog = false
                    isWorking = true
                    scope.launch {
                        val res = withContext(Dispatchers.Default) {
                            try {
                                keyManager.recoverWith12Words(words, chars)
                            } finally {
                                RamZeroizer.zero(chars)
                            }
                        }
                        isWorking = false
                        when (res) {
                            is VaultKeyManager.UnlockResult.Unlocked -> {
                                hasBioCopy = false
                                VaultSessionManager.unlock(res.vmk, decoy = false)
                                onUnlocked()
                            }
                            is VaultKeyManager.UnlockResult.Failed -> errorMsg = res.reason
                            else -> errorMsg = "Recovery failed."
                        }
                    }
                }) {
                    Text("Restore")
                }
            }
        )
    }
}
