package com.zerotrace.vault.core.security

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

/**
 * In-memory-only session holder for the unwrapped Vault Master Key (Blueprint v4 Section 8A).
 * NEVER persists VMK to SavedStateHandle, Bundle, SharedPreferences, or disk.
 */
object VaultSessionManager {
    @Volatile
    private var activeVmk: ByteArray? = null

    private val _isUnlocked = MutableStateFlow(false)
    val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    private val _isDecoyMode = MutableStateFlow(false)
    val isDecoyMode: StateFlow<Boolean> = _isDecoyMode.asStateFlow()

    private val _ramBufferBytes = MutableStateFlow(0L)
    val ramBufferBytes: StateFlow<Long> = _ramBufferBytes.asStateFlow()

    private val _privacyBlurEnabled = MutableStateFlow(false)
    val privacyBlurEnabled: StateFlow<Boolean> = _privacyBlurEnabled.asStateFlow()

    private val backgroundedAtMs = AtomicLong(0L)
    private val lockListeners = mutableListOf<() -> Unit>()

    fun registerOnLockListener(listener: () -> Unit) {
        synchronized(lockListeners) {
            lockListeners.add(listener)
        }
    }

    fun unlock(vmk: ByteArray, decoy: Boolean) {
        synchronized(this) {
            RamZeroizer.zero(activeVmk)
            activeVmk = vmk.copyOf()
            RamZeroizer.zero(vmk)
            backgroundedAtMs.set(0L)
            _isDecoyMode.value = decoy
            _isUnlocked.value = true
        }
    }

    /**
     * Returns a defensive copy of the active VMK. Caller MUST zero it via RamZeroizer.zero() in finally.
     */
    fun borrowVmkCopy(): ByteArray? {
        synchronized(this) {
            return activeVmk?.copyOf()
        }
    }

    fun togglePrivacyBlur() {
        _privacyBlurEnabled.value = !_privacyBlurEnabled.value
    }

    fun updateRamBufferBytes(bytes: Long) {
        _ramBufferBytes.value = bytes.coerceAtLeast(0L)
    }

    fun onAppBackgrounded() {
        backgroundedAtMs.set(System.currentTimeMillis())
    }

    fun onAppForegrounded(timeoutSeconds: Int) {
        val bgAt = backgroundedAtMs.getAndSet(0L)
        if (!_isUnlocked.value || bgAt == 0L) return
        if (timeoutSeconds == 0) {
            panicLock()
            return
        }
        val elapsedSec = (System.currentTimeMillis() - bgAt) / 1000L
        if (timeoutSeconds > 0 && elapsedSec >= timeoutSeconds) {
            panicLock()
        }
    }

    /**
     * Immediately zeroes VMK in RAM, clears memory caches, and resets app back to VaultUnlockScreen.
     */
    fun panicLock() {
        val listenersCopy: List<() -> Unit>
        synchronized(this) {
            RamZeroizer.zero(activeVmk)
            activeVmk = null
            _isUnlocked.value = false
            _isDecoyMode.value = false
            _ramBufferBytes.value = 0L
            synchronized(lockListeners) {
                listenersCopy = lockListeners.toList()
            }
        }
        listenersCopy.forEach { runCatching { it() } }
    }
}
