package com.zerotrace.vault.core.security

import java.util.Arrays

/**
 * Best-effort memory zeroization for sensitive key material, nonces, and decrypted chunks.
 */
object RamZeroizer {
    fun zero(bytes: ByteArray?) {
        if (bytes != null) {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    fun zero(chars: CharArray?) {
        if (chars != null) {
            Arrays.fill(chars, '\u0000')
        }
    }
}
