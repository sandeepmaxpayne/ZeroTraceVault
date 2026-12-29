package com.zerotrace.vault.core.crypto

import com.zerotrace.vault.core.security.RamZeroizer
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * RFC 9106 Argon2id key derivation backed by libvault_gpu_crypto.so.
 * Defaults match mobile-safe high-security parameters (64 MiB, 3 iterations, 1 lane for predictable RAM).
 * Falls back cleanly to PBKDF2-HMAC-SHA256 (310,000 iterations) only if native library is absent (e.g., JVM unit tests).
 */
object Argon2idKdf {
    const val DEFAULT_MEMORY_KIB = 65_536 // 64 MiB (RFC 9106 constrained-memory recommendation)
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 1
    const val KEY_LENGTH_BYTES = 32

    enum class Algorithm(val tag: String) {
        ARGON2ID("argon2id-v19"),
        PBKDF2_SHA256_FALLBACK("pbkdf2-sha256-310k")
    }

    data class DerivedKey(
        val key: ByteArray,
        val algorithm: Algorithm
    )

    fun derive(
        passwordChars: CharArray,
        salt: ByteArray,
        memoryKiB: Int = DEFAULT_MEMORY_KIB,
        iterations: Int = DEFAULT_ITERATIONS,
        parallelism: Int = DEFAULT_PARALLELISM,
        outLen: Int = KEY_LENGTH_BYTES
    ): DerivedKey {
        if (NativeGpuBridge.isLoaded) {
            val charBuf = java.nio.CharBuffer.wrap(passwordChars)
            val byteBuf: ByteBuffer = StandardCharsets.UTF_8.encode(charBuf)
            val pwBytes = ByteArray(byteBuf.remaining())
            byteBuf.get(pwBytes)
            // Clear encoded byte buffer immediately
            if (byteBuf.hasArray()) RamZeroizer.zero(byteBuf.array())

            return try {
                val out = NativeGpuBridge.nativeArgon2id(
                    password = pwBytes,
                    salt = salt,
                    memoryKiB = memoryKiB,
                    iterations = iterations,
                    parallelism = parallelism,
                    outLen = outLen
                ) ?: error("nativeArgon2id returned null")
                DerivedKey(out, Algorithm.ARGON2ID)
            } finally {
                RamZeroizer.zero(pwBytes)
            }
        }

        // Pure JVM fallback used in host unit tests or if native .so failed to load
        val spec = PBEKeySpec(passwordChars, salt, 310_000, outLen * 8)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val derived = factory.generateSecret(spec).encoded
        spec.clearPassword()
        return DerivedKey(derived, Algorithm.PBKDF2_SHA256_FALLBACK)
    }

    fun deriveForAlgorithm(
        algorithmTag: String,
        passwordChars: CharArray,
        salt: ByteArray
    ): ByteArray {
        return if (algorithmTag == Algorithm.ARGON2ID.tag && NativeGpuBridge.isLoaded) {
            derive(passwordChars, salt).key
        } else {
            val spec = PBEKeySpec(passwordChars, salt, 310_000, KEY_LENGTH_BYTES * 8)
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            factory.generateSecret(spec).encoded.also { spec.clearPassword() }
        }
    }
}
