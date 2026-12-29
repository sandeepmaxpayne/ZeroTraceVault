package com.zerotrace.vault.core.crypto

/**
 * Low-level JNI interface into libvault_gpu_crypto.so (compiled with NDK 28 + 16 KB ELF alignment).
 * Method names and signatures must match jni_bridge.cpp verbatim.
 */
object NativeGpuBridge {
    val isLoaded: Boolean
    val loadError: String?

    init {
        var loaded = false
        var err: String? = null
        try {
            System.loadLibrary("vault_gpu_crypto")
            loaded = true
        } catch (t: Throwable) {
            err = t.message ?: t.javaClass.simpleName
        }
        isLoaded = loaded
        loadError = err
    }

    external fun nativeInitGpu(preferBackend: Int): Int
    external fun nativeGetDeviceName(): String
    external fun nativeGetLastError(): String
    external fun nativeGpuAes256GcmCrypt(
        backendId: Int,
        key32: ByteArray,
        iv12: ByteArray,
        aad: ByteArray?,
        data: ByteArray,
        outTag16: ByteArray,
        isEncrypt: Boolean
    ): Boolean
    external fun nativeArgon2id(
        password: ByteArray,
        salt: ByteArray,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int,
        outLen: Int
    ): ByteArray?
    external fun nativeReleaseGpu()
}
