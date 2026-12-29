#include "aes256_cpu.h"
#include "argon2id.h"
#include "gles_engine.h"
#include "vulkan_engine.h"

#include <jni.h>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

using namespace vault_crypto;

enum class BackendId : int {
    NONE = 0,
    VULKAN_GPU = 1,
    GLES_GPU = 2,
    CPU_FALLBACK = 3,
};

struct NativeState {
    std::mutex mu;
    VulkanAesEngine vulkan;
    GlesAesEngine gles;
    std::string lastError;
    bool initialized = false;
};

NativeState& state() {
    static NativeState s;
    return s;
}

// Known NIST FIPS 197 + SP 800-38D AES-256-GCM test vector (Test Case 15 / 16):
// Key:  00..00 (32 bytes) or feffe992...; here we use NIST GCM Test Case 15:
//   Key = feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308
//   IV  = cafebabefacedbaddecaf888
//   PT  = 64 bytes -> CT matches standard AES-256-CTR (counter starting at 2)
bool verifyCtrSelfTest(
    bool (*fn)(const uint32_t[60], const uint8_t[12], uint32_t, uint8_t*, size_t, std::string&, void*),
    void* ctx,
    std::string& errorOut
) {
    static constexpr uint8_t kKey[32] = {
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
        0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
    };
    static constexpr uint8_t kIv[12] = {
        0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
    };
    static constexpr uint8_t kPlain[64] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,
        0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,
        0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39,0x1a,0xaf,0xd2,0x55
    };
    static constexpr uint8_t kExpectedCt[64] = {
        0x52,0x2d,0xc1,0xf0,0x99,0x56,0x7d,0x07,0xf4,0x7f,0x37,0xa3,0x2a,0x84,0x42,0x7d,
        0x64,0x3a,0x8c,0xdc,0xbf,0xe5,0xc0,0xc9,0x75,0x98,0xa2,0xbd,0x25,0x55,0xd1,0xaa,
        0x8c,0xb0,0x8e,0x48,0x59,0x0d,0xbb,0x3d,0xa7,0xb0,0x8b,0x10,0x56,0x82,0x88,0x38,
        0xc5,0xf6,0x1e,0x63,0x93,0xba,0x7a,0x0a,0xbc,0xc9,0xf6,0x62,0x89,0x80,0x15,0xad
    };

    uint32_t rk[60];
    expandKey256(kKey, rk);
    uint8_t buf[64];
    std::memcpy(buf, kPlain, 64);

    if (!fn(rk, kIv, 2u, buf, 64, errorOut, ctx)) {
        wipeBytes(rk, sizeof(rk));
        return false;
    }
    bool match = constantTimeEqual(buf, kExpectedCt, 64);
    if (!match) {
        errorOut = "GPU AES-256-CTR output did not match NIST SP 800-38D Test Case 15";
    }
    wipeBytes(rk, sizeof(rk));
    wipeBytes(buf, sizeof(buf));
    return match;
}

bool callVulkan(const uint32_t rk[60], const uint8_t iv[12], uint32_t c, uint8_t* d, size_t l, std::string& e, void* ctx) {
    return static_cast<VulkanAesEngine*>(ctx)->aes256CtrXor(rk, iv, c, d, l, e);
}

bool callGles(const uint32_t rk[60], const uint8_t iv[12], uint32_t c, uint8_t* d, size_t l, std::string& e, void* ctx) {
    return static_cast<GlesAesEngine*>(ctx)->aes256CtrXor(rk, iv, c, d, l, e);
}

jstring toJString(JNIEnv* env, const std::string& s) {
    return env->NewStringUTF(s.c_str());
}

} // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeInitGpu(JNIEnv* /*env*/, jobject /*thiz*/, jint preferBackend) {
    auto& st = state();
    std::lock_guard<std::mutex> lock(st.mu);
    st.lastError.clear();

    // Release existing if re-initializing
    st.vulkan.release();
    st.gles.release();
    st.initialized = true;

    if (preferBackend == static_cast<int>(BackendId::CPU_FALLBACK)) {
        st.lastError = "CPU mode selected by user";
        return static_cast<jint>(BackendId::CPU_FALLBACK);
    }

    // Tier 1: Vulkan 1.1+ hardware GPU compute
    if (preferBackend == static_cast<int>(BackendId::NONE) ||
        preferBackend == static_cast<int>(BackendId::VULKAN_GPU)) {
        std::string vkErr;
        if (st.vulkan.init(vkErr) && verifyCtrSelfTest(callVulkan, &st.vulkan, vkErr)) {
            return static_cast<jint>(BackendId::VULKAN_GPU);
        }
        st.vulkan.release();
        st.lastError = "Vulkan unavailable: " + vkErr;
    }

    // Tier 2: OpenGL ES 3.1 compute shader fallback
    std::string glErr;
    if (st.gles.init(glErr) && verifyCtrSelfTest(callGles, &st.gles, glErr)) {
        return static_cast<jint>(BackendId::GLES_GPU);
    }
    st.gles.release();
    if (!st.lastError.empty()) st.lastError += " | ";
    st.lastError += "GLES 3.1 unavailable: " + glErr;

    return static_cast<jint>(BackendId::CPU_FALLBACK);
}

JNIEXPORT jstring JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeGetDeviceName(JNIEnv* env, jobject /*thiz*/) {
    auto& st = state();
    std::lock_guard<std::mutex> lock(st.mu);
    if (st.vulkan.isReady()) return toJString(env, st.vulkan.deviceName());
    if (st.gles.isReady()) return toJString(env, st.gles.deviceName());
    return toJString(env, "CPU (ARMv8 / Host JCA)");
}

JNIEXPORT jstring JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeGetLastError(JNIEnv* env, jobject /*thiz*/) {
    auto& st = state();
    std::lock_guard<std::mutex> lock(st.mu);
    return toJString(env, st.lastError);
}

// Performs AES-256-CTR XOR on [data] in-place using the active GPU backend,
// plus computes the exact NIST SP 800-38D 128-bit GCM authentication tag into [outTag16].
// Returns true on success, false if caller should fall back to CPU JCA.
JNIEXPORT jboolean JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeGpuAes256GcmCrypt(
    JNIEnv* env,
    jobject /*thiz*/,
    jint backendId,
    jbyteArray key32Arr,
    jbyteArray iv12Arr,
    jbyteArray aadArr,
    jbyteArray dataArr,
    jbyteArray outTag16Arr,
    jboolean isEncrypt
) {
    if (!key32Arr || !iv12Arr || !dataArr || !outTag16Arr) return JNI_FALSE;
    if (env->GetArrayLength(key32Arr) != 32 ||
        env->GetArrayLength(iv12Arr) != 12 ||
        env->GetArrayLength(outTag16Arr) != 16) {
        return JNI_FALSE;
    }

    jbyte keyBytes[32];
    jbyte ivBytes[12];
    env->GetByteArrayRegion(key32Arr, 0, 32, keyBytes);
    env->GetByteArrayRegion(iv12Arr, 0, 12, ivBytes);

    jsize aadLen = aadArr ? env->GetArrayLength(aadArr) : 0;
    std::vector<uint8_t> aad(size_t(aadLen > 0 ? aadLen : 0));
    if (aadLen > 0) {
        env->GetByteArrayRegion(aadArr, 0, aadLen, reinterpret_cast<jbyte*>(aad.data()));
    }

    jsize dataLen = env->GetArrayLength(dataArr);
    std::vector<uint8_t> data(size_t(dataLen > 0 ? dataLen : 0));
    if (dataLen > 0) {
        env->GetByteArrayRegion(dataArr, 0, dataLen, reinterpret_cast<jbyte*>(data.data()));
    }

    uint32_t rk[60];
    expandKey256(reinterpret_cast<const uint8_t*>(keyBytes), rk);
    wipeBytes(keyBytes, sizeof(keyBytes));

    uint8_t computedTag[16];
    // For decryption, authenticate BEFORE exposing plaintext (encrypt-then-MAC / GCM verification)
    if (!isEncrypt) {
        computeGcmTag(
            rk,
            reinterpret_cast<const uint8_t*>(ivBytes),
            aad.empty() ? nullptr : aad.data(), aad.size(),
            data.empty() ? nullptr : data.data(), data.size(),
            computedTag
        );
        jbyte expectedTag[16];
        env->GetByteArrayRegion(outTag16Arr, 0, 16, expectedTag);
        if (!constantTimeEqual(computedTag, reinterpret_cast<const uint8_t*>(expectedTag), 16)) {
            wipeBytes(rk, sizeof(rk));
            wipeBytes(data.data(), data.size());
            wipeBytes(expectedTag, sizeof(expectedTag));
            wipeBytes(computedTag, sizeof(computedTag));
            auto& st = state();
            std::lock_guard<std::mutex> lock(st.mu);
            st.lastError = "AEAD tag verification failed";
            return JNI_FALSE;
        }
        wipeBytes(expectedTag, sizeof(expectedTag));
    }

    bool ok = false;
    std::string err;
    if (dataLen > 0) {
        auto& st = state();
        std::lock_guard<std::mutex> lock(st.mu);
        if (backendId == static_cast<int>(BackendId::VULKAN_GPU) && st.vulkan.isReady()) {
            ok = st.vulkan.aes256CtrXor(rk, reinterpret_cast<const uint8_t*>(ivBytes), 2u, data.data(), data.size(), err);
        } else if (backendId == static_cast<int>(BackendId::GLES_GPU) && st.gles.isReady()) {
            ok = st.gles.aes256CtrXor(rk, reinterpret_cast<const uint8_t*>(ivBytes), 2u, data.data(), data.size(), err);
        } else {
            err = "Requested GPU backend is not active";
            ok = false;
        }
        if (!ok) st.lastError = err;
    } else {
        ok = true;
    }

    if (ok) {
        if (isEncrypt) {
            computeGcmTag(
                rk,
                reinterpret_cast<const uint8_t*>(ivBytes),
                aad.empty() ? nullptr : aad.data(), aad.size(),
                data.empty() ? nullptr : data.data(), data.size(),
                computedTag
            );
            env->SetByteArrayRegion(outTag16Arr, 0, 16, reinterpret_cast<const jbyte*>(computedTag));
        }
        if (dataLen > 0) {
            env->SetByteArrayRegion(dataArr, 0, dataLen, reinterpret_cast<const jbyte*>(data.data()));
        }
    }

    wipeBytes(rk, sizeof(rk));
    wipeBytes(computedTag, sizeof(computedTag));
    if (!data.empty()) wipeBytes(data.data(), data.size());
    return ok ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeArgon2id(
    JNIEnv* env,
    jobject /*thiz*/,
    jbyteArray passwordArr,
    jbyteArray saltArr,
    jint memoryKiB,
    jint iterations,
    jint parallelism,
    jint outLen
) {
    if (!passwordArr || !saltArr || outLen < 4 || memoryKiB < 8 || iterations < 1 || parallelism < 1) {
        return nullptr;
    }
    jsize pwLen = env->GetArrayLength(passwordArr);
    jsize saltLen = env->GetArrayLength(saltArr);
    std::vector<uint8_t> pw(size_t(pwLen > 0 ? pwLen : 0));
    std::vector<uint8_t> salt(size_t(saltLen > 0 ? saltLen : 0));
    if (pwLen > 0) env->GetByteArrayRegion(passwordArr, 0, pwLen, reinterpret_cast<jbyte*>(pw.data()));
    if (saltLen > 0) env->GetByteArrayRegion(saltArr, 0, saltLen, reinterpret_cast<jbyte*>(salt.data()));

    std::vector<uint8_t> out(static_cast<size_t>(outLen));
    bool ok = argon2idDerive(
        pw.empty() ? nullptr : pw.data(), pw.size(),
        salt.empty() ? nullptr : salt.data(), salt.size(),
        uint32_t(memoryKiB), uint32_t(iterations), uint32_t(parallelism),
        out.data(), out.size()
    );

    if (!pw.empty()) wipeBytes(pw.data(), pw.size());
    if (!ok) {
        wipeBytes(out.data(), out.size());
        return nullptr;
    }

    jbyteArray res = env->NewByteArray(outLen);
    if (res) {
        env->SetByteArrayRegion(res, 0, outLen, reinterpret_cast<const jbyte*>(out.data()));
    }
    wipeBytes(out.data(), out.size());
    return res;
}

JNIEXPORT void JNICALL
Java_com_zerotrace_vault_core_crypto_NativeGpuBridge_nativeReleaseGpu(JNIEnv* /*env*/, jobject /*thiz*/) {
    auto& st = state();
    std::lock_guard<std::mutex> lock(st.mu);
    st.vulkan.release();
    st.gles.release();
}

} // extern "C"
