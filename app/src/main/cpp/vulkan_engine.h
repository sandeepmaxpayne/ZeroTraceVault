#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

namespace vault_crypto {

class VulkanAesEngine {
public:
    VulkanAesEngine();
    ~VulkanAesEngine();

    VulkanAesEngine(const VulkanAesEngine&) = delete;
    VulkanAesEngine& operator=(const VulkanAesEngine&) = delete;

    // Initializes Vulkan 1.1 compute pipeline, rejecting software/CPU emulators.
    // Returns false and populates errorMessage if hardware Vulkan compute is unavailable.
    bool init(std::string& errorMessage);

    // Executes AES-256-CTR XOR in-place on [data, data + len) using 60-word expanded key schedule.
    // iv12 is the 96-bit nonce; startCounter is the initial 32-bit block counter (usually 2 for GCM).
    bool aes256CtrXor(
        const uint32_t roundKeys[60],
        const uint8_t iv12[12],
        uint32_t startCounter,
        uint8_t* data,
        size_t len,
        std::string& errorMessage
    );

    bool isReady() const { return ready_; }
    const std::string& deviceName() const { return deviceName_; }
    void release();

private:
    bool ready_ = false;
    std::string deviceName_;
    struct Impl;
    Impl* impl_ = nullptr;
};

} // namespace vault_crypto
