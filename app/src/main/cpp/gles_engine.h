#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

namespace vault_crypto {

class GlesAesEngine {
public:
    GlesAesEngine();
    ~GlesAesEngine();

    GlesAesEngine(const GlesAesEngine&) = delete;
    GlesAesEngine& operator=(const GlesAesEngine&) = delete;

    // Initializes headless EGL + OpenGL ES 3.1 compute shader pipeline.
    bool init(std::string& errorMessage);

    // Executes AES-256-CTR XOR in-place via GLES 3.1 compute shader.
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
