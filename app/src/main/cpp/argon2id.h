#pragma once

#include <cstdint>
#include <cstddef>

namespace vault_crypto {

// RFC 9106 Argon2id key derivation (single-threaded reference implementation in C++17).
// memoryKiB: memory cost in KiB (e.g., 65536 = 64 MiB on device, 16384 = 16 MiB mobile fast).
// iterations: time cost t >= 1.
// parallelism: degree of parallelism p >= 1 (lane count).
bool argon2idDerive(
    const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    uint32_t memoryKiB,
    uint32_t iterations,
    uint32_t parallelism,
    uint8_t* outKey, size_t outLen
);

} // namespace vault_crypto
