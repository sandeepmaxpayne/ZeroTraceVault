#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <array>
#include <vector>

namespace vault_crypto {

// Standard FIPS 197 AES forward S-Box
alignas(16) static constexpr uint8_t kAesSBox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

inline uint32_t loadBe32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) |
           (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8)  |
           uint32_t(p[3]);
}

inline void storeBe32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t((v >> 24) & 0xFFu);
    p[1] = uint8_t((v >> 16) & 0xFFu);
    p[2] = uint8_t((v >> 8) & 0xFFu);
    p[3] = uint8_t(v & 0xFFu);
}

inline void storeBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = uint8_t(v & 0xFFu);
        v >>= 8;
    }
}

inline uint32_t subWord(uint32_t w) {
    return (uint32_t(kAesSBox[(w >> 24) & 0xFFu]) << 24) |
           (uint32_t(kAesSBox[(w >> 16) & 0xFFu]) << 16) |
           (uint32_t(kAesSBox[(w >> 8) & 0xFFu]) << 8)  |
           uint32_t(kAesSBox[w & 0xFFu]);
}

inline uint32_t rotWord(uint32_t w) {
    return (w << 8) | (w >> 24);
}

inline uint8_t xtime(uint8_t x) {
    return uint8_t((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

inline uint32_t mixColumn(uint32_t col) {
    uint8_t a0 = uint8_t((col >> 24) & 0xFFu);
    uint8_t a1 = uint8_t((col >> 16) & 0xFFu);
    uint8_t a2 = uint8_t((col >> 8) & 0xFFu);
    uint8_t a3 = uint8_t(col & 0xFFu);
    uint8_t xr = uint8_t(a0 ^ a1 ^ a2 ^ a3);
    uint8_t r0 = uint8_t(a0 ^ xr ^ xtime(uint8_t(a0 ^ a1)));
    uint8_t r1 = uint8_t(a1 ^ xr ^ xtime(uint8_t(a1 ^ a2)));
    uint8_t r2 = uint8_t(a2 ^ xr ^ xtime(uint8_t(a2 ^ a3)));
    uint8_t r3 = uint8_t(a3 ^ xr ^ xtime(uint8_t(a3 ^ a0)));
    return (uint32_t(r0) << 24) | (uint32_t(r1) << 16) | (uint32_t(r2) << 8) | uint32_t(r3);
}

// Expands 32-byte AES-256 key into 60 big-endian uint32 round key words.
inline void expandKey256(const uint8_t key[32], uint32_t rk[60]) {
    static constexpr uint32_t kRcon[8] = {
        0x01000000u, 0x02000000u, 0x04000000u, 0x08000000u,
        0x10000000u, 0x20000000u, 0x40000000u, 0x80000000u
    };
    for (int i = 0; i < 8; ++i) {
        rk[i] = loadBe32(key + i * 4);
    }
    for (int i = 8; i < 60; ++i) {
        uint32_t temp = rk[i - 1];
        if (i % 8 == 0) {
            temp = subWord(rotWord(temp)) ^ kRcon[(i / 8) - 1];
        } else if (i % 8 == 4) {
            temp = subWord(temp);
        }
        rk[i] = rk[i - 8] ^ temp;
    }
}

inline void aes256EncryptBlock(const uint32_t rk[60], const uint8_t in[16], uint8_t out[16]) {
    uint32_t c0 = loadBe32(in) ^ rk[0];
    uint32_t c1 = loadBe32(in + 4) ^ rk[1];
    uint32_t c2 = loadBe32(in + 8) ^ rk[2];
    uint32_t c3 = loadBe32(in + 12) ^ rk[3];

    for (int round = 1; round <= 13; ++round) {
        uint8_t b00 = kAesSBox[(c0 >> 24) & 0xFFu], b10 = kAesSBox[(c0 >> 16) & 0xFFu];
        uint8_t b20 = kAesSBox[(c0 >> 8) & 0xFFu],  b30 = kAesSBox[c0 & 0xFFu];
        uint8_t b01 = kAesSBox[(c1 >> 24) & 0xFFu], b11 = kAesSBox[(c1 >> 16) & 0xFFu];
        uint8_t b21 = kAesSBox[(c1 >> 8) & 0xFFu],  b31 = kAesSBox[c1 & 0xFFu];
        uint8_t b02 = kAesSBox[(c2 >> 24) & 0xFFu], b12 = kAesSBox[(c2 >> 16) & 0xFFu];
        uint8_t b22 = kAesSBox[(c2 >> 8) & 0xFFu],  b32 = kAesSBox[c2 & 0xFFu];
        uint8_t b03 = kAesSBox[(c3 >> 24) & 0xFFu], b13 = kAesSBox[(c3 >> 16) & 0xFFu];
        uint8_t b23 = kAesSBox[(c3 >> 8) & 0xFFu],  b33 = kAesSBox[c3 & 0xFFu];

        uint32_t s0 = (uint32_t(b00) << 24) | (uint32_t(b11) << 16) | (uint32_t(b22) << 8) | b33;
        uint32_t s1 = (uint32_t(b01) << 24) | (uint32_t(b12) << 16) | (uint32_t(b23) << 8) | b30;
        uint32_t s2 = (uint32_t(b02) << 24) | (uint32_t(b13) << 16) | (uint32_t(b20) << 8) | b31;
        uint32_t s3 = (uint32_t(b03) << 24) | (uint32_t(b10) << 16) | (uint32_t(b21) << 8) | b32;

        int k = round * 4;
        c0 = mixColumn(s0) ^ rk[k];
        c1 = mixColumn(s1) ^ rk[k + 1];
        c2 = mixColumn(s2) ^ rk[k + 2];
        c3 = mixColumn(s3) ^ rk[k + 3];
    }

    uint8_t b00 = kAesSBox[(c0 >> 24) & 0xFFu], b10 = kAesSBox[(c0 >> 16) & 0xFFu];
    uint8_t b20 = kAesSBox[(c0 >> 8) & 0xFFu],  b30 = kAesSBox[c0 & 0xFFu];
    uint8_t b01 = kAesSBox[(c1 >> 24) & 0xFFu], b11 = kAesSBox[(c1 >> 16) & 0xFFu];
    uint8_t b21 = kAesSBox[(c1 >> 8) & 0xFFu],  b31 = kAesSBox[c1 & 0xFFu];
    uint8_t b02 = kAesSBox[(c2 >> 24) & 0xFFu], b12 = kAesSBox[(c2 >> 16) & 0xFFu];
    uint8_t b22 = kAesSBox[(c2 >> 8) & 0xFFu],  b32 = kAesSBox[c2 & 0xFFu];
    uint8_t b03 = kAesSBox[(c3 >> 24) & 0xFFu], b13 = kAesSBox[(c3 >> 16) & 0xFFu];
    uint8_t b23 = kAesSBox[(c3 >> 8) & 0xFFu],  b33 = kAesSBox[c3 & 0xFFu];

    storeBe32(out,      ((uint32_t(b00) << 24) | (uint32_t(b11) << 16) | (uint32_t(b22) << 8) | b33) ^ rk[56]);
    storeBe32(out + 4,  ((uint32_t(b01) << 24) | (uint32_t(b12) << 16) | (uint32_t(b23) << 8) | b30) ^ rk[57]);
    storeBe32(out + 8,  ((uint32_t(b02) << 24) | (uint32_t(b13) << 16) | (uint32_t(b20) << 8) | b31) ^ rk[58]);
    storeBe32(out + 12, ((uint32_t(b03) << 24) | (uint32_t(b10) << 16) | (uint32_t(b21) << 8) | b32) ^ rk[59]);
}

// Multiplication in GF(2^128) for NIST SP 800-38D GHASH
inline void gf128Mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16]) {
    uint8_t v[16];
    std::memcpy(v, y, 16);
    std::memset(z, 0, 16);

    for (int i = 0; i < 16; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            if ((x[i] >> bit) & 1u) {
                for (int k = 0; k < 16; ++k) {
                    z[k] ^= v[k];
                }
            }
            bool lsb = (v[15] & 1u) != 0;
            for (int k = 15; k > 0; --k) {
                v[k] = uint8_t((v[k] >> 1) | ((v[k - 1] & 1u) << 7));
            }
            v[0] = uint8_t(v[0] >> 1);
            if (lsb) {
                v[0] ^= 0xE1u;
            }
        }
    }
}

inline void ghashUpdate(const uint8_t h[16], uint8_t y[16], const uint8_t* data, size_t len) {
    uint8_t block[16];
    uint8_t tmp[16];
    size_t offset = 0;
    while (offset < len) {
        size_t take = (len - offset < 16) ? (len - offset) : 16;
        std::memset(block, 0, 16);
        std::memcpy(block, data + offset, take);
        for (int i = 0; i < 16; ++i) {
            y[i] ^= block[i];
        }
        gf128Mul(y, h, tmp);
        std::memcpy(y, tmp, 16);
        offset += take;
    }
}

// Compute NIST SP 800-38D 128-bit GCM authentication tag over AAD and ciphertext.
inline void computeGcmTag(
    const uint32_t rk[60],
    const uint8_t iv12[12],
    const uint8_t* aad,
    size_t aadLen,
    const uint8_t* ciphertext,
    size_t ctLen,
    uint8_t outTag[16]
) {
    uint8_t zero[16] = {0};
    uint8_t h[16];
    aes256EncryptBlock(rk, zero, h);

    uint8_t y[16] = {0};
    if (aad && aadLen > 0) {
        ghashUpdate(h, y, aad, aadLen);
    }
    if (ciphertext && ctLen > 0) {
        ghashUpdate(h, y, ciphertext, ctLen);
    }
    uint8_t lenBlock[16];
    storeBe64(lenBlock, uint64_t(aadLen) * 8ULL);
    storeBe64(lenBlock + 8, uint64_t(ctLen) * 8ULL);
    ghashUpdate(h, y, lenBlock, 16);

    uint8_t j0[16];
    std::memcpy(j0, iv12, 12);
    storeBe32(j0 + 12, 1u);

    uint8_t s[16];
    aes256EncryptBlock(rk, j0, s);
    for (int i = 0; i < 16; ++i) {
        outTag[i] = uint8_t(y[i] ^ s[i]);
    }
    std::memset(h, 0, sizeof(h));
    std::memset(s, 0, sizeof(s));
    std::memset(y, 0, sizeof(y));
}

inline void wipeBytes(void* ptr, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (n--) {
        *p++ = 0;
    }
}

inline bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= uint8_t(a[i] ^ b[i]);
    }
    return diff == 0;
}

} // namespace vault_crypto
