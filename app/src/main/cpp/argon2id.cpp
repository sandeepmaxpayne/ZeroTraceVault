#include "argon2id.h"
#include "aes256_cpu.h"

#include <cstring>
#include <vector>
#include <algorithm>

namespace vault_crypto {
namespace {

// --- BLAKE2b (RFC 7693) ---
static constexpr uint64_t kBlake2bIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static constexpr uint8_t kBlake2bSigma[12][16] = {
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
    {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
    {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
    {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
    {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
    {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
    {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
    {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
    {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}
};

inline uint64_t rotr64(uint64_t w, unsigned c) {
    return (w >> c) | (w << (64u - c));
}

inline uint64_t loadLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

inline void storeLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = uint8_t(v & 0xFFu);
        v >>= 8;
    }
}

inline void storeLe32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v & 0xFFu);
    p[1] = uint8_t((v >> 8) & 0xFFu);
    p[2] = uint8_t((v >> 16) & 0xFFu);
    p[3] = uint8_t((v >> 24) & 0xFFu);
}

struct Blake2bState {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[128];
    size_t buflen;
    size_t outlen;
};

void blake2bCompress(Blake2bState& S, const uint8_t block[128], bool last) {
    uint64_t m[16];
    uint64_t v[16];
    for (int i = 0; i < 16; ++i) m[i] = loadLe64(block + i * 8);
    for (int i = 0; i < 8; ++i) {
        v[i] = S.h[i];
        v[i + 8] = kBlake2bIV[i];
    }
    v[12] ^= S.t[0];
    v[13] ^= S.t[1];
    if (last) v[14] = ~v[14];

    auto G = [&](int a, int b, int c, int d, uint64_t x, uint64_t y) {
        v[a] += v[b] + x; v[d] = rotr64(v[d] ^ v[a], 32);
        v[c] += v[d];     v[b] = rotr64(v[b] ^ v[c], 24);
        v[a] += v[b] + y; v[d] = rotr64(v[d] ^ v[a], 16);
        v[c] += v[d];     v[b] = rotr64(v[b] ^ v[c], 63);
    };

    for (int r = 0; r < 12; ++r) {
        const auto& s = kBlake2bSigma[r];
        G(0, 4,  8, 12, m[s[0]],  m[s[1]]);
        G(1, 5,  9, 13, m[s[2]],  m[s[3]]);
        G(2, 6, 10, 14, m[s[4]],  m[s[5]]);
        G(3, 7, 11, 15, m[s[6]],  m[s[7]]);
        G(0, 5, 10, 15, m[s[8]],  m[s[9]]);
        G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(2, 7,  8, 13, m[s[12]], m[s[13]]);
        G(3, 4,  9, 14, m[s[14]], m[s[15]]);
    }

    for (int i = 0; i < 8; ++i) {
        S.h[i] ^= v[i] ^ v[i + 8];
    }
}

void blake2bInit(Blake2bState& S, size_t outlen) {
    std::memset(&S, 0, sizeof(S));
    for (int i = 0; i < 8; ++i) S.h[i] = kBlake2bIV[i];
    S.h[0] ^= 0x01010000ULL ^ uint64_t(outlen);
    S.outlen = outlen;
}

void blake2bUpdate(Blake2bState& S, const uint8_t* in, size_t inlen) {
    while (inlen > 0) {
        if (S.buflen == 128) {
            S.t[0] += 128;
            if (S.t[0] < 128) S.t[1]++;
            blake2bCompress(S, S.buf, false);
            S.buflen = 0;
        }
        size_t take = std::min(inlen, size_t(128) - S.buflen);
        std::memcpy(S.buf + S.buflen, in, take);
        S.buflen += take;
        in += take;
        inlen -= take;
    }
}

void blake2bFinal(Blake2bState& S, uint8_t* out) {
    S.t[0] += S.buflen;
    if (S.t[0] < S.buflen) S.t[1]++;
    std::memset(S.buf + S.buflen, 0, 128 - S.buflen);
    blake2bCompress(S, S.buf, true);
    uint8_t digest[64];
    for (int i = 0; i < 8; ++i) storeLe64(digest + i * 8, S.h[i]);
    std::memcpy(out, digest, S.outlen);
    wipeBytes(digest, sizeof(digest));
}

// Argon2 variable-length hash H' (RFC 9106 Section 3.3)
void blake2bLong(const uint8_t* in, size_t inlen, uint8_t* out, size_t outlen) {
    uint8_t lenLe[4];
    storeLe32(lenLe, uint32_t(outlen));
    if (outlen <= 64) {
        Blake2bState S;
        blake2bInit(S, outlen);
        blake2bUpdate(S, lenLe, 4);
        blake2bUpdate(S, in, inlen);
        blake2bFinal(S, out);
        return;
    }
    uint8_t vPrev[64];
    {
        Blake2bState S;
        blake2bInit(S, 64);
        blake2bUpdate(S, lenLe, 4);
        blake2bUpdate(S, in, inlen);
        blake2bFinal(S, vPrev);
    }
    std::memcpy(out, vPrev, 32);
    size_t produced = 32;
    size_t remaining = outlen - 32;
    while (remaining > 64) {
        uint8_t vNext[64];
        Blake2bState S;
        blake2bInit(S, 64);
        blake2bUpdate(S, vPrev, 64);
        blake2bFinal(S, vNext);
        std::memcpy(vPrev, vNext, 64);
        std::memcpy(out + produced, vPrev, 32);
        produced += 32;
        remaining -= 32;
    }
    Blake2bState S;
    blake2bInit(S, remaining);
    blake2bUpdate(S, vPrev, 64);
    blake2bFinal(S, out + produced);
    wipeBytes(vPrev, sizeof(vPrev));
}

struct Block1024 {
    uint64_t v[128];
};

inline uint64_t fBlaMka(uint64_t x, uint64_t y) {
    uint64_t m = 0xFFFFFFFFULL;
    uint64_t xy = (x & m) * (y & m);
    return x + y + 2ULL * xy;
}

inline void argonG(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d) {
    a = fBlaMka(a, b); d = rotr64(d ^ a, 32);
    c = fBlaMka(c, d); b = rotr64(b ^ c, 24);
    a = fBlaMka(a, b); d = rotr64(d ^ a, 16);
    c = fBlaMka(c, d); b = rotr64(b ^ c, 63);
}

inline void blake2bRoundP(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3,
                          uint64_t& v4, uint64_t& v5, uint64_t& v6, uint64_t& v7,
                          uint64_t& v8, uint64_t& v9, uint64_t& v10, uint64_t& v11,
                          uint64_t& v12, uint64_t& v13, uint64_t& v14, uint64_t& v15) {
    argonG(v0, v4, v8,  v12);
    argonG(v1, v5, v9,  v13);
    argonG(v2, v6, v10, v14);
    argonG(v3, v7, v11, v15);
    argonG(v0, v5, v10, v15);
    argonG(v1, v6, v11, v12);
    argonG(v2, v7, v8,  v13);
    argonG(v3, v4, v9,  v14);
}

void fillBlock(const Block1024& prev, const Block1024& ref, Block1024& out, bool withXor) {
    Block1024 r, z;
    for (int i = 0; i < 128; ++i) {
        r.v[i] = prev.v[i] ^ ref.v[i];
        z.v[i] = r.v[i];
    }
    // Rows
    for (int i = 0; i < 8; ++i) {
        int b = i * 16;
        blake2bRoundP(
            z.v[b+0], z.v[b+1], z.v[b+2], z.v[b+3],
            z.v[b+4], z.v[b+5], z.v[b+6], z.v[b+7],
            z.v[b+8], z.v[b+9], z.v[b+10], z.v[b+11],
            z.v[b+12], z.v[b+13], z.v[b+14], z.v[b+15]
        );
    }
    // Columns
    for (int i = 0; i < 8; ++i) {
        int b = i * 2;
        blake2bRoundP(
            z.v[b+0],   z.v[b+1],   z.v[b+16],  z.v[b+17],
            z.v[b+32],  z.v[b+33],  z.v[b+48],  z.v[b+49],
            z.v[b+64],  z.v[b+65],  z.v[b+80],  z.v[b+81],
            z.v[b+96],  z.v[b+97],  z.v[b+112], z.v[b+113]
        );
    }
    if (withXor) {
        for (int i = 0; i < 128; ++i) out.v[i] ^= r.v[i] ^ z.v[i];
    } else {
        for (int i = 0; i < 128; ++i) out.v[i] = r.v[i] ^ z.v[i];
    }
}

void nextAddresses(Block1024& addressBlock, Block1024& inputBlock, const Block1024& zeroBlock) {
    inputBlock.v[6]++;
    Block1024 tmp;
    fillBlock(zeroBlock, inputBlock, tmp, false);
    fillBlock(zeroBlock, tmp, addressBlock, false);
}

uint32_t indexAlpha(
    uint32_t pass, uint32_t slice, uint32_t index,
    uint32_t laneLength, uint32_t segmentLength,
    uint32_t pseudoRand, bool sameLane
) {
    uint32_t referenceAreaSize;
    if (pass == 0) {
        if (slice == 0) {
            referenceAreaSize = index - 1;
        } else if (sameLane) {
            referenceAreaSize = slice * segmentLength + index - 1;
        } else {
            referenceAreaSize = slice * segmentLength + (index == 0 ? -1 : 0);
        }
    } else {
        if (sameLane) {
            referenceAreaSize = laneLength - segmentLength + index - 1;
        } else {
            referenceAreaSize = laneLength - segmentLength + (index == 0 ? -1 : 0);
        }
    }

    uint64_t rel = pseudoRand;
    rel = (rel * rel) >> 32;
    rel = referenceAreaSize - 1 - ((referenceAreaSize * rel) >> 32);

    uint32_t startPosition = 0;
    if (pass != 0 && slice != 3) {
        startPosition = (slice + 1) * segmentLength;
    }
    return uint32_t((uint64_t(startPosition) + rel) % laneLength);
}

} // namespace

bool argon2idDerive(
    const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    uint32_t memoryKiB,
    uint32_t iterations,
    uint32_t parallelism,
    uint8_t* outKey, size_t outLen
) {
    if (!outKey || outLen < 4 || parallelism == 0 || iterations == 0) return false;
    if (!password && passwordLen > 0) return false;
    if (!salt && saltLen > 0) return false;

    const uint32_t syncPoints = 4;
    uint32_t memoryBlocks = std::max(memoryKiB, 8u * parallelism);
    uint32_t segmentLength = memoryBlocks / (parallelism * syncPoints);
    if (segmentLength == 0) segmentLength = 1;
    uint32_t laneLength = segmentLength * syncPoints;
    memoryBlocks = laneLength * parallelism;

    // Initial 64-byte H0 digest (Argon2id type = 2, version = 0x13)
    uint8_t le[4];
    Blake2bState S;
    blake2bInit(S, 64);
    storeLe32(le, parallelism); blake2bUpdate(S, le, 4);
    storeLe32(le, uint32_t(outLen)); blake2bUpdate(S, le, 4);
    storeLe32(le, memoryKiB); blake2bUpdate(S, le, 4);
    storeLe32(le, iterations); blake2bUpdate(S, le, 4);
    storeLe32(le, 0x13u); blake2bUpdate(S, le, 4);
    storeLe32(le, 2u); blake2bUpdate(S, le, 4); // Argon2id = 2
    storeLe32(le, uint32_t(passwordLen)); blake2bUpdate(S, le, 4);
    if (passwordLen > 0) blake2bUpdate(S, password, passwordLen);
    storeLe32(le, uint32_t(saltLen)); blake2bUpdate(S, le, 4);
    if (saltLen > 0) blake2bUpdate(S, salt, saltLen);
    storeLe32(le, 0u); blake2bUpdate(S, le, 4); // secret length
    storeLe32(le, 0u); blake2bUpdate(S, le, 4); // associated data length

    uint8_t h0[72];
    blake2bFinal(S, h0);

    std::vector<Block1024> memory(memoryBlocks);
    uint8_t blockBytes[1024];

    for (uint32_t lane = 0; lane < parallelism; ++lane) {
        storeLe32(h0 + 68, lane);

        storeLe32(h0 + 64, 0u);
        blake2bLong(h0, 72, blockBytes, 1024);
        for (int w = 0; w < 128; ++w) memory[lane * laneLength + 0].v[w] = loadLe64(blockBytes + w * 8);

        storeLe32(h0 + 64, 1u);
        blake2bLong(h0, 72, blockBytes, 1024);
        for (int w = 0; w < 128; ++w) memory[lane * laneLength + 1].v[w] = loadLe64(blockBytes + w * 8);
    }
    wipeBytes(h0, sizeof(h0));
    wipeBytes(blockBytes, sizeof(blockBytes));

    Block1024 zeroBlock{};
    for (uint32_t pass = 0; pass < iterations; ++pass) {
        for (uint32_t slice = 0; slice < syncPoints; ++slice) {
            for (uint32_t lane = 0; lane < parallelism; ++lane) {
                bool dataIndependent = (pass == 0) && (slice < 2);
                Block1024 inputBlock{};
                Block1024 addressBlock{};
                if (dataIndependent) {
                    inputBlock.v[0] = pass;
                    inputBlock.v[1] = lane;
                    inputBlock.v[2] = slice;
                    inputBlock.v[3] = memoryBlocks;
                    inputBlock.v[4] = iterations;
                    inputBlock.v[5] = 2u; // Argon2id
                }
                uint32_t startingIndex = (pass == 0 && slice == 0) ? 2u : 0u;
                for (uint32_t idx = startingIndex; idx < segmentLength; ++idx) {
                    uint32_t currOffset = lane * laneLength + slice * segmentLength + idx;
                    uint32_t prevOffset = (currOffset % laneLength == 0)
                        ? (currOffset + laneLength - 1)
                        : (currOffset - 1);

                    uint64_t pseudoRand;
                    if (dataIndependent) {
                        if (idx % 128 == 0) {
                            nextAddresses(addressBlock, inputBlock, zeroBlock);
                        }
                        pseudoRand = addressBlock.v[idx % 128];
                    } else {
                        pseudoRand = memory[prevOffset].v[0];
                    }

                    uint32_t refLane = uint32_t((pseudoRand >> 32) % parallelism);
                    if (pass == 0 && slice == 0) {
                        refLane = lane;
                    }
                    uint32_t refIndex = indexAlpha(
                        pass, slice, idx, laneLength, segmentLength,
                        uint32_t(pseudoRand & 0xFFFFFFFFULL),
                        refLane == lane
                    );
                    uint32_t refOffset = refLane * laneLength + refIndex;
                    fillBlock(memory[prevOffset], memory[refOffset], memory[currOffset], pass != 0);
                }
            }
        }
    }

    Block1024 finalBlock = memory[laneLength - 1];
    for (uint32_t lane = 1; lane < parallelism; ++lane) {
        const auto& last = memory[lane * laneLength + laneLength - 1];
        for (int w = 0; w < 128; ++w) {
            finalBlock.v[w] ^= last.v[w];
        }
    }

    uint8_t finalBytes[1024];
    for (int w = 0; w < 128; ++w) {
        storeLe64(finalBytes + w * 8, finalBlock.v[w]);
    }
    blake2bLong(finalBytes, 1024, outKey, outLen);

    wipeBytes(finalBytes, sizeof(finalBytes));
    wipeBytes(&finalBlock, sizeof(finalBlock));
    wipeBytes(memory.data(), memory.size() * sizeof(Block1024));
    return true;
}

} // namespace vault_crypto
