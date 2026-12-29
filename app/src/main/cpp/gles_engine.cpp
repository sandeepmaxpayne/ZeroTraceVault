#include "gles_engine.h"
#include "aes256_cpu.h"

#include <EGL/egl.h>
#include <GLES3/gl31.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>
#include <vector>

namespace vault_crypto {
namespace {

static constexpr const char* kGlesAes256CtrSource = R"GLSL(#version 310 es
layout(local_size_x = 128, local_size_y = 1, local_size_z = 1) in;

layout(std430, binding = 0) buffer DataBuffer {
    uint words[];
} dataBuf;

layout(std430, binding = 1) readonly buffer RoundKeysBuffer {
    uint rk[60];
} keyBuf;

layout(std430, binding = 2) readonly buffer SBoxBuffer {
    uint sbox[256];
} sboxBuf;

layout(std430, binding = 3) readonly buffer ParamsBuffer {
    uint nonce0;
    uint nonce1;
    uint nonce2;
    uint startCounter;
    uint numBlocks;
} pc;

shared uint s_sbox[256];

uint subByte(uint b) { return s_sbox[b & 0xFFu]; }
uint xtime(uint a) {
    uint m = a & 0xFFu;
    uint r = m << 1;
    if ((m & 0x80u) != 0u) r ^= 0x1Bu;
    return r & 0xFFu;
}
uint mixColumn(uint col) {
    uint a0 = (col >> 24) & 0xFFu;
    uint a1 = (col >> 16) & 0xFFu;
    uint a2 = (col >> 8) & 0xFFu;
    uint a3 = col & 0xFFu;
    uint xr = a0 ^ a1 ^ a2 ^ a3;
    return ((a0 ^ xr ^ xtime(a0 ^ a1)) << 24) |
           ((a1 ^ xr ^ xtime(a1 ^ a2)) << 16) |
           ((a2 ^ xr ^ xtime(a2 ^ a3)) << 8)  |
           (a3 ^ xr ^ xtime(a3 ^ a0));
}
uint bswap32(uint v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
}

void main() {
    uint lid = gl_LocalInvocationID.x;
    s_sbox[lid] = sboxBuf.sbox[lid];
    s_sbox[lid + 128u] = sboxBuf.sbox[lid + 128u];
    barrier();

    uint blockIdx = gl_GlobalInvocationID.x;
    if (blockIdx >= pc.numBlocks) return;

    uint c0 = pc.nonce0 ^ keyBuf.rk[0];
    uint c1 = pc.nonce1 ^ keyBuf.rk[1];
    uint c2 = pc.nonce2 ^ keyBuf.rk[2];
    uint c3 = (pc.startCounter + blockIdx) ^ keyBuf.rk[3];

    for (int round = 1; round <= 13; round++) {
        uint b00 = subByte(c0 >> 24), b10 = subByte(c0 >> 16), b20 = subByte(c0 >> 8), b30 = subByte(c0);
        uint b01 = subByte(c1 >> 24), b11 = subByte(c1 >> 16), b21 = subByte(c1 >> 8), b31 = subByte(c1);
        uint b02 = subByte(c2 >> 24), b12 = subByte(c2 >> 16), b22 = subByte(c2 >> 8), b32 = subByte(c2);
        uint b03 = subByte(c3 >> 24), b13 = subByte(c3 >> 16), b23 = subByte(c3 >> 8), b33 = subByte(c3);

        uint s0 = (b00 << 24) | (b11 << 16) | (b22 << 8) | b33;
        uint s1 = (b01 << 24) | (b12 << 16) | (b23 << 8) | b30;
        uint s2 = (b02 << 24) | (b13 << 16) | (b20 << 8) | b31;
        uint s3 = (b03 << 24) | (b10 << 16) | (b21 << 8) | b32;

        int k = round * 4;
        c0 = mixColumn(s0) ^ keyBuf.rk[k];
        c1 = mixColumn(s1) ^ keyBuf.rk[k + 1];
        c2 = mixColumn(s2) ^ keyBuf.rk[k + 2];
        c3 = mixColumn(s3) ^ keyBuf.rk[k + 3];
    }

    uint f00 = subByte(c0 >> 24), f10 = subByte(c0 >> 16), f20 = subByte(c0 >> 8), f30 = subByte(c0);
    uint f01 = subByte(c1 >> 24), f11 = subByte(c1 >> 16), f21 = subByte(c1 >> 8), f31 = subByte(c1);
    uint f02 = subByte(c2 >> 24), f12 = subByte(c2 >> 16), f22 = subByte(c2 >> 8), f32 = subByte(c2);
    uint f03 = subByte(c3 >> 24), f13 = subByte(c3 >> 16), f23 = subByte(c3 >> 8), f33 = subByte(c3);

    uint k0 = ((f00 << 24) | (f11 << 16) | (f22 << 8) | f33) ^ keyBuf.rk[56];
    uint k1 = ((f01 << 24) | (f12 << 16) | (f23 << 8) | f30) ^ keyBuf.rk[57];
    uint k2 = ((f02 << 24) | (f13 << 16) | (f20 << 8) | f31) ^ keyBuf.rk[58];
    uint k3 = ((f03 << 24) | (f10 << 16) | (f21 << 8) | f32) ^ keyBuf.rk[59];

    uint base = blockIdx * 4u;
    dataBuf.words[base]      ^= bswap32(k0);
    dataBuf.words[base + 1u] ^= bswap32(k1);
    dataBuf.words[base + 2u] ^= bswap32(k2);
    dataBuf.words[base + 3u] ^= bswap32(k3);
}
)GLSL";

bool isSoftwareRenderer(const std::string& r) {
    std::string low = r;
    std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return low.find("swiftshader") != std::string::npos ||
           low.find("llvmpipe") != std::string::npos ||
           low.find("software") != std::string::npos;
}

} // namespace

struct GlesAesEngine::Impl {
    std::mutex mu;
    EGLDisplay display = EGL_NO_DISPLAY;
    EGLContext context = EGL_NO_CONTEXT;
    EGLSurface surface = EGL_NO_SURFACE;
    GLuint program = 0;
    GLuint dataSsbo = 0;
    GLuint keySsbo = 0;
    GLuint sboxSsbo = 0;
    GLuint paramsSsbo = 0;

    void makeCurrent() {
        eglMakeCurrent(display, surface, surface, context);
    }

    void releaseCurrent() {
        eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    }

    void destroyAll() {
        if (display != EGL_NO_DISPLAY && context != EGL_NO_CONTEXT) {
            makeCurrent();
            if (dataSsbo) { glDeleteBuffers(1, &dataSsbo); dataSsbo = 0; }
            if (keySsbo) { glDeleteBuffers(1, &keySsbo); keySsbo = 0; }
            if (sboxSsbo) { glDeleteBuffers(1, &sboxSsbo); sboxSsbo = 0; }
            if (paramsSsbo) { glDeleteBuffers(1, &paramsSsbo); paramsSsbo = 0; }
            if (program) { glDeleteProgram(program); program = 0; }
            releaseCurrent();
            eglDestroyContext(display, context);
            context = EGL_NO_CONTEXT;
        }
        if (display != EGL_NO_DISPLAY && surface != EGL_NO_SURFACE) {
            eglDestroySurface(display, surface);
            surface = EGL_NO_SURFACE;
        }
        if (display != EGL_NO_DISPLAY) {
            eglTerminate(display);
            display = EGL_NO_DISPLAY;
        }
    }
};

GlesAesEngine::GlesAesEngine() : impl_(new Impl()) {}

GlesAesEngine::~GlesAesEngine() {
    release();
    delete impl_;
    impl_ = nullptr;
}

bool GlesAesEngine::init(std::string& errorMessage) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (ready_) return true;

    impl_->display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (impl_->display == EGL_NO_DISPLAY) {
        errorMessage = "eglGetDisplay failed";
        return false;
    }
    EGLint major = 0, minor = 0;
    if (!eglInitialize(impl_->display, &major, &minor)) {
        errorMessage = "eglInitialize failed";
        impl_->destroyAll();
        return false;
    }

    const EGLint configAttribs[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_NONE
    };
    EGLConfig config = nullptr;
    EGLint numConfigs = 0;
    if (!eglChooseConfig(impl_->display, configAttribs, &config, 1, &numConfigs) || numConfigs == 0) {
        errorMessage = "No EGL OpenGL ES 3 config available";
        impl_->destroyAll();
        return false;
    }

    const EGLint pbufferAttribs[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE};
    impl_->surface = eglCreatePbufferSurface(impl_->display, config, pbufferAttribs);
    if (impl_->surface == EGL_NO_SURFACE) {
        errorMessage = "eglCreatePbufferSurface failed";
        impl_->destroyAll();
        return false;
    }

    const EGLint ctxAttribs[] = {
        EGL_CONTEXT_MAJOR_VERSION, 3,
        EGL_CONTEXT_MINOR_VERSION, 1,
        EGL_NONE
    };
    impl_->context = eglCreateContext(impl_->display, config, EGL_NO_CONTEXT, ctxAttribs);
    if (impl_->context == EGL_NO_CONTEXT) {
        errorMessage = "OpenGL ES 3.1 context unavailable";
        impl_->destroyAll();
        return false;
    }

    impl_->makeCurrent();

    const char* renderer = reinterpret_cast<const char*>(glGetString(GL_RENDERER));
    deviceName_ = renderer ? renderer : "OpenGL ES 3.1 GPU";
    if (isSoftwareRenderer(deviceName_)) {
        errorMessage = "Software OpenGL renderer skipped: " + deviceName_;
        impl_->destroyAll();
        return false;
    }

    GLuint shader = glCreateShader(GL_COMPUTE_SHADER);
    glShaderSource(shader, 1, &kGlesAes256CtrSource, nullptr);
    glCompileShader(shader);
    GLint compiled = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &compiled);
    if (!compiled) {
        char logBuf[512] = {0};
        glGetShaderInfoLog(shader, sizeof(logBuf) - 1, nullptr, logBuf);
        glDeleteShader(shader);
        errorMessage = std::string("GLES compute shader compile error: ") + logBuf;
        impl_->destroyAll();
        return false;
    }

    impl_->program = glCreateProgram();
    glAttachShader(impl_->program, shader);
    glLinkProgram(impl_->program);
    glDeleteShader(shader);

    GLint linked = 0;
    glGetProgramiv(impl_->program, GL_LINK_STATUS, &linked);
    if (!linked) {
        errorMessage = "GLES compute program link failed";
        impl_->destroyAll();
        return false;
    }

    glGenBuffers(1, &impl_->dataSsbo);
    glGenBuffers(1, &impl_->keySsbo);
    glGenBuffers(1, &impl_->sboxSsbo);
    glGenBuffers(1, &impl_->paramsSsbo);

    uint32_t sboxWords[256];
    for (int i = 0; i < 256; ++i) sboxWords[i] = kAesSBox[i];
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->sboxSsbo);
    glBufferData(GL_SHADER_STORAGE_BUFFER, sizeof(sboxWords), sboxWords, GL_STATIC_DRAW);
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, 0);

    impl_->releaseCurrent();
    ready_ = true;
    return true;
}

bool GlesAesEngine::aes256CtrXor(
    const uint32_t roundKeys[60],
    const uint8_t iv12[12],
    uint32_t startCounter,
    uint8_t* data,
    size_t len,
    std::string& errorMessage
) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!ready_) {
        errorMessage = "GLES engine not initialized";
        return false;
    }
    if (len == 0) return true;

    impl_->makeCurrent();
    uint32_t numBlocks = uint32_t((len + 15u) / 16u);
    size_t paddedBytes = size_t(numBlocks) * 16u;
    std::vector<uint8_t> padded(paddedBytes, 0);
    std::memcpy(padded.data(), data, len);

    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->dataSsbo);
    glBufferData(GL_SHADER_STORAGE_BUFFER, GLsizeiptr(paddedBytes), padded.data(), GL_DYNAMIC_COPY);
    glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, impl_->dataSsbo);

    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->keySsbo);
    glBufferData(GL_SHADER_STORAGE_BUFFER, 60 * sizeof(uint32_t), roundKeys, GL_DYNAMIC_DRAW);
    glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 1, impl_->keySsbo);

    glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 2, impl_->sboxSsbo);

    uint32_t params[5] = {
        loadBe32(iv12),
        loadBe32(iv12 + 4),
        loadBe32(iv12 + 8),
        startCounter,
        numBlocks
    };
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->paramsSsbo);
    glBufferData(GL_SHADER_STORAGE_BUFFER, sizeof(params), params, GL_DYNAMIC_DRAW);
    glBindBufferBase(GL_SHADER_STORAGE_BUFFER, 3, impl_->paramsSsbo);

    glUseProgram(impl_->program);
    GLuint groupsX = (numBlocks + 127u) / 128u;
    glDispatchCompute(groupsX, 1, 1);
    glMemoryBarrier(GL_SHADER_STORAGE_BARRIER_BIT | GL_BUFFER_UPDATE_BARRIER_BIT);

    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->dataSsbo);
    void* mapped = glMapBufferRange(GL_SHADER_STORAGE_BUFFER, 0, GLsizeiptr(len), GL_MAP_READ_BIT);
    bool ok = false;
    if (mapped) {
        std::memcpy(data, mapped, len);
        glUnmapBuffer(GL_SHADER_STORAGE_BUFFER);
        ok = true;
    } else {
        errorMessage = "glMapBufferRange returned null";
    }

    // Zero key SSBO buffer on GPU driver side before release
    uint32_t zeros[60] = {0};
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, impl_->keySsbo);
    glBufferSubData(GL_SHADER_STORAGE_BUFFER, 0, sizeof(zeros), zeros);
    glBindBuffer(GL_SHADER_STORAGE_BUFFER, 0);

    wipeBytes(padded.data(), padded.size());
    impl_->releaseCurrent();
    return ok;
}

void GlesAesEngine::release() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->destroyAll();
    ready_ = false;
    deviceName_.clear();
}

} // namespace vault_crypto
