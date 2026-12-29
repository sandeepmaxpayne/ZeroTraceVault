cmake_minimum_required(VERSION 3.22.1)
project(vault_gpu_crypto LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(vault_gpu_crypto SHARED
    jni_bridge.cpp
    vulkan_engine.cpp
    gles_engine.cpp
    argon2id.cpp
)

target_include_directories(vault_gpu_crypto PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_options(vault_gpu_crypto PRIVATE
    -O3
    -fvisibility=hidden
    -Wall
    -Wextra
    -Werror=return-type
)

# Enforce 16 KB ELF LOAD segment alignment for Google Play Feb 1, 2027 requirement
target_link_options(vault_gpu_crypto PRIVATE
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
)

# libvulkan.so is loaded dynamically via dlopen() so devices without Vulkan still load cleanly.
target_link_libraries(vault_gpu_crypto
    dl
    log
    EGL
    GLESv3
)
