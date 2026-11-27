cmake_minimum_required(VERSION 3.22.1)
project(redteam-native LANGUAGES C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fvisibility=hidden -fvisibility-inlines-hidden")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fvisibility=hidden -fvisibility-inlines-hidden")

if(ANDROID)
    set(CMAKE_ANDROID_NDK_TOOLCHAIN_VERSION clang)
    set(CMAKE_SYSTEM_NAME Android)
    set(CMAKE_SYSTEM_VERSION 29)
    set(CMAKE_ANDROID_ARCH_ABI arm64-v8a)
    set(CMAKE_ANDROID_STL_TYPE c++_shared)
endif()

add_library(scanner SHARED
    scanner/scanner.cpp
    scanner/tcp_connect.cpp
    scanner/syn_scan.cpp
    scanner/udp_scan.cpp
    scanner/service_detect.cpp
    scanner/banner_grab.cpp
    scanner/os_fingerprint.cpp
    scanner/timing.cpp
    scanner/utils.cpp
)

target_include_directories(scanner PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/scanner
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(scanner
    android
    log
    dl
    m
)

set_target_properties(scanner PROPERTIES
    ANDROID_STL c++_shared
    POSITION_INDEPENDENT_CODE ON
)

add_library(mitm SHARED
    mitm/mitm.cpp
    mitm/arp_spoof.cpp
    mitm/dns_spoof.cpp
    mitm/ssl_strip.cpp
    mitm/cert_pinning_bypass.cpp
    mitm/packet_forward.cpp
    mitm/tls_intercept.cpp
    mitm/utils.cpp
)

target_include_directories(mitm PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/mitm
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(mitm
    android
    log
    dl
    m
    ssl
    crypto
    scanner
)

set_target_properties(mitm PROPERTIES
    ANDROID_STL c++_shared
    POSITION_INDEPENDENT_CODE ON
)

add_library(crypto_native STATIC
    crypto/aes_gcm.cpp
    crypto/chacha20_poly1305.cpp
    crypto/hkdf.cpp
    crypto/x25519.cpp
    crypto/ed25519.cpp
    crypto/random.cpp
    crypto/utils.cpp
)

target_include_directories(crypto_native PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/crypto
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

set_target_properties(crypto_native PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)