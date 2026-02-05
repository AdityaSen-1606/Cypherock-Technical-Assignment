cmake_minimum_required(VERSION 3.16)
project(cypherock_server VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Suppress CMake 3.30+ Boost module deprecation warning
if(POLICY CMP0167)
    cmake_policy(SET CMP0167 OLD)
endif()

# Find Boost (header-only, Asio doesn't need system library in modern Boost)
find_package(Boost 1.74 REQUIRED)

# Add trezor-crypto library
add_library(trezor_crypto STATIC
    external/trezor-crypto/bignum.c
    external/trezor-crypto/ecdsa.c
    external/trezor-crypto/secp256k1.c
    external/trezor-crypto/sha2.c
    external/trezor-crypto/sha3.c
    external/trezor-crypto/ripemd160.c
    external/trezor-crypto/hmac.c
    external/trezor-crypto/rand.c
    external/trezor-crypto/memzero.c
    external/trezor-crypto/hasher.c
    external/trezor-crypto/blake256.c
    external/trezor-crypto/blake2b.c
    external/trezor-crypto/blake2s.c
    external/trezor-crypto/groestl.c
    external/trezor-crypto/base58.c
    external/trezor-crypto/address.c
    external/trezor-crypto/rfc6979.c
    external/trezor-crypto/hmac_drbg.c
)

target_include_directories(trezor_crypto PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/external/trezor-crypto
)

# Add nanopb library
add_library(nanopb STATIC
    external/nanopb/pb_encode.c
    external/nanopb/pb_decode.c
    external/nanopb/pb_common.c
)

target_include_directories(nanopb PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/external/nanopb
)

# Server library
add_library(server_lib STATIC
    src/server.cpp
    src/session.cpp
    src/crypto_utils.cpp
    src/range_proof_verifier.cpp
    src/key_store.cpp
    src/message_handler.cpp
    generated/messages.pb.c
)

target_include_directories(server_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/generated
    ${CMAKE_CURRENT_SOURCE_DIR}/external/trezor-crypto
    ${CMAKE_CURRENT_SOURCE_DIR}/external/nanopb
    ${Boost_INCLUDE_DIRS}
)

target_link_libraries(server_lib PUBLIC
    Boost::boost
    trezor_crypto
    nanopb
    pthread
)

# Main executable
add_executable(cypherock_server src/main.cpp)
target_link_libraries(cypherock_server PRIVATE server_lib)

# Install
install(TARGETS cypherock_server DESTINATION bin)
