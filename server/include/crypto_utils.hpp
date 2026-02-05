#pragma once

#include <array>
#include <vector>
#include <cstdint>
#include <string>

namespace cypherock {

struct ECCPoint {
    std::array<uint8_t, 32> x;
    std::array<uint8_t, 32> y;

    bool operator==(const ECCPoint& other) const;
    ECCPoint operator+(const ECCPoint& other) const;
    ECCPoint operator-(const ECCPoint& other) const;

    static ECCPoint infinity();
    bool is_infinity() const;
};

struct Signature {
    std::array<uint8_t, 64> data;  // r (32 bytes) || s (32 bytes)
};

class CryptoUtils {
public:
    // Hashing
    static std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
    static std::array<uint8_t, 32> sha256(const std::vector<uint8_t>& data);
    static std::array<uint8_t, 32> sha256(const std::string& data);

    // ECDSA Operations
    static Signature ecdsa_sign(
        const std::array<uint8_t, 32>& private_key,
        const std::array<uint8_t, 32>& digest
    );

    static bool ecdsa_verify(
        const std::vector<uint8_t>& public_key,  // 65 bytes uncompressed
        const std::array<uint8_t, 32>& digest,
        const Signature& signature
    );

    static std::vector<uint8_t> derive_public_key(
        const std::array<uint8_t, 32>& private_key
    );

    // Random generation
    static std::vector<uint8_t> generate_random_bytes(size_t size);
    static std::array<uint8_t, 32> generate_random_scalar();

    // ECC Point Operations (for range proofs)
    static ECCPoint scalar_multiply(
        const std::array<uint8_t, 32>& scalar,
        const ECCPoint& point
    );

    static ECCPoint generator_multiply(
        const std::array<uint8_t, 32>& scalar
    );

    static ECCPoint generator_multiply_uint64(uint64_t scalar);

    static ECCPoint point_add(const ECCPoint& p1, const ECCPoint& p2);
    static ECCPoint point_subtract(const ECCPoint& p1, const ECCPoint& p2);
    static ECCPoint point_negate(const ECCPoint& p);

    // Generator points
    static ECCPoint get_generator_G();  // secp256k1 base point
    static ECCPoint get_generator_H();  // Nothing-up-my-sleeve point

    // Utility
    static std::string bytes_to_hex(const uint8_t* data, size_t len);
    static std::vector<uint8_t> hex_to_bytes(const std::string& hex);
    static void scalar_from_uint64(std::array<uint8_t, 32>& out, uint64_t value);
};

} // namespace cypherock
