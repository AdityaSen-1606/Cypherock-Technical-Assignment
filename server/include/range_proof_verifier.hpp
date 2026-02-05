#pragma once

#include "crypto_utils.hpp"
#include <cstdint>
#include <string>

namespace cypherock {

struct RangeProofData {
    uint64_t min_value;
    uint64_t max_value;
    uint32_t bit_length;

    // Main commitment: C = v * G + r * H
    ECCPoint value_commitment;

    // Four square commitments
    ECCPoint c0, c1, c2, c3;

    // Range bound commitments
    ECCPoint c_upper;  // (b - x) * G - r * H
    ECCPoint c_lower;  // (x - a) * G + r * H
};

struct VerificationResult {
    bool valid;
    std::string message;
};

class RangeProofVerifier {
public:
    RangeProofVerifier();

    VerificationResult verify(const RangeProofData& proof);

private:
    // Verify C = C0 + C1 + C2 + C3 (sum of four square commitments)
    bool verify_commitment_sum(
        const ECCPoint& C,
        const ECCPoint& C0,
        const ECCPoint& C1,
        const ECCPoint& C2,
        const ECCPoint& C3
    );

    // Verify range bounds: p1 = b*G - c1 should equal p2 = c2 + a*G
    bool verify_range_bounds(
        uint64_t a,  // min
        uint64_t b,  // max
        const ECCPoint& c_upper,  // (b-x)*G - r*H
        const ECCPoint& c_lower   // (x-a)*G + r*H
    );
};

} // namespace cypherock
