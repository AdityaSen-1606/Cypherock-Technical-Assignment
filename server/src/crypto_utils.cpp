#include "crypto_utils.hpp"
#include <cstring>
#include <stdexcept>
#include <random>
#include <iostream>

using namespace std;

extern "C" {
#include "ecdsa.h"
#include "secp256k1.h"
#include "sha2.h"
#include "rand.h"
#include "memzero.h"
}

namespace cypherock {

// ECCPoint implementation
bool ECCPoint::operator==(const ECCPoint& other) const {
    return x == other.x && y == other.y;
}

ECCPoint ECCPoint::operator+(const ECCPoint& other) const {
    return CryptoUtils::point_add(*this, other);
}

ECCPoint ECCPoint::operator-(const ECCPoint& other) const {
    return CryptoUtils::point_subtract(*this, other);
}

ECCPoint ECCPoint::infinity() {
    ECCPoint p;
    memset(p.x.data(), 0, 32);
    memset(p.y.data(), 0, 32);
    return p;
}

bool ECCPoint::is_infinity() const {
    for (int i = 0; i < 32; i++) {
        if (x[i] != 0 || y[i] != 0) return false;
    }
    return true;
}

// CryptoUtils implementation
array<uint8_t, 32> CryptoUtils::sha256(const uint8_t* data, size_t len) {
    array<uint8_t, 32> result;
    SHA256_CTX ctx;
    sha256_Init(&ctx);
    sha256_Update(&ctx, data, len);
    sha256_Final(&ctx, result.data());
    return result;
}

array<uint8_t, 32> CryptoUtils::sha256(const vector<uint8_t>& data) {
    return sha256(data.data(), data.size());
}

array<uint8_t, 32> CryptoUtils::sha256(const string& data) {
    return sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

Signature CryptoUtils::ecdsa_sign(
    const array<uint8_t, 32>& private_key,
    const array<uint8_t, 32>& digest
) {
    Signature sig;
    uint8_t pby;

    int result = ecdsa_sign_digest(&secp256k1, private_key.data(), digest.data(),
                                    sig.data.data(), &pby, nullptr);
    if (result != 0) {
        throw runtime_error("ECDSA signing failed");
    }

    return sig;
}

bool CryptoUtils::ecdsa_verify(
    const vector<uint8_t>& public_key,
    const array<uint8_t, 32>& digest,
    const Signature& signature
) {
    cout << "[VERIFY] Public key size: " << public_key.size() << endl;
    cout << "[VERIFY] Public key: " << bytes_to_hex(public_key.data(), public_key.size()) << endl;
    cout << "[VERIFY] Digest: " << bytes_to_hex(digest.data(), 32) << endl;
    cout << "[VERIFY] Signature: " << bytes_to_hex(signature.data.data(), 64) << endl;

    if (public_key.size() != 65) {
        cout << "[VERIFY] FAILED: Invalid public key size" << endl;
        return false;
    }

    int result = ecdsa_verify_digest(&secp256k1, public_key.data(),
                                     signature.data.data(), digest.data());
    cout << "[VERIFY] ecdsa_verify_digest returned: " << result << " (0=success)" << endl;
    return result == 0;
}

vector<uint8_t> CryptoUtils::derive_public_key(
    const array<uint8_t, 32>& private_key
) {
    vector<uint8_t> public_key(65);
    ecdsa_get_public_key65(&secp256k1, private_key.data(), public_key.data());
    return public_key;
}

vector<uint8_t> CryptoUtils::generate_random_bytes(size_t size) {
    vector<uint8_t> result(size);
    random_buffer(result.data(), size);
    return result;
}

array<uint8_t, 32> CryptoUtils::generate_random_scalar() {
    array<uint8_t, 32> result;
    bignum256 scalar;

    // secp256k1 order as bytes (n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141)
    static const uint8_t order_bytes[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
    };
    bignum256 order;
    bn_read_be(order_bytes, &order);

    do {
        random_buffer(result.data(), 32);
        bn_read_be(result.data(), &scalar);
    } while (!bn_is_less(&scalar, &order) || bn_is_zero(&scalar));

    return result;
}

ECCPoint CryptoUtils::scalar_multiply(
    const array<uint8_t, 32>& scalar,
    const ECCPoint& point
) {
    curve_point cp;
    bignum256 s;

    // Set the point
    bn_read_be(point.x.data(), &cp.x);
    bn_read_be(point.y.data(), &cp.y);

    // Read scalar
    bn_read_be(scalar.data(), &s);

    // Multiply
    point_multiply(&secp256k1, &s, &cp, &cp);

    // Convert back
    ECCPoint result;
    bn_write_be(&cp.x, result.x.data());
    bn_write_be(&cp.y, result.y.data());

    return result;
}

ECCPoint CryptoUtils::generator_multiply(const array<uint8_t, 32>& scalar) {
    curve_point cp;
    bignum256 s;

    bn_read_be(scalar.data(), &s);
    ::scalar_multiply(&secp256k1, &s, &cp);  // Use global C function

    ECCPoint result;
    bn_write_be(&cp.x, result.x.data());
    bn_write_be(&cp.y, result.y.data());

    return result;
}

ECCPoint CryptoUtils::generator_multiply_uint64(uint64_t value) {
    array<uint8_t, 32> scalar;
    scalar_from_uint64(scalar, value);
    return generator_multiply(scalar);
}

ECCPoint CryptoUtils::point_add(const ECCPoint& p1, const ECCPoint& p2) {
    if (p1.is_infinity()) return p2;
    if (p2.is_infinity()) return p1;

    curve_point cp1, cp2;

    bn_read_be(p1.x.data(), &cp1.x);
    bn_read_be(p1.y.data(), &cp1.y);
    bn_read_be(p2.x.data(), &cp2.x);
    bn_read_be(p2.y.data(), &cp2.y);

    ::point_add(&secp256k1, &cp1, &cp2);  // Use global C function

    ECCPoint result;
    bn_write_be(&cp2.x, result.x.data());
    bn_write_be(&cp2.y, result.y.data());

    return result;
}

ECCPoint CryptoUtils::point_subtract(const ECCPoint& p1, const ECCPoint& p2) {
    ECCPoint neg_p2 = point_negate(p2);
    return point_add(p1, neg_p2);
}

ECCPoint CryptoUtils::point_negate(const ECCPoint& p) {
    if (p.is_infinity()) return p;

    curve_point cp;
    bn_read_be(p.x.data(), &cp.x);
    bn_read_be(p.y.data(), &cp.y);

    // Negate y coordinate: y = p - y (where p is the field prime)
    bn_subtractmod(&secp256k1.prime, &cp.y, &cp.y, &secp256k1.prime);

    ECCPoint result;
    bn_write_be(&cp.x, result.x.data());
    bn_write_be(&cp.y, result.y.data());

    return result;
}

ECCPoint CryptoUtils::get_generator_G() {
    ECCPoint result;
    bn_write_be(&secp256k1.G.x, result.x.data());
    bn_write_be(&secp256k1.G.y, result.y.data());
    return result;
}

ECCPoint CryptoUtils::get_generator_H() {
    // Nothing-up-my-sleeve generator: H = hash_to_curve("Cypherock_H_Generator")
    // We use a simple method: H = SHA256("Cypherock_H_Generator") * G
    auto hash = sha256("Cypherock_H_Generator");
    return generator_multiply(hash);
}

string CryptoUtils::bytes_to_hex(const uint8_t* data, size_t len) {
    static const char hex_chars[] = "0123456789abcdef";
    string result;
    result.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        result.push_back(hex_chars[data[i] >> 4]);
        result.push_back(hex_chars[data[i] & 0x0f]);
    }
    return result;
}

vector<uint8_t> CryptoUtils::hex_to_bytes(const string& hex) {
    vector<uint8_t> result;
    result.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t byte = 0;
        for (int j = 0; j < 2 && (i + j) < hex.size(); j++) {
            char c = hex[i + j];
            byte <<= 4;
            if (c >= '0' && c <= '9') byte |= (c - '0');
            else if (c >= 'a' && c <= 'f') byte |= (c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') byte |= (c - 'A' + 10);
        }
        result.push_back(byte);
    }
    return result;
}

void CryptoUtils::scalar_from_uint64(array<uint8_t, 32>& out, uint64_t value) {
    memset(out.data(), 0, 32);
    for (int i = 0; i < 8; i++) {
        out[31 - i] = (value >> (i * 8)) & 0xff;
    }
}

} // namespace cypherock
