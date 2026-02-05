#pragma once

#include <vector>
#include <memory>
#include <cstdint>

namespace cypherock {

class Session;
class KeyStore;
class RangeProofVerifier;

class MessageHandler {
public:
    MessageHandler(Session& session, KeyStore& key_store);
    ~MessageHandler();

    // Process an incoming message and return response (if any)
    std::vector<uint8_t> handle_message(const std::vector<uint8_t>& data);

private:
    // Authentication handlers
    std::vector<uint8_t> handle_auth_request(const std::vector<uint8_t>& payload);
    std::vector<uint8_t> handle_auth_response(const std::vector<uint8_t>& payload);

    // Range proof handler
    std::vector<uint8_t> handle_range_proof_request(const std::vector<uint8_t>& payload);

    // Error response
    std::vector<uint8_t> create_error_response(uint32_t code, const std::string& description);

    Session& session_;
    KeyStore& key_store_;
    std::unique_ptr<RangeProofVerifier> verifier_;
};

} // namespace cypherock
