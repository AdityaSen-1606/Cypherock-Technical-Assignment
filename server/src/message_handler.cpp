#include "message_handler.hpp"
#include "session.hpp"
#include "key_store.hpp"
#include "crypto_utils.hpp"
#include "range_proof_verifier.hpp"
#include "messages.pb.h"
#include <pb_encode.h>
#include <pb_decode.h>
#include <iostream>
#include <cstring>

using namespace std;

namespace cypherock {

MessageHandler::MessageHandler(Session& session, KeyStore& key_store)
    : session_(session)
    , key_store_(key_store)
    , verifier_(make_unique<RangeProofVerifier>())
{}

MessageHandler::~MessageHandler() = default;

vector<uint8_t> MessageHandler::handle_message(const vector<uint8_t>& data) {
    // Decode envelope
    cypherock_Envelope envelope = cypherock_Envelope_init_zero;
    pb_istream_t stream = pb_istream_from_buffer(data.data(), data.size());

    if (!pb_decode(&stream, cypherock_Envelope_fields, &envelope)) {
        cerr << "Failed to decode envelope" << endl;
        return create_error_response(1, "Failed to decode envelope");
    }

    vector<uint8_t> payload(envelope.payload.bytes,
                                  envelope.payload.bytes + envelope.payload.size);

    switch (envelope.type) {
        case cypherock_MessageType_MSG_AUTH_REQUEST:
            return handle_auth_request(payload);

        case cypherock_MessageType_MSG_AUTH_RESPONSE:
            return handle_auth_response(payload);

        case cypherock_MessageType_MSG_RANGE_PROOF_REQUEST:
            if (session_.get_state() != SessionState::AUTHENTICATED) {
                return create_error_response(2, "Not authenticated");
            }
            return handle_range_proof_request(payload);

        default:
            return create_error_response(3, "Unknown message type");
    }
}

vector<uint8_t> MessageHandler::handle_auth_request(const vector<uint8_t>& payload) {
    cout << "\nReceived AuthRequest" << endl;

    // Decode AuthRequest
    cypherock_AuthRequest request = cypherock_AuthRequest_init_zero;
    pb_istream_t stream = pb_istream_from_buffer(payload.data(), payload.size());

    if (!pb_decode(&stream, cypherock_AuthRequest_fields, &request)) {
        cerr << "Failed to decode AuthRequest" << endl;
        return create_error_response(10, "Failed to decode AuthRequest");
    }

    // Extract serial ID
    vector<uint8_t> serial_id(request.serial_id.bytes,
                                    request.serial_id.bytes + request.serial_id.size);
    string serial_str(serial_id.begin(), serial_id.end());
    cout << "Client serial ID: " << serial_str << endl;

    // Store serial ID in session
    session_.set_client_serial_id(serial_id);

    // Look up client's public key
    auto client_pubkey = key_store_.get_client_public_key(serial_str);
    if (!client_pubkey) {
        cerr << "Unknown client: " << serial_str << endl;
        return create_error_response(11, "Unknown client");
    }

    // Verify the signature
    array<uint8_t, 32> hash;
    memcpy(hash.data(), request.serial_id_hash.bytes,
                min((size_t)32, (size_t)request.serial_id_hash.size));

    // Verify that the hash matches
    auto computed_hash = CryptoUtils::sha256(serial_id);

    // Debug output
    cout << "Hash size received: " << request.serial_id_hash.size << endl;
    cout << "Received hash: " << CryptoUtils::bytes_to_hex(hash.data(), 32) << endl;
    cout << "Computed hash: " << CryptoUtils::bytes_to_hex(computed_hash.data(), 32) << endl;

    if (hash != computed_hash) {
        cerr << "Serial ID hash mismatch" << endl;
        return create_error_response(12, "Serial ID hash mismatch");
    }

    Signature sig;
    memcpy(sig.data.data(), request.signature.bytes,
                min((size_t)64, (size_t)request.signature.size));

    // Debug output
    cout << "Signature size: " << request.signature.size << endl;
    cout << "Signature: " << CryptoUtils::bytes_to_hex(sig.data.data(), 64) << endl;
    cout << "Public key size: " << client_pubkey->size() << endl;
    cout << "Public key: " << CryptoUtils::bytes_to_hex(client_pubkey->data(), client_pubkey->size()) << endl;

    if (!CryptoUtils::ecdsa_verify(*client_pubkey, hash, sig)) {
        cerr << "Signature verification failed" << endl;
        return create_error_response(13, "Signature verification failed");
    }

    cout << "Client signature verified" << endl;

    // Generate challenge
    auto random_bytes = CryptoUtils::generate_random_bytes(32);
    array<uint8_t, 32> challenge;
    copy(random_bytes.begin(), random_bytes.end(), challenge.begin());
    session_.set_challenge(challenge);

    // Sign the challenge with server's private key
    auto challenge_sig = CryptoUtils::ecdsa_sign(key_store_.get_server_private_key(), challenge);

    // Create AuthChallenge response
    cypherock_AuthChallenge response = cypherock_AuthChallenge_init_zero;
    response.has_random_bytes = true;
    response.random_bytes.size = 32;
    memcpy(response.random_bytes.bytes, challenge.data(), 32);
    response.has_signature = true;
    response.signature.size = 64;
    memcpy(response.signature.bytes, challenge_sig.data.data(), 64);

    // Encode AuthChallenge
    vector<uint8_t> challenge_payload(cypherock_AuthChallenge_size);
    pb_ostream_t ostream = pb_ostream_from_buffer(challenge_payload.data(), challenge_payload.size());
    if (!pb_encode(&ostream, cypherock_AuthChallenge_fields, &response)) {
        return create_error_response(14, "Failed to encode AuthChallenge");
    }
    challenge_payload.resize(ostream.bytes_written);

    // Wrap in envelope
    cypherock_Envelope envelope = cypherock_Envelope_init_zero;
    envelope.has_type = true;
    envelope.type = cypherock_MessageType_MSG_AUTH_CHALLENGE;
    envelope.has_payload = true;
    envelope.payload.size = challenge_payload.size();
    memcpy(envelope.payload.bytes, challenge_payload.data(), challenge_payload.size());

    vector<uint8_t> result(cypherock_Envelope_size);
    ostream = pb_ostream_from_buffer(result.data(), result.size());
    if (!pb_encode(&ostream, cypherock_Envelope_fields, &envelope)) {
        return create_error_response(15, "Failed to encode envelope");
    }
    result.resize(ostream.bytes_written);

    session_.set_state(SessionState::CHALLENGED);
    cout << "Sent AuthChallenge" << endl;

    return result;
}

vector<uint8_t> MessageHandler::handle_auth_response(const vector<uint8_t>& payload) {
    cout << "\nReceived AuthResponse" << endl;

    if (session_.get_state() != SessionState::CHALLENGED) {
        return create_error_response(20, "Unexpected AuthResponse");
    }

    // Decode AuthResponse
    cypherock_AuthResponse response = cypherock_AuthResponse_init_zero;
    pb_istream_t stream = pb_istream_from_buffer(payload.data(), payload.size());

    if (!pb_decode(&stream, cypherock_AuthResponse_fields, &response)) {
        return create_error_response(21, "Failed to decode AuthResponse");
    }

    // Verify the random bytes match our challenge
    auto& challenge = session_.get_challenge();
    if (response.random_bytes.size != 32 ||
        memcmp(response.random_bytes.bytes, challenge.data(), 32) != 0) {
        return create_error_response(22, "Challenge mismatch");
    }

    // Look up client's public key
    auto& serial_id = session_.get_client_serial_id();
    string serial_str(serial_id.begin(), serial_id.end());
    auto client_pubkey = key_store_.get_client_public_key(serial_str);
    if (!client_pubkey) {
        return create_error_response(23, "Unknown client");
    }

    // Verify signature on challenge
    Signature sig;
    memcpy(sig.data.data(), response.signature.bytes,
                min((size_t)64, (size_t)response.signature.size));

    if (!CryptoUtils::ecdsa_verify(*client_pubkey, challenge, sig)) {
        return create_error_response(24, "Challenge signature verification failed");
    }

    cout << "\n========================================" << endl;
    cout << "CLIENT VERIFIED: " << serial_str << endl;
    cout << "========================================\n" << endl;

    // Create AuthResult
    cypherock_AuthResult result_msg = cypherock_AuthResult_init_zero;
    result_msg.has_success = true;
    result_msg.success = true;
    result_msg.has_message = true;
    strncpy(result_msg.message, "Authentication successful", sizeof(result_msg.message) - 1);

    // Encode AuthResult
    vector<uint8_t> result_payload(cypherock_AuthResult_size);
    pb_ostream_t ostream = pb_ostream_from_buffer(result_payload.data(), result_payload.size());
    if (!pb_encode(&ostream, cypherock_AuthResult_fields, &result_msg)) {
        return create_error_response(25, "Failed to encode AuthResult");
    }
    result_payload.resize(ostream.bytes_written);

    // Wrap in envelope
    cypherock_Envelope envelope = cypherock_Envelope_init_zero;
    envelope.has_type = true;
    envelope.type = cypherock_MessageType_MSG_AUTH_RESULT;
    envelope.has_payload = true;
    envelope.payload.size = result_payload.size();
    memcpy(envelope.payload.bytes, result_payload.data(), result_payload.size());

    vector<uint8_t> result(cypherock_Envelope_size);
    ostream = pb_ostream_from_buffer(result.data(), result.size());
    if (!pb_encode(&ostream, cypherock_Envelope_fields, &envelope)) {
        return create_error_response(26, "Failed to encode envelope");
    }
    result.resize(ostream.bytes_written);

    session_.set_state(SessionState::AUTHENTICATED);
    cout << "Authentication complete, ready for range proofs" << endl;

    return result;
}

vector<uint8_t> MessageHandler::handle_range_proof_request(const vector<uint8_t>& payload) {
    cout << "\nReceived RangeProofRequest" << endl;

    // Decode RangeProofRequest
    cypherock_RangeProofRequest request = cypherock_RangeProofRequest_init_zero;
    pb_istream_t stream = pb_istream_from_buffer(payload.data(), payload.size());

    if (!pb_decode(&stream, cypherock_RangeProofRequest_fields, &request)) {
        return create_error_response(30, "Failed to decode RangeProofRequest");
    }

    // Convert to RangeProofData
    RangeProofData proof;
    proof.min_value = request.min_value;
    proof.max_value = request.max_value;
    proof.bit_length = request.bit_length;

    // Helper lambda to extract ECCPoint
    auto extract_point = [](const cypherock_ECCPoint& pb_point) -> ECCPoint {
        ECCPoint p;
        memcpy(p.x.data(), pb_point.x.bytes, min((size_t)32, (size_t)pb_point.x.size));
        memcpy(p.y.data(), pb_point.y.bytes, min((size_t)32, (size_t)pb_point.y.size));
        return p;
    };

    proof.value_commitment = extract_point(request.value_commitment.point);
    proof.c0 = extract_point(request.square_commitments.c0.point);
    proof.c1 = extract_point(request.square_commitments.c1.point);
    proof.c2 = extract_point(request.square_commitments.c2.point);
    proof.c3 = extract_point(request.square_commitments.c3.point);
    proof.c_upper = extract_point(request.bound_commitments.c_upper.point);
    proof.c_lower = extract_point(request.bound_commitments.c_lower.point);

    // Verify the proof
    auto result = verifier_->verify(proof);

    // Create RangeProofResponse
    cypherock_RangeProofResponse response = cypherock_RangeProofResponse_init_zero;
    response.has_valid = true;
    response.valid = result.valid;
    response.has_message = true;
    strncpy(response.message, result.message.c_str(), sizeof(response.message) - 1);
    response.has_verified_min = true;
    response.verified_min = proof.min_value;
    response.has_verified_max = true;
    response.verified_max = proof.max_value;
    response.has_verified_bit_length = true;
    response.verified_bit_length = proof.bit_length;

    // Encode RangeProofResponse
    vector<uint8_t> response_payload(cypherock_RangeProofResponse_size);
    pb_ostream_t ostream = pb_ostream_from_buffer(response_payload.data(), response_payload.size());
    if (!pb_encode(&ostream, cypherock_RangeProofResponse_fields, &response)) {
        return create_error_response(31, "Failed to encode RangeProofResponse");
    }
    response_payload.resize(ostream.bytes_written);

    // Wrap in envelope
    cypherock_Envelope envelope = cypherock_Envelope_init_zero;
    envelope.has_type = true;
    envelope.type = cypherock_MessageType_MSG_RANGE_PROOF_RESPONSE;
    envelope.has_payload = true;
    envelope.payload.size = response_payload.size();
    memcpy(envelope.payload.bytes, response_payload.data(), response_payload.size());

    vector<uint8_t> output(cypherock_Envelope_size);
    ostream = pb_ostream_from_buffer(output.data(), output.size());
    if (!pb_encode(&ostream, cypherock_Envelope_fields, &envelope)) {
        return create_error_response(32, "Failed to encode envelope");
    }
    output.resize(ostream.bytes_written);

    return output;
}

vector<uint8_t> MessageHandler::create_error_response(uint32_t code, const string& description) {
    cerr << "Error " << code << ": " << description << endl;

    cypherock_ErrorMessage error = cypherock_ErrorMessage_init_zero;
    error.has_code = true;
    error.code = code;
    error.has_description = true;
    strncpy(error.description, description.c_str(), sizeof(error.description) - 1);

    vector<uint8_t> error_payload(cypherock_ErrorMessage_size);
    pb_ostream_t ostream = pb_ostream_from_buffer(error_payload.data(), error_payload.size());
    pb_encode(&ostream, cypherock_ErrorMessage_fields, &error);
    error_payload.resize(ostream.bytes_written);

    cypherock_Envelope envelope = cypherock_Envelope_init_zero;
    envelope.has_type = true;
    envelope.type = cypherock_MessageType_MSG_ERROR;
    envelope.has_payload = true;
    envelope.payload.size = error_payload.size();
    memcpy(envelope.payload.bytes, error_payload.data(), error_payload.size());

    vector<uint8_t> result(cypherock_Envelope_size);
    ostream = pb_ostream_from_buffer(result.data(), result.size());
    pb_encode(&ostream, cypherock_Envelope_fields, &envelope);
    result.resize(ostream.bytes_written);

    return result;
}

} // namespace cypherock
