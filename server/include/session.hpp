#pragma once

#include <boost/asio.hpp>
#include <memory>
#include <array>
#include <vector>
#include <functional>

namespace cypherock {

class KeyStore;
class MessageHandler;

enum class SessionState {
    AWAITING_AUTH,      // Waiting for client's AuthRequest
    CHALLENGED,         // Sent challenge, waiting for AuthResponse
    AUTHENTICATED,      // Client authenticated, ready for range proofs
    CLOSED              // Session ended
};

class Session : public std::enable_shared_from_this<Session> {
public:
    using tcp = boost::asio::ip::tcp;

    Session(tcp::socket socket, KeyStore& key_store);
    ~Session();

    void start();
    void close();

    // State management
    SessionState get_state() const { return state_; }
    void set_state(SessionState state) { state_ = state; }

    // Challenge storage (for verification)
    const std::array<uint8_t, 32>& get_challenge() const { return challenge_; }
    void set_challenge(const std::array<uint8_t, 32>& challenge) { challenge_ = challenge; }

    // Client info
    const std::vector<uint8_t>& get_client_serial_id() const { return client_serial_id_; }
    void set_client_serial_id(const std::vector<uint8_t>& serial_id) { client_serial_id_ = serial_id; }

    // Send data to client
    void send(const std::vector<uint8_t>& data);

private:
    void do_read();
    void do_write();
    void handle_message(const std::vector<uint8_t>& data);

    // Frame a message with length prefix
    std::vector<uint8_t> frame_message(const std::vector<uint8_t>& data);

    tcp::socket socket_;
    KeyStore& key_store_;
    std::unique_ptr<MessageHandler> message_handler_;

    SessionState state_;
    std::array<uint8_t, 32> challenge_;
    std::vector<uint8_t> client_serial_id_;

    // Buffers
    static constexpr size_t MAX_MESSAGE_SIZE = 65536;
    std::array<uint8_t, MAX_MESSAGE_SIZE> read_buffer_;
    std::vector<uint8_t> pending_data_;
    std::vector<uint8_t> write_buffer_;
    bool writing_ = false;
    std::vector<std::vector<uint8_t>> write_queue_;
};

} // namespace cypherock
