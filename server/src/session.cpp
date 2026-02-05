#include "session.hpp"
#include "key_store.hpp"
#include "message_handler.hpp"
#include <iostream>

using namespace std;

namespace cypherock {

Session::Session(tcp::socket socket, KeyStore& key_store)
    : socket_(move(socket))
    , key_store_(key_store)
    , message_handler_(make_unique<MessageHandler>(*this, key_store))
    , state_(SessionState::AWAITING_AUTH)
{
    memset(challenge_.data(), 0, 32);
}

Session::~Session() {
    close();
}

void Session::start() {
    cout << "New session started from "
              << socket_.remote_endpoint().address().to_string()
              << ":" << socket_.remote_endpoint().port() << endl;
    do_read();
}

void Session::close() {
    if (socket_.is_open()) {
        boost::system::error_code ec;
        socket_.shutdown(tcp::socket::shutdown_both, ec);
        socket_.close(ec);
    }
    state_ = SessionState::CLOSED;
}

void Session::send(const vector<uint8_t>& data) {
    auto framed = frame_message(data);

    bool write_in_progress = !write_queue_.empty();
    write_queue_.push_back(framed);

    if (!write_in_progress) {
        do_write();
    }
}

void Session::do_read() {
    auto self = shared_from_this();
    socket_.async_read_some(
        boost::asio::buffer(read_buffer_),
        [this, self](boost::system::error_code ec, size_t length) {
            if (ec) {
                if (ec != boost::asio::error::eof) {
                    cerr << "Read error: " << ec.message() << endl;
                }
                close();
                return;
            }

            // Append to pending data
            pending_data_.insert(pending_data_.end(),
                                read_buffer_.begin(),
                                read_buffer_.begin() + length);

            // Process complete messages
            while (pending_data_.size() >= 4) {
                // Read length prefix (big-endian)
                uint32_t msg_length = (static_cast<uint32_t>(pending_data_[0]) << 24) |
                                      (static_cast<uint32_t>(pending_data_[1]) << 16) |
                                      (static_cast<uint32_t>(pending_data_[2]) << 8) |
                                      static_cast<uint32_t>(pending_data_[3]);

                if (msg_length > MAX_MESSAGE_SIZE) {
                    cerr << "Message too large: " << msg_length << endl;
                    close();
                    return;
                }

                if (pending_data_.size() < 4 + msg_length) {
                    // Not enough data yet
                    break;
                }

                // Extract message
                vector<uint8_t> message(pending_data_.begin() + 4,
                                             pending_data_.begin() + 4 + msg_length);

                // Remove processed data
                pending_data_.erase(pending_data_.begin(),
                                   pending_data_.begin() + 4 + msg_length);

                // Handle message
                handle_message(message);
            }

            // Continue reading
            if (state_ != SessionState::CLOSED) {
                do_read();
            }
        }
    );
}

void Session::do_write() {
    if (write_queue_.empty()) {
        return;
    }

    auto self = shared_from_this();
    boost::asio::async_write(
        socket_,
        boost::asio::buffer(write_queue_.front()),
        [this, self](boost::system::error_code ec, size_t /*length*/) {
            if (ec) {
                cerr << "Write error: " << ec.message() << endl;
                close();
                return;
            }

            write_queue_.erase(write_queue_.begin());
            if (!write_queue_.empty()) {
                do_write();
            }
        }
    );
}

void Session::handle_message(const vector<uint8_t>& data) {
    auto response = message_handler_->handle_message(data);
    if (!response.empty()) {
        send(response);
    }
}

vector<uint8_t> Session::frame_message(const vector<uint8_t>& data) {
    vector<uint8_t> framed;
    framed.reserve(4 + data.size());

    // Add length prefix (big-endian)
    uint32_t length = static_cast<uint32_t>(data.size());
    framed.push_back((length >> 24) & 0xff);
    framed.push_back((length >> 16) & 0xff);
    framed.push_back((length >> 8) & 0xff);
    framed.push_back(length & 0xff);

    // Add payload
    framed.insert(framed.end(), data.begin(), data.end());

    return framed;
}

} // namespace cypherock
