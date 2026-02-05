#include "server.hpp"
#include "session.hpp"
#include "key_store.hpp"
#include <iostream>

using namespace std;

namespace cypherock {

Server::Server(const string& host, uint16_t port, KeyStore& key_store)
    : acceptor_(io_context_, tcp::endpoint(
        host == "0.0.0.0" ? boost::asio::ip::address_v4::any() :
                           boost::asio::ip::make_address(host),
        port))
    , key_store_(key_store)
{
    cout << "Server initialized on " << host << ":" << port << endl;
}

Server::~Server() {
    stop();
}

void Server::run() {
    running_ = true;
    do_accept();

    cout << "Server listening for connections..." << endl;
    io_context_.run();
}

void Server::stop() {
    if (!running_) return;

    running_ = false;
    io_context_.stop();

    // Close all sessions
    for (auto& session : sessions_) {
        session->close();
    }
    sessions_.clear();
}

void Server::do_accept() {
    acceptor_.async_accept(
        [this](boost::system::error_code ec, tcp::socket socket) {
            if (!ec) {
                auto session = make_shared<Session>(move(socket), key_store_);
                sessions_.push_back(session);
                session->start();

                // Clean up closed sessions
                sessions_.erase(
                    remove_if(sessions_.begin(), sessions_.end(),
                        [](const shared_ptr<Session>& s) {
                            return s->get_state() == SessionState::CLOSED;
                        }),
                    sessions_.end()
                );
            } else {
                cerr << "Accept error: " << ec.message() << endl;
            }

            if (running_) {
                do_accept();
            }
        }
    );
}

} // namespace cypherock
