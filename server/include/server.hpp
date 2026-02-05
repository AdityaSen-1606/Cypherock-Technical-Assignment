#pragma once

#include <boost/asio.hpp>
#include <memory>
#include <string>
#include <vector>

namespace cypherock {

class KeyStore;
class Session;

class Server {
public:
    using tcp = boost::asio::ip::tcp;

    Server(const std::string& host, uint16_t port, KeyStore& key_store);
    ~Server();

    void run();
    void stop();

private:
    void do_accept();

    boost::asio::io_context io_context_;
    tcp::acceptor acceptor_;
    KeyStore& key_store_;
    std::vector<std::shared_ptr<Session>> sessions_;

    bool running_ = false;
};

} // namespace cypherock
