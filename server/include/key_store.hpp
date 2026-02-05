#pragma once

#include <string>
#include <array>
#include <vector>
#include <map>
#include <optional>

namespace cypherock {

class KeyStore {
public:
    KeyStore();

    // Load keys from JSON file
    bool load_from_file(const std::string& path);

    // Server keys
    const std::array<uint8_t, 32>& get_server_private_key() const;
    const std::vector<uint8_t>& get_server_public_key() const;

    // Client keys lookup
    std::optional<std::vector<uint8_t>> get_client_public_key(const std::string& serial_id) const;
    std::optional<std::vector<uint8_t>> get_client_public_key(const std::vector<uint8_t>& serial_id) const;

    // Check if a client is registered
    bool is_client_registered(const std::string& serial_id) const;
    bool is_client_registered(const std::vector<uint8_t>& serial_id) const;

private:
    std::array<uint8_t, 32> server_private_key_;
    std::vector<uint8_t> server_public_key_;  // 65 bytes uncompressed

    struct ClientInfo {
        std::string serial_id;
        std::vector<uint8_t> public_key;
    };

    std::map<std::string, ClientInfo> registered_clients_;

    bool parse_json_file(const std::string& path);
};

} // namespace cypherock
