#include "key_store.hpp"
#include "crypto_utils.hpp"
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <iostream>

using namespace std;

namespace cypherock {

// Simple JSON parsing (without external dependency)
class SimpleJson {
public:
    static string get_string(const string& json, const string& key) {
        string search = "\"" + key + "\"";
        size_t pos = json.find(search);
        if (pos == string::npos) return "";

        pos = json.find(":", pos);
        if (pos == string::npos) return "";

        pos = json.find("\"", pos);
        if (pos == string::npos) return "";

        size_t start = pos + 1;
        size_t end = json.find("\"", start);
        if (end == string::npos) return "";

        return json.substr(start, end - start);
    }

    static string get_object(const string& json, const string& key) {
        string search = "\"" + key + "\"";
        size_t pos = json.find(search);
        if (pos == string::npos) return "";

        pos = json.find("{", pos);
        if (pos == string::npos) return "";

        int depth = 1;
        size_t start = pos;
        pos++;
        while (pos < json.size() && depth > 0) {
            if (json[pos] == '{') depth++;
            else if (json[pos] == '}') depth--;
            pos++;
        }

        return json.substr(start, pos - start);
    }

    static string get_array(const string& json, const string& key) {
        string search = "\"" + key + "\"";
        size_t pos = json.find(search);
        if (pos == string::npos) return "";

        pos = json.find("[", pos);
        if (pos == string::npos) return "";

        int depth = 1;
        size_t start = pos;
        pos++;
        while (pos < json.size() && depth > 0) {
            if (json[pos] == '[') depth++;
            else if (json[pos] == ']') depth--;
            pos++;
        }

        return json.substr(start, pos - start);
    }

    static vector<string> get_array_elements(const string& array) {
        vector<string> result;
        size_t pos = 1; // Skip opening [

        while (pos < array.size()) {
            // Skip whitespace
            while (pos < array.size() && (array[pos] == ' ' || array[pos] == '\n' ||
                   array[pos] == '\r' || array[pos] == '\t' || array[pos] == ',')) {
                pos++;
            }

            if (pos >= array.size() || array[pos] == ']') break;

            if (array[pos] == '{') {
                int depth = 1;
                size_t start = pos;
                pos++;
                while (pos < array.size() && depth > 0) {
                    if (array[pos] == '{') depth++;
                    else if (array[pos] == '}') depth--;
                    pos++;
                }
                result.push_back(array.substr(start, pos - start));
            } else {
                pos++;
            }
        }

        return result;
    }
};

KeyStore::KeyStore() {
    memset(server_private_key_.data(), 0, 32);
}

bool KeyStore::load_from_file(const string& path) {
    return parse_json_file(path);
}

bool KeyStore::parse_json_file(const string& path) {
    ifstream file(path);
    if (!file.is_open()) {
        cerr << "Failed to open key file: " << path << endl;
        return false;
    }

    stringstream buffer;
    buffer << file.rdbuf();
    string json = buffer.str();

    // Parse server keys
    string server_obj = SimpleJson::get_object(json, "server");
    if (server_obj.empty()) {
        cerr << "No 'server' object in key file" << endl;
        return false;
    }

    string private_key_hex = SimpleJson::get_string(server_obj, "private_key");
    string public_key_hex = SimpleJson::get_string(server_obj, "public_key");

    if (private_key_hex.empty() || public_key_hex.empty()) {
        cerr << "Missing server keys" << endl;
        return false;
    }

    auto private_key_bytes = CryptoUtils::hex_to_bytes(private_key_hex);
    auto public_key_bytes = CryptoUtils::hex_to_bytes(public_key_hex);

    if (private_key_bytes.size() != 32) {
        cerr << "Invalid private key length: " << private_key_bytes.size() << endl;
        return false;
    }

    copy(private_key_bytes.begin(), private_key_bytes.end(), server_private_key_.begin());
    server_public_key_ = public_key_bytes;

    cout << "Loaded server keys successfully" << endl;

    // Parse registered clients
    string clients_array = SimpleJson::get_array(json, "registered_clients");
    if (!clients_array.empty()) {
        auto elements = SimpleJson::get_array_elements(clients_array);
        for (const auto& elem : elements) {
            string serial_id = SimpleJson::get_string(elem, "serial_id");
            string client_pubkey_hex = SimpleJson::get_string(elem, "public_key");

            if (!serial_id.empty() && !client_pubkey_hex.empty()) {
                ClientInfo info;
                info.serial_id = serial_id;
                info.public_key = CryptoUtils::hex_to_bytes(client_pubkey_hex);
                registered_clients_[serial_id] = info;
                cout << "Registered client: " << serial_id << endl;
            }
        }
    }

    return true;
}

const array<uint8_t, 32>& KeyStore::get_server_private_key() const {
    return server_private_key_;
}

const vector<uint8_t>& KeyStore::get_server_public_key() const {
    return server_public_key_;
}

optional<vector<uint8_t>> KeyStore::get_client_public_key(const string& serial_id) const {
    auto it = registered_clients_.find(serial_id);
    if (it != registered_clients_.end()) {
        return it->second.public_key;
    }
    return nullopt;
}

optional<vector<uint8_t>> KeyStore::get_client_public_key(const vector<uint8_t>& serial_id) const {
    string serial_str(serial_id.begin(), serial_id.end());
    return get_client_public_key(serial_str);
}

bool KeyStore::is_client_registered(const string& serial_id) const {
    return registered_clients_.find(serial_id) != registered_clients_.end();
}

bool KeyStore::is_client_registered(const vector<uint8_t>& serial_id) const {
    string serial_str(serial_id.begin(), serial_id.end());
    return is_client_registered(serial_str);
}

} // namespace cypherock
