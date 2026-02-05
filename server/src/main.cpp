#include "server.hpp"
#include "key_store.hpp"
#include <iostream>
#include <csignal>
#include <memory>

using namespace std;

unique_ptr<cypherock::Server> g_server;

void signal_handler(int signal) {
    cout << "\nReceived signal " << signal << ", shutting down..." << endl;
    if (g_server) {
        g_server->stop();
    }
}

void print_usage(const char* program) {
    cout << "Usage: " << program << " [options]" << endl;
    cout << "Options:" << endl;
    cout << "  -h, --host <host>    Host to bind to (default: 0.0.0.0)" << endl;
    cout << "  -p, --port <port>    Port to listen on (default: 8080)" << endl;
    cout << "  -k, --keys <path>    Path to server keys file (default: ../keys/server_keys.json)" << endl;
    cout << "  --help               Show this help message" << endl;
}

int main(int argc, char* argv[]) {
    string host = "0.0.0.0";
    uint16_t port = 8080;
    string keys_path = "../keys/server_keys.json";

    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        string arg = argv[i];
        if (arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if ((arg == "-h" || arg == "--host") && i + 1 < argc) {
            host = argv[++i];
        } else if ((arg == "-p" || arg == "--port") && i + 1 < argc) {
            port = static_cast<uint16_t>(stoi(argv[++i]));
        } else if ((arg == "-k" || arg == "--keys") && i + 1 < argc) {
            keys_path = argv[++i];
        }
    }

    cout << "========================================" << endl;
    cout << "  Cypherock Range Proof Server" << endl;
    cout << "========================================" << endl;
    cout << endl;

    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Load keys
    cypherock::KeyStore key_store;
    if (!key_store.load_from_file(keys_path)) {
        cerr << "Failed to load keys from " << keys_path << endl;
        return 1;
    }

    try {
        g_server = make_unique<cypherock::Server>(host, port, key_store);
        g_server->run();
    } catch (const exception& e) {
        cerr << "Server error: " << e.what() << endl;
        return 1;
    }

    cout << "Server shutdown complete" << endl;
    return 0;
}
