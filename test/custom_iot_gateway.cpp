#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET socket_t;
#define CLOSE_SOCKET(s) closesocket(s)
#define IS_INVALID_SOCKET(s) ((s) == INVALID_SOCKET)
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int socket_t;
#define CLOSE_SOCKET(s) close(s)
#define IS_INVALID_SOCKET(s) ((s) < 0)
#endif

#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <map>
#include <cstring>
#include <cstdlib>

struct HttpResponse {
    int code;
    std::vector<std::string> headers;
    std::string body;
};

static std::string build_response(const HttpResponse& res) {
    std::ostringstream ss;
    ss << "HTTP/1.1 " << res.code << (res.code == 200 ? " OK" : (res.code == 404 ? " Not Found" : " Response")) << "\r\n";
    ss << "Content-Length: " << res.body.size() << "\r\n";
    ss << "Connection: close\r\n";
    for (size_t i = 0; i < res.headers.size(); ++i) {
        ss << res.headers[i] << "\r\n";
    }
    ss << "\r\n" << res.body;
    return ss.str();
}

static std::map<std::string, HttpResponse> init_routes() {
    std::map<std::string, HttpResponse> routes;

    const std::vector<std::string> default_sec_headers = {
        "Content-Security-Policy: default-src 'self'",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY"
    };

    // 1. / (IoT Gateway Home)
    routes["/"] = {
        200,
        default_sec_headers,
        "<h1>Edge IoT Gateway</h1><a href=\"/api/telemetry\">Telemetry</a> <a href=\"/api/devices\">Devices</a> <a href=\"/status\">Status</a>"
    };

    // 2. /api/telemetry (Secure JSON telemetry)
    routes["/api/telemetry"] = {
        200,
        default_sec_headers,
        "{\"gateway_id\":\"gw-0992\",\"temperature_c\":24.2,\"uptime\":86400}"
    };

    // 3. /api/sensors/temp (Secure)
    routes["/api/sensors/temp"] = {
        200,
        default_sec_headers,
        "{\"sensor\":\"DHT22\",\"temp_c\":24.2,\"unit\":\"celsius\"}"
    };

    // 4. /api/sensors/humidity (Secure)
    routes["/api/sensors/humidity"] = {
        200,
        default_sec_headers,
        "{\"sensor\":\"DHT22\",\"relative_humidity\":48.5}"
    };

    // 5. /api/devices (Secure device token)
    routes["/api/devices"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: gateway_token=gw_tok_sec_101; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"registered_nodes\":[\"node-esp32-01\",\"node-esp32-02\",\"node-zigbee-01\"]}"
    };

    // 6. /api/firmware/check (Secure)
    routes["/api/firmware/check"] = {
        200,
        default_sec_headers,
        "{\"current_version\":\"v3.4.1\",\"update_available\":false}"
    };

    // 7. /api/config/network (Vulnerable: missing CSP)
    routes["/api/config/network"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"ip\":\"192.168.1.100\",\"subnet\":\"255.255.255.0\",\"gateway\":\"192.168.1.1\"}"
    };

    // 8. /api/config/mqtt (Vulnerable: missing Secure attribute -> CWE-614)
    routes["/api/config/mqtt"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: mqtt_client=cl_insec_900; Path=/; HttpOnly; SameSite=Strict"},
        "{\"broker\":\"mqtt.local\",\"port\":1883,\"tls\":false}"
    };

    // 9. /api/logs/system (Vulnerable: missing X-Content-Type-Options)
    routes["/api/logs/system"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY"},
        "{\"logs\":[\"systemd: started iot-daemon.service\",\"wifi: connected to AP-Home\"]}"
    };

    // 10. /api/auth/logout (Secure: cookie deletion)
    routes["/api/auth/logout"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: gateway_token=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"},
        "{\"logged_out\":true}"
    };

    // 11. /reboot (Vulnerable: missing HttpOnly on reboot token -> CWE-1004)
    routes["/reboot"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: reboot_auth=rb_vuln_118; Path=/; Secure; SameSite=Strict"},
        "{\"reboot_scheduled\":false,\"requires_confirmation\":true}"
    };

    // 12. /status (Secure)
    routes["/status"] = {
        200,
        default_sec_headers,
        "{\"gateway\":\"ONLINE\",\"memory_free_kb\":124500}"
    };

    return routes;
}

int main(int argc, char* argv[]) {
    int port = argc > 1 ? std::atoi(argv[1]) : 8080;

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }
#endif

    std::map<std::string, HttpResponse> routes = init_routes();

    socket_t server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (IS_INVALID_SOCKET(server_fd)) {
        std::cerr << "Socket creation failed" << std::endl;
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    int opt = 1;
#ifdef _WIN32
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
#else
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

    struct sockaddr_in address;
    std::memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = inet_addr("127.0.0.1");
    address.sin_port = htons((unsigned short)port);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) != 0) {
        std::cerr << "Bind failed on port " << port << std::endl;
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    if (listen(server_fd, 64) != 0) {
        std::cerr << "Listen failed" << std::endl;
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    std::cout << "Custom IoT Gateway listening on 127.0.0.1:" << port << std::endl;

    while (true) {
        struct sockaddr_in client_addr;
#ifdef _WIN32
        int addrlen = sizeof(client_addr);
#else
        socklen_t addrlen = sizeof(client_addr);
#endif
        socket_t client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &addrlen);
        if (IS_INVALID_SOCKET(client_fd)) {
            continue;
        }

        std::string req;
        char buffer[2048];
        while (req.find("\r\n\r\n") == std::string::npos) {
            int bytes = recv(client_fd, buffer, sizeof(buffer) - 1, 0);
            if (bytes <= 0) break;
            buffer[bytes] = '\0';
            req.append(buffer, bytes);
        }

        std::string path;
        size_t first_space = req.find(' ');
        if (first_space != std::string::npos) {
            size_t second_space = req.find(' ', first_space + 1);
            if (second_space != std::string::npos) {
                path = req.substr(first_space + 1, second_space - first_space - 1);
            }
        }
        size_t q = path.find('?');
        if (q != std::string::npos) path = path.substr(0, q);

        if (path == "/shutdown") {
            std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nServer shutting";
            send(client_fd, resp.c_str(), (int)resp.size(), 0);
            CLOSE_SOCKET(client_fd);
            break;
        }

        std::map<std::string, HttpResponse>::const_iterator it = routes.find(path);
        if (it != routes.end()) {
            std::string resp = build_response(it->second);
            send(client_fd, resp.c_str(), (int)resp.size(), 0);
        } else {
            HttpResponse nf = {404, {"Content-Type: text/plain"}, "Not Found"};
            std::string resp = build_response(nf);
            send(client_fd, resp.c_str(), (int)resp.size(), 0);
        }

        CLOSE_SOCKET(client_fd);
    }

    CLOSE_SOCKET(server_fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
