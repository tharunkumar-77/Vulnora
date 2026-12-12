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
    std::string status_msg = "OK";
    if (res.code == 201) status_msg = "Created";
    else if (res.code == 204) status_msg = "No Content";
    else if (res.code == 302) status_msg = "Found";
    else if (res.code == 401) status_msg = "Unauthorized";
    else if (res.code == 403) status_msg = "Forbidden";
    else if (res.code == 404) status_msg = "Not Found";
    else if (res.code == 500) status_msg = "Internal Server Error";

    ss << "HTTP/1.1 " << res.code << " " << status_msg << "\r\n";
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

    // 1. / (Repeated links and edge navigation)
    routes["/"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Edge Server Home</h1>"
        "<a href=\"/empty\">Empty</a> <a href=\"/empty\">Empty Repeated</a> "
        "<a href=\"/multi_cookie\">Multi</a> <a href=\"/cookie_deletion\">Deletion</a> "
        "<a href=\"/chain1\">Chain 1</a> <a href=\"/long_headers\">Long</a>"
    };
    // 2. /empty (Empty response body with full security headers)
    routes["/empty"] = {
        204,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        ""
    };
    // 3. /multi_cookie (Multiple Set-Cookie: one hardened, one deletion)
    routes["/multi_cookie"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: active_auth=act_sec_edge; Path=/; HttpOnly; Secure; SameSite=Strict",
         "Set-Cookie: old_session=deleted; Path=/; Max-Age=0"},
        "{\"multi_cookie\":true}"
    };
    // 4. /cookie_deletion (Cookie deletion via past date)
    routes["/cookie_deletion"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: dead_session=expired; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"},
        "{\"deleted\":true}"
    };
    // 5. /invalid_headers (Vulnerable: invalid XFO 'OPEN' + invalid XCTO 'sniff')
    routes["/invalid_headers"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: sniff", "X-Frame-Options: OPEN"},
        "{\"invalid_headers\":true}"
    };
    // 6. /missing_headers (Vulnerable: missing CSP, XCTO, XFO)
    routes["/missing_headers"] = {
        200,
        {},
        "{\"missing_all_headers\":true}"
    };
    // 7. /long_headers (Extensive CSP and long cookie header)
    std::string long_csp = "Content-Security-Policy: default-src 'self' https://api1.example.com https://api2.example.com https://cdn.example.com https://auth.example.com https://static.example.com; script-src 'self' 'nonce-edgeCaseVeryLongNonce1234567890abcdef'; object-src 'none'";
    routes["/long_headers"] = {
        200,
        {long_csp, "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: long_token=a_very_long_cryptographic_token_string_with_excessive_entropy_padding_1234567890abcdefghijklmnopqrstuvwxyz; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"long_headers\":true}"
    };
    // 8. /status_201 (201 Created with full security headers)
    routes["/status_201"] = {
        201,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"created\":true}"
    };
    // 9. /status_204 (204 No Content with full security headers)
    routes["/status_204"] = {
        204,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        ""
    };
    // 10. /status_401 (401 Unauthorized with full security headers)
    routes["/status_401"] = {
        401,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"error\":\"Unauthorized\"}"
    };
    // 11. /status_403 (403 Forbidden with full security headers)
    routes["/status_403"] = {
        403,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"error\":\"Forbidden\"}"
    };
    // 12. /status_500 (500 Error with full security headers)
    routes["/status_500"] = {
        500,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"error\":\"Internal Server Error\"}"
    };
    // 13. /chain1 (Redirect chain step 1)
    routes["/chain1"] = {
        302,
        {"Location: /chain2", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "Redirecting to chain2"
    };
    // 14. /chain2 (Redirect chain step 2)
    routes["/chain2"] = {
        302,
        {"Location: /chain3", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "Redirecting to chain3"
    };
    // 15. /chain3 (Terminal route of chain)
    routes["/chain3"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Chain Complete</h1>"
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

    std::cout << "Custom Edge Server listening on 127.0.0.1:" << port << std::endl;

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
