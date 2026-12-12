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
    ss << "HTTP/1.1 " << res.code << (res.code == 200 ? " OK" : (res.code == 302 ? " Found" : (res.code == 404 ? " Not Found" : " Response"))) << "\r\n";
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

    // 1. / (Root - Secure)
    routes["/"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Authentication Service</h1><a href=\"/login\">Login</a> <a href=\"/register\">Register</a> <a href=\"/health\">Health</a>"
    };

    // 2. /login (Vulnerable: missing HttpOnly on auth_sess -> CWE-1004)
    routes["/login"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: auth_sess=tok_auth_8821; Path=/; Secure; SameSite=Strict"},
        "{\"status\":\"login_page\",\"action\":\"post_credentials\"}"
    };

    // 3. /register (Vulnerable: missing Secure attribute on temp_reg -> CWE-614)
    routes["/register"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: temp_reg=reg_draft_5501; Path=/; HttpOnly; SameSite=Strict"},
        "{\"status\":\"register_page\"}"
    };

    // 4. /oauth/callback (Secure 302 redirect with hardened cookie)
    routes["/oauth/callback"] = {
        302,
        {"Location: /",
         "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: oauth_token=oa_sec_9912; Path=/; HttpOnly; Secure; SameSite=Strict"},
        ""
    };

    // 5. /dashboard (Secure)
    routes["/dashboard"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"dashboard\":\"welcome_user\",\"mfa_enabled\":true}"
    };

    // 6. /token/refresh (Secure multi-cookie rotation)
    routes["/token/refresh"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: refresh_tok=rf_val_4412; Path=/token; HttpOnly; Secure; SameSite=Strict",
         "Set-Cookie: csrf_token=csrf_guard_881; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"token_refreshed\":true,\"expires_in\":3600}"
    };

    // 7. /logout (Secure: Cookie deletion with Max-Age=0)
    routes["/logout"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: auth_sess=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"},
        "{\"status\":\"logged_out\"}"
    };

    // 8. /mfa/verify (Secure)
    routes["/mfa/verify"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: mfa_guard=mfa_pass_1120; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"mfa_verified\":true}"
    };

    // 9. /mfa/setup (Vulnerable: missing Content-Security-Policy)
    routes["/mfa/setup"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"qr_code\":\"otpauth://totp/AuthService:user?secret=JBSWY3DPEHPK3PXP\"}"
    };

    // 10. /password/reset (Vulnerable: weak SameSite=Lax on sensitive reset cookie)
    routes["/password/reset"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: reset_tok=rst_99182; Path=/password; HttpOnly; Secure; SameSite=Lax"},
        "{\"reset_link_sent\":true}"
    };

    // 11. /api/v1/jwks (Secure public keys endpoint)
    routes["/api/v1/jwks"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"auth-2026-key1\"}]}"
    };

    // 12. /api/v1/userinfo (Vulnerable: missing X-Frame-Options)
    routes["/api/v1/userinfo"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff"},
        "{\"sub\":\"user_10294\",\"email\":\"alice@example.com\",\"verified\":true}"
    };

    // 13. /health (Secure status probe)
    routes["/health"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"status\":\"HEALTHY\",\"uptime_s\":1420}"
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

    std::cout << "Custom Auth Service listening on 127.0.0.1:" << port << std::endl;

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
