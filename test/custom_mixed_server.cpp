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

    // 1. / (Secure)
    routes["/"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Mixed Server Home</h1><a href=\"/auth/login\">Login</a> <a href=\"/api/v1/status\">Status</a>"
    };
    // 2. /auth/login (Vulnerable: missing HttpOnly -> CWE-1004)
    routes["/auth/login"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: user_sess=sess_vuln_mix; Path=/; Secure; SameSite=Strict"},
        "{\"status\":\"login\",\"vulnerable\":true}"
    };
    // 3. /auth/mfa (Secure: fully hardened)
    routes["/auth/mfa"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: mfa_ticket=mfa_ok_992; Path=/auth; HttpOnly; Secure; SameSite=Strict"},
        "{\"mfa_verified\":true}"
    };
    // 4. /auth/sso (Vulnerable: missing Secure -> CWE-614)
    routes["/auth/sso"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: sso_token=sso_insecure_val; Path=/; HttpOnly; SameSite=Strict"},
        "{\"sso\":\"ready\"}"
    };
    // 5. /api/v1/status (Secure)
    routes["/api/v1/status"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"api_online\":true,\"cluster\":\"us-east-1\"}"
    };
    // 6. /api/v1/metrics (Vulnerable: missing CSP)
    routes["/api/v1/metrics"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"requests\":10200,\"latency_ms\":12}"
    };
    // 7. /api/v1/users (Secure multi-cookie)
    routes["/api/v1/users"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: sess_token=s1_sec; Path=/api; HttpOnly; Secure; SameSite=Strict",
         "Set-Cookie: csrf_guard=c1_sec; Path=/api; HttpOnly; Secure; SameSite=Strict"},
        "{\"users\":[{\"id\":1,\"name\":\"Alice\"}]}"
    };
    // 8. /api/v1/keys (Vulnerable multi-cookie: key_track missing HttpOnly -> CWE-1004)
    routes["/api/v1/keys"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: key_auth=k1_sec; Path=/api; HttpOnly; Secure; SameSite=Strict",
         "Set-Cookie: key_track=k2_insec; Path=/api; Secure; SameSite=Strict"},
        "{\"api_keys\":[{\"id\":\"k-901\"}]}"
    };
    // 9. /portal/redirect (Secure 302 Redirect)
    routes["/portal/redirect"] = {
        302,
        {"Location: /portal/dashboard",
         "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: redir_sig=rsig_sec; Path=/portal; HttpOnly; Secure; SameSite=Strict"},
        "Redirecting to /portal/dashboard..."
    };
    // 10. /portal/insecure_redirect (Vulnerable Redirect: missing all security headers)
    routes["/portal/insecure_redirect"] = {
        302,
        {"Location: /portal/dashboard"},
        "Redirecting without headers..."
    };
    // 11. /portal/dashboard (Secure Dashboard)
    routes["/portal/dashboard"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN"},
        "<h1>Portal Dashboard</h1><p>Welcome to enterprise portal</p>"
    };
    // 12. /webhooks/events (Vulnerable: invalid XCTO)
    routes["/webhooks/events"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY"},
        "{\"webhook_acknowledged\":true}"
    };
    // 13. /reports/export (Vulnerable: invalid XFO ALLOWALL)
    routes["/reports/export"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL"},
        "id,user,amount\n1,alice,50\n2,bob,75\n"
    };
    // 14. /health (Secure Health Check)
    routes["/health"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"status\":\"UP\"}"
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

    std::cout << "Custom Mixed Server listening on 127.0.0.1:" << port << std::endl;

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
