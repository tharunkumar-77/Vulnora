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

    const std::vector<std::string> public_sec_headers = {
        "Content-Security-Policy: default-src 'self'",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY"
    };

    // 1. / (Secure Public Blog Home)
    routes["/"] = {
        200,
        public_sec_headers,
        "<h1>Tech & Security Insights</h1><a href=\"/posts\">Articles</a> <a href=\"/authors\">Authors</a> <a href=\"/admin/login\">Admin Portal</a>"
    };

    // 2. /posts (Secure)
    routes["/posts"] = {
        200,
        public_sec_headers,
        "<article><h2>Zero Trust in Modern Clouds</h2><a href=\"/posts/security-tips\">Read More</a></article>"
    };

    // 3. /posts/technology (Secure)
    routes["/posts/technology"] = {
        200,
        public_sec_headers,
        "{\"category\":\"technology\",\"count\":42}"
    };

    // 4. /posts/security-tips (Secure)
    routes["/posts/security-tips"] = {
        200,
        public_sec_headers,
        "<h2>Security Tips 2026</h2><p>Always enforce HttpOnly and Secure on all sensitive session tokens.</p>"
    };

    // 5. /authors (Secure)
    routes["/authors"] = {
        200,
        public_sec_headers,
        "{\"authors\":[\"Alice Roberts\",\"Bob Vance\"]}"
    };

    // 6. /comments/submit (Secure: hardened anti-spam cookie)
    routes["/comments/submit"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: comment_guard=cg_9921; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"comment_status\":\"PENDING_MODERATION\"}"
    };

    // 7. /admin/login (Vulnerable: missing HttpOnly on cms_admin -> CWE-1004)
    routes["/admin/login"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: cms_admin=adm_root_sess; Path=/; Secure; SameSite=Strict"},
        "{\"admin_auth\":\"required\"}"
    };

    // 8. /admin/editor (Vulnerable: invalid X-Frame-Options value)
    routes["/admin/editor"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN_WRONG"},
        "{\"editor\":\"markdown\",\"draft\":true}"
    };

    // 9. /admin/media-upload (Vulnerable: missing X-Content-Type-Options)
    routes["/admin/media-upload"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY"},
        "{\"upload_ready\":true,\"max_size_mb\":10}"
    };

    // 10. /admin/settings (Vulnerable: missing CSP)
    routes["/admin/settings"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"site_title\":\"Tech Insights Blog\",\"theme\":\"dark\"}"
    };

    // 11. /feed/rss.xml (Secure XML feed)
    routes["/feed/rss.xml"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<rss version=\"2.0\"><channel><title>Tech Insights</title></channel></rss>"
    };

    // 12. /search (Secure)
    routes["/search"] = {
        200,
        public_sec_headers,
        "{\"query\":\"\",\"matches\":0}"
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

    std::cout << "Custom Blog CMS listening on 127.0.0.1:" << port << std::endl;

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
