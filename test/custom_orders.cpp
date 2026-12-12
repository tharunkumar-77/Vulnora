// Orders service - simple HTTP server. Usage: orders <port>
#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define CLOSE_SOCK closesocket
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
typedef int sock_t;
#define CLOSE_SOCK close
#define INVALID_SOCKET (-1)
#endif

struct Reply {
    int code;
    std::vector<std::string> headers;
    std::string body;
};

static std::string build(const Reply& r) {
    std::ostringstream o;
    o << "HTTP/1.1 " << r.code << (r.code == 200 ? " OK" : " Not Found") << "\r\n";
    for (const auto& h : r.headers) o << h << "\r\n";
    o << "Content-Type: text/html; charset=utf-8\r\n"
      << "Content-Length: " << r.body.size() << "\r\n"
      << "Connection: close\r\n\r\n"
      << r.body;
    return o.str();
}

static Reply route(const std::string& path) {
    if (path == "/") {
        return {200,
                {"Set-Cookie: shop_sid=a81f2c; Path=/; Secure; SameSite=Strict",
                 "Content-Security-Policy: default-src 'self'",
                 "X-Content-Type-Options: nosniff",
                 "X-Frame-Options: DENY"},
                "<h1>Shop</h1><a href=\"/cart\">Cart</a> <a href=\"/checkout\">Checkout</a> "
                "<a href=\"/track\">Track</a> <a href=\"/api/orders\">API</a>"};
    }
    if (path == "/cart") {
        return {200,
                {"Set-Cookie: cart_id=77ab; Path=/; HttpOnly; SameSite=Strict",
                 "Content-Security-Policy: default-src 'self'",
                 "X-Content-Type-Options: nosniff",
                 "X-Frame-Options: SAMEORIGIN"},
                "<h1>Your cart</h1>"};
    }
    if (path == "/checkout") {
        return {200,
                {"Set-Cookie: pay_token=9c1d; Path=/; HttpOnly; Secure; SameSite=Strict",
                 "X-Content-Type-Options: nosniff",
                 "X-Frame-Options: DENY"},
                "<h1>Checkout</h1>"};
    }
    if (path == "/api/orders") {
        return {200,
                {"Content-Security-Policy: default-src 'none'",
                 "X-Content-Type-Options: nosniff",
                 "X-Frame-Options: ALLOWALL"},
                "{\"orders\":[]}"};
    }
    if (path == "/track") {
        return {200,
                {"Set-Cookie: track_ref=55e0; Path=/; httponly; secure; samesite=strict",
                 "Content-Security-Policy: default-src 'self'",
                 "X-Content-Type-Options: nosniff",
                 "X-Frame-Options: DENY"},
                "<h1>Track your order</h1>"};
    }
    return {404,
            {"Content-Security-Policy: default-src 'none'",
             "X-Content-Type-Options: nosniff",
             "X-Frame-Options: DENY"},
            "Not found"};
}

int main(int argc, char** argv) {
    int port = argc > 1 ? std::atoi(argv[1]) : 8080;
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    sock_t srv = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(srv, (sockaddr*)&addr, sizeof(addr)) < 0 || listen(srv, 16) < 0) {
        std::cerr << "bind/listen failed\n";
        return 1;
    }
    while (true) {
        sock_t c = accept(srv, nullptr, nullptr);
        if (c == INVALID_SOCKET) continue;
        std::string req;
        char buf[2048];
        while (req.find("\r\n\r\n") == std::string::npos) {
            int n = recv(c, buf, sizeof(buf), 0);
            if (n <= 0) break;
            req.append(buf, n);
        }
        std::istringstream line(req);
        std::string method, path;
        line >> method >> path;
        size_t q = path.find('?');
        if (q != std::string::npos) path = path.substr(0, q);
        std::string out = build(route(path));
        send(c, out.c_str(), (int)out.size(), 0);
        CLOSE_SOCK(c);
    }
}
