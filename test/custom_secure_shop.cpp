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

    // 1. / (Secure Home)
    routes["/"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Secure Shop Home</h1><a href=\"/products\">Products</a> <a href=\"/cart\">Cart</a> <a href=\"/login\">Login</a>"
    };
    // 2. /login (Secure Session Cookie)
    routes["/login"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: session_id=sess_sec_9911; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"status\":\"login_form\",\"route\":\"/login\"}"
    };
    // 3. /register (Secure Registration Token)
    routes["/register"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: reg_token=reg_sec_8822; Path=/; HttpOnly; Secure; SameSite=Strict"},
        "{\"status\":\"register_form\",\"route\":\"/register\"}"
    };
    // 4. /logout (Cookie Deletion via Max-Age=0)
    routes["/logout"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: session_id=deleted; Path=/; Max-Age=0"},
        "{\"status\":\"logged_out\",\"route\":\"/logout\"}"
    };
    // 5. /dashboard (Hardened Dashboard)
    routes["/dashboard"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Dashboard</h1><p>User stats</p>"
    };
    // 6. /profile (Hardened Profile Data)
    routes["/profile"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: prof_data=user_alice_meta; Path=/profile; HttpOnly; Secure; SameSite=Strict"},
        "{\"user\":\"alice\",\"email\":\"alice@example.com\"}"
    };
    // 7. /account (Hardened Account Token)
    routes["/account"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: acct_tok=acct_hardened; Path=/account; HttpOnly; Secure; SameSite=Strict"},
        "{\"account_id\":1049,\"tier\":\"gold\"}"
    };
    // 8. /settings (Hardened Settings)
    routes["/settings"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"theme\":\"dark\",\"notifications\":true}"
    };
    // 9. /products (Hardened Products Catalog)
    routes["/products"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Products</h1><a href=\"/products/details\">Details</a>"
    };
    // 10. /products/details (Hardened Details)
    routes["/products/details"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"item\":\"Laptop Pro\",\"price\":1299.99}"
    };
    // 11. /cart (Hardened Cart Token)
    routes["/cart"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: cart_id=cart_item_99; Path=/cart; HttpOnly; Secure; SameSite=Strict"},
        "{\"cart_items\":2,\"total\":150.00}"
    };
    // 12. /checkout (Hardened Checkout)
    routes["/checkout"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: chk_token=checkout_state; Path=/checkout; HttpOnly; Secure; SameSite=Strict"},
        "<h1>Checkout</h1>"
    };
    // 13. /orders (Hardened Orders Session)
    routes["/orders"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: order_auth=ord_sec_99; Path=/orders; HttpOnly; Secure; SameSite=Strict"},
        "{\"orders\":[{\"id\":1},{\"id\":2}]}"
    };
    // 14. /orders/history (Hardened Order History)
    routes["/orders/history"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: hist_tk=hist_sig_88; Path=/orders; HttpOnly; Secure; SameSite=Strict"},
        "{\"history\":[]}"
    };
    // 15. /payment (Hardened Payment Intent)
    routes["/payment"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: pay_intent=pi_sec_ok; Path=/payment; HttpOnly; Secure; SameSite=Strict"},
        "{\"client_secret\":\"pi_123_secret_456\"}"
    };
    // 16. /admin (Hardened Admin Console)
    routes["/admin"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "<h1>Admin Console</h1>"
    };
    // 17. /admin/users (Hardened Admin JWT)
    routes["/admin/users"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: admin_jwt=adm_token_sec; Path=/admin; HttpOnly; Secure; SameSite=Strict"},
        "{\"users\":[\"root\",\"editor\"]}"
    };
    // 18. /admin/settings (Hardened Admin Settings)
    routes["/admin/settings"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"maintenance_mode\":false}"
    };
    // 19. /api/users (Hardened API Users)
    routes["/api/users"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"api_version\":\"1.0\",\"users_count\":120}"
    };
    // 20. /api/products (Hardened API Products)
    routes["/api/products"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"products\":[\"widget-a\",\"widget-b\"]}"
    };
    // 21. /api/orders (Hardened API Orders)
    routes["/api/orders"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: api_ord_tok=ord_secure_tk; Path=/api; HttpOnly; Secure; SameSite=Strict"},
        "{\"orders\":[]}"
    };
    // 22. /api/profile (Hardened API Profile)
    routes["/api/profile"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: api_prof=prof_sec_token; Path=/api; HttpOnly; Secure; SameSite=Strict"},
        "{\"profile_id\":8801}"
    };
    // 23. /health (Hardened Health Check)
    routes["/health"] = {
        200,
        {"Content-Security-Policy: default-src 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"status\":\"UP\",\"checks\":{\"database\":\"UP\"}}"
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

    std::cout << "Custom Secure Shop listening on 127.0.0.1:" << port << std::endl;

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
