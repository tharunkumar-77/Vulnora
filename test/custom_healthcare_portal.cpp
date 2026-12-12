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

    // Intentionally vulnerable healthcare portal simulating legacy EHR endpoints

    // 1. / (Missing CSP, missing X-Frame-Options)
    routes["/"] = {
        200,
        {"X-Content-Type-Options: nosniff"},
        "<h1>Patient Healthcare Portal</h1><a href=\"/patients/search\">Search</a> <a href=\"/patients/records\">Records</a> <a href=\"/prescriptions/active\">Prescriptions</a>"
    };

    // 2. /patients/search (Missing X-Content-Type-Options)
    routes["/patients/search"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY"},
        "{\"patients\":[{\"id\":101,\"name\":\"John Doe\"},{\"id\":102,\"name\":\"Jane Smith\"}]}"
    };

    // 3. /patients/records (Missing HttpOnly on sensitive EHR session -> CWE-1004)
    routes["/patients/records"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: patient_ehr=ehr_sensitive_9918; Path=/; Secure; SameSite=Strict"},
        "{\"patient_id\":101,\"diagnosis\":\"Hypertension\",\"blood_type\":\"O+\"}"
    };

    // 4. /prescriptions/active (Missing Secure flag -> CWE-614)
    routes["/prescriptions/active"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: rx_token=rx_auth_val_2201; Path=/; HttpOnly; SameSite=Strict"},
        "{\"active_medications\":[{\"drug\":\"Lisinopril\",\"dosage\":\"10mg\"}]}"
    };

    // 5. /telehealth/session (Invalid X-Frame-Options: ALLOWALL)
    routes["/telehealth/session"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL"},
        "{\"session_id\":\"th_88192\",\"room\":\"virtual_clinic_4\"}"
    };

    // 6. /vitals/history (Missing CSP)
    routes["/vitals/history"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"vitals\":[{\"date\":\"2026-11-25\",\"heart_rate\":72,\"bp\":\"120/80\"}]}"
    };

    // 7. /lab-results/download (Missing both HttpOnly & Secure -> CWE-1004 & CWE-614)
    routes["/lab-results/download"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: lab_auth=lab_sec_none_771; Path=/; SameSite=Strict"},
        "{\"report\":\"Complete Blood Count (CBC)\",\"status\":\"NORMAL\"}"
    };

    // 8. /billing/invoices (Invalid X-Content-Type-Options)
    routes["/billing/invoices"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: invalid_val", "X-Frame-Options: DENY"},
        "{\"invoices\":[{\"inv_id\":8810,\"amount\":150.00,\"paid\":true}]}"
    };

    // 9. /doctors/schedule (Missing CSP, missing X-Frame-Options)
    routes["/doctors/schedule"] = {
        200,
        {"X-Content-Type-Options: nosniff"},
        "{\"available_slots\":[\"09:00 AM\",\"11:30 AM\",\"02:15 PM\"]}"
    };

    // 10. /appointments/book (Weak SameSite=None on booking token)
    routes["/appointments/book"] = {
        200,
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: appt_cookie=ap_tok_332; Path=/; HttpOnly; Secure; SameSite=None"},
        "{\"booking_status\":\"CONFIRMED\",\"date\":\"2026-12-01\"}"
    };

    // 11. /emergency/contacts (Missing CSP)
    routes["/emergency/contacts"] = {
        200,
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"primary\":\"Mary Doe (Spouse)\",\"phone\":\"555-0199\"}"
    };

    // 12. /api/health (Missing CSP, missing X-Frame-Options)
    routes["/api/health"] = {
        200,
        {"X-Content-Type-Options: nosniff"},
        "{\"ehr_backend\":\"ONLINE\",\"hipaa_vault\":\"ACTIVE\"}"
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

    std::cout << "Custom Healthcare Portal listening on 127.0.0.1:" << port << std::endl;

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
