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

struct ResponseData {
    std::vector<std::string> headers;
    std::string body;
    std::string status_line;

    ResponseData() : status_line("HTTP/1.1 200 OK") {}
    ResponseData(const std::vector<std::string>& h, const std::string& b, const std::string& s = "HTTP/1.1 200 OK")
        : headers(h), body(b), status_line(s) {}
};

static std::string build_http_response(const ResponseData& data) {
    std::ostringstream ss;
    ss << (data.status_line.empty() ? "HTTP/1.1 200 OK" : data.status_line) << "\r\n";
    ss << "Content-Length: " << data.body.size() << "\r\n";
    ss << "Connection: close\r\n";
    for (size_t i = 0; i < data.headers.size(); ++i) {
        ss << data.headers[i] << "\r\n";
    }
    ss << "\r\n" << data.body;
    return ss.str();
}

static void init_routes(std::map<std::string, ResponseData>& routes) {
    // TEST-001 [SECURE]: Standard Hardened Cookie
    routes["/"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_001=val_001; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-001\",\"route\":\"/\",\"expected\":\"SECURE\"}"
    };
    // TEST-002 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/002"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_001=vs_001; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-002\",\"route\":\"/mixed/002\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-003 [SECURE]: Standard Hardened Cookie
    routes["/mixed/003"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_002=val_002; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-003\",\"route\":\"/mixed/003\",\"expected\":\"SECURE\"}"
    };
    // TEST-004 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/004"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_002=vs_002; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-004\",\"route\":\"/mixed/004\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-005 [SECURE]: Standard Hardened Cookie
    routes["/mixed/005"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_003=val_003; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-005\",\"route\":\"/mixed/005\",\"expected\":\"SECURE\"}"
    };
    // TEST-006 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/006"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_003=vs_003; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-006\",\"route\":\"/mixed/006\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-007 [SECURE]: Standard Hardened Cookie
    routes["/mixed/007"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_004=val_004; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-007\",\"route\":\"/mixed/007\",\"expected\":\"SECURE\"}"
    };
    // TEST-008 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/008"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_004=vs_004; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-008\",\"route\":\"/mixed/008\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-009 [SECURE]: Standard Hardened Cookie
    routes["/mixed/009"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_005=val_005; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-009\",\"route\":\"/mixed/009\",\"expected\":\"SECURE\"}"
    };
    // TEST-010 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/010"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_005=vs_005; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-010\",\"route\":\"/mixed/010\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-011 [SECURE]: Standard Hardened Cookie
    routes["/mixed/011"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_006=val_006; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-011\",\"route\":\"/mixed/011\",\"expected\":\"SECURE\"}"
    };
    // TEST-012 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/012"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_006=vs_006; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-012\",\"route\":\"/mixed/012\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-013 [SECURE]: Standard Hardened Cookie
    routes["/mixed/013"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_007=val_007; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-013\",\"route\":\"/mixed/013\",\"expected\":\"SECURE\"}"
    };
    // TEST-014 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/014"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_007=vs_007; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-014\",\"route\":\"/mixed/014\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-015 [SECURE]: Standard Hardened Cookie
    routes["/mixed/015"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_008=val_008; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-015\",\"route\":\"/mixed/015\",\"expected\":\"SECURE\"}"
    };
    // TEST-016 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/016"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_008=vs_008; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-016\",\"route\":\"/mixed/016\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-017 [SECURE]: Standard Hardened Cookie
    routes["/mixed/017"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_009=val_009; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-017\",\"route\":\"/mixed/017\",\"expected\":\"SECURE\"}"
    };
    // TEST-018 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/018"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_009=vs_009; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-018\",\"route\":\"/mixed/018\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-019 [SECURE]: Standard Hardened Cookie
    routes["/mixed/019"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_010=val_010; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-019\",\"route\":\"/mixed/019\",\"expected\":\"SECURE\"}"
    };
    // TEST-020 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/020"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_010=vs_010; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-020\",\"route\":\"/mixed/020\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-021 [SECURE]: Standard Hardened Cookie
    routes["/mixed/021"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_011=val_011; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-021\",\"route\":\"/mixed/021\",\"expected\":\"SECURE\"}"
    };
    // TEST-022 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/022"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_011=vs_011; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-022\",\"route\":\"/mixed/022\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-023 [SECURE]: Standard Hardened Cookie
    routes["/mixed/023"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_012=val_012; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-023\",\"route\":\"/mixed/023\",\"expected\":\"SECURE\"}"
    };
    // TEST-024 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/024"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_012=vs_012; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-024\",\"route\":\"/mixed/024\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-025 [SECURE]: Standard Hardened Cookie
    routes["/mixed/025"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_013=val_013; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-025\",\"route\":\"/mixed/025\",\"expected\":\"SECURE\"}"
    };
    // TEST-026 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/026"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_013=vs_013; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-026\",\"route\":\"/mixed/026\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-027 [SECURE]: Standard Hardened Cookie
    routes["/mixed/027"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_014=val_014; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-027\",\"route\":\"/mixed/027\",\"expected\":\"SECURE\"}"
    };
    // TEST-028 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/028"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_014=vs_014; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-028\",\"route\":\"/mixed/028\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-029 [SECURE]: Standard Hardened Cookie
    routes["/mixed/029"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_015=val_015; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-029\",\"route\":\"/mixed/029\",\"expected\":\"SECURE\"}"
    };
    // TEST-030 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/030"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_015=vs_015; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-030\",\"route\":\"/mixed/030\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-031 [SECURE]: Standard Hardened Cookie
    routes["/mixed/031"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_016=val_016; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-031\",\"route\":\"/mixed/031\",\"expected\":\"SECURE\"}"
    };
    // TEST-032 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/032"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_016=vs_016; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-032\",\"route\":\"/mixed/032\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-033 [SECURE]: Standard Hardened Cookie
    routes["/mixed/033"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_017=val_017; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-033\",\"route\":\"/mixed/033\",\"expected\":\"SECURE\"}"
    };
    // TEST-034 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/034"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_017=vs_017; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-034\",\"route\":\"/mixed/034\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-035 [SECURE]: Standard Hardened Cookie
    routes["/mixed/035"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_018=val_018; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-035\",\"route\":\"/mixed/035\",\"expected\":\"SECURE\"}"
    };
    // TEST-036 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/036"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_018=vs_018; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-036\",\"route\":\"/mixed/036\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-037 [SECURE]: Standard Hardened Cookie
    routes["/mixed/037"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_019=val_019; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-037\",\"route\":\"/mixed/037\",\"expected\":\"SECURE\"}"
    };
    // TEST-038 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/038"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_019=vs_019; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-038\",\"route\":\"/mixed/038\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-039 [SECURE]: Standard Hardened Cookie
    routes["/mixed/039"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_020=val_020; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-039\",\"route\":\"/mixed/039\",\"expected\":\"SECURE\"}"
    };
    // TEST-040 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/040"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_020=vs_020; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-040\",\"route\":\"/mixed/040\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-041 [SECURE]: Standard Hardened Cookie
    routes["/mixed/041"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_021=val_021; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-041\",\"route\":\"/mixed/041\",\"expected\":\"SECURE\"}"
    };
    // TEST-042 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/042"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_021=vs_021; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-042\",\"route\":\"/mixed/042\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-043 [SECURE]: Standard Hardened Cookie
    routes["/mixed/043"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_022=val_022; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-043\",\"route\":\"/mixed/043\",\"expected\":\"SECURE\"}"
    };
    // TEST-044 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/044"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_022=vs_022; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-044\",\"route\":\"/mixed/044\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-045 [SECURE]: Standard Hardened Cookie
    routes["/mixed/045"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_023=val_023; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-045\",\"route\":\"/mixed/045\",\"expected\":\"SECURE\"}"
    };
    // TEST-046 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/046"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_023=vs_023; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-046\",\"route\":\"/mixed/046\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-047 [SECURE]: Standard Hardened Cookie
    routes["/mixed/047"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_024=val_024; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-047\",\"route\":\"/mixed/047\",\"expected\":\"SECURE\"}"
    };
    // TEST-048 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/048"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_024=vs_024; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-048\",\"route\":\"/mixed/048\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-049 [SECURE]: Standard Hardened Cookie
    routes["/mixed/049"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_tok_025=val_025; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-049\",\"route\":\"/mixed/049\",\"expected\":\"SECURE\"}"
    };
    // TEST-050 [VULNERABLE]: Missing HttpOnly (CWE-1004)
    routes["/mixed/050"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_sess_025=vs_025; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-050\",\"route\":\"/mixed/050\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-051 [SECURE]: Attribute Order Permutation
    routes["/mixed/051"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_026=val_026; SameSite=Strict; Secure; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-051\",\"route\":\"/mixed/051\",\"expected\":\"SECURE\"}"
    };
    // TEST-052 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/052"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_026=vc_026; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-052\",\"route\":\"/mixed/052\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-053 [SECURE]: Attribute Order Permutation
    routes["/mixed/053"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_027=val_027; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-053\",\"route\":\"/mixed/053\",\"expected\":\"SECURE\"}"
    };
    // TEST-054 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/054"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_027=vc_027; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-054\",\"route\":\"/mixed/054\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-055 [SECURE]: Attribute Order Permutation
    routes["/mixed/055"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_028=val_028; Path=/; HttpOnly; SameSite=Strict; Secure"},
        "{\"test_id\":\"TEST-055\",\"route\":\"/mixed/055\",\"expected\":\"SECURE\"}"
    };
    // TEST-056 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/056"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_028=vc_028; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-056\",\"route\":\"/mixed/056\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-057 [SECURE]: Attribute Order Permutation
    routes["/mixed/057"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_029=val_029; HttpOnly; SameSite=Strict; Secure; Path=/"},
        "{\"test_id\":\"TEST-057\",\"route\":\"/mixed/057\",\"expected\":\"SECURE\"}"
    };
    // TEST-058 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/058"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_029=vc_029; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-058\",\"route\":\"/mixed/058\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-059 [SECURE]: Attribute Order Permutation
    routes["/mixed/059"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_030=val_030; SameSite=Strict; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-059\",\"route\":\"/mixed/059\",\"expected\":\"SECURE\"}"
    };
    // TEST-060 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/060"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_030=vc_030; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-060\",\"route\":\"/mixed/060\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-061 [SECURE]: Attribute Order Permutation
    routes["/mixed/061"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_031=val_031; SameSite=Strict; Secure; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-061\",\"route\":\"/mixed/061\",\"expected\":\"SECURE\"}"
    };
    // TEST-062 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/062"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_031=vc_031; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-062\",\"route\":\"/mixed/062\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-063 [SECURE]: Attribute Order Permutation
    routes["/mixed/063"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_032=val_032; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-063\",\"route\":\"/mixed/063\",\"expected\":\"SECURE\"}"
    };
    // TEST-064 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/064"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_032=vc_032; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-064\",\"route\":\"/mixed/064\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-065 [SECURE]: Attribute Order Permutation
    routes["/mixed/065"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_033=val_033; Path=/; HttpOnly; SameSite=Strict; Secure"},
        "{\"test_id\":\"TEST-065\",\"route\":\"/mixed/065\",\"expected\":\"SECURE\"}"
    };
    // TEST-066 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/066"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_033=vc_033; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-066\",\"route\":\"/mixed/066\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-067 [SECURE]: Attribute Order Permutation
    routes["/mixed/067"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_034=val_034; HttpOnly; SameSite=Strict; Secure; Path=/"},
        "{\"test_id\":\"TEST-067\",\"route\":\"/mixed/067\",\"expected\":\"SECURE\"}"
    };
    // TEST-068 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/068"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_034=vc_034; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-068\",\"route\":\"/mixed/068\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-069 [SECURE]: Attribute Order Permutation
    routes["/mixed/069"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_035=val_035; SameSite=Strict; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-069\",\"route\":\"/mixed/069\",\"expected\":\"SECURE\"}"
    };
    // TEST-070 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/070"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_035=vc_035; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-070\",\"route\":\"/mixed/070\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-071 [SECURE]: Attribute Order Permutation
    routes["/mixed/071"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_036=val_036; SameSite=Strict; Secure; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-071\",\"route\":\"/mixed/071\",\"expected\":\"SECURE\"}"
    };
    // TEST-072 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/072"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_036=vc_036; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-072\",\"route\":\"/mixed/072\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-073 [SECURE]: Attribute Order Permutation
    routes["/mixed/073"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_037=val_037; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-073\",\"route\":\"/mixed/073\",\"expected\":\"SECURE\"}"
    };
    // TEST-074 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/074"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_037=vc_037; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-074\",\"route\":\"/mixed/074\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-075 [SECURE]: Attribute Order Permutation
    routes["/mixed/075"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_038=val_038; Path=/; HttpOnly; SameSite=Strict; Secure"},
        "{\"test_id\":\"TEST-075\",\"route\":\"/mixed/075\",\"expected\":\"SECURE\"}"
    };
    // TEST-076 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/076"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_038=vc_038; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-076\",\"route\":\"/mixed/076\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-077 [SECURE]: Attribute Order Permutation
    routes["/mixed/077"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_039=val_039; HttpOnly; SameSite=Strict; Secure; Path=/"},
        "{\"test_id\":\"TEST-077\",\"route\":\"/mixed/077\",\"expected\":\"SECURE\"}"
    };
    // TEST-078 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/078"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_039=vc_039; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-078\",\"route\":\"/mixed/078\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-079 [SECURE]: Attribute Order Permutation
    routes["/mixed/079"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_040=val_040; SameSite=Strict; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-079\",\"route\":\"/mixed/079\",\"expected\":\"SECURE\"}"
    };
    // TEST-080 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/080"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_040=vc_040; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-080\",\"route\":\"/mixed/080\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-081 [SECURE]: Attribute Order Permutation
    routes["/mixed/081"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_041=val_041; SameSite=Strict; Secure; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-081\",\"route\":\"/mixed/081\",\"expected\":\"SECURE\"}"
    };
    // TEST-082 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/082"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_041=vc_041; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-082\",\"route\":\"/mixed/082\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-083 [SECURE]: Attribute Order Permutation
    routes["/mixed/083"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_042=val_042; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-083\",\"route\":\"/mixed/083\",\"expected\":\"SECURE\"}"
    };
    // TEST-084 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/084"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_042=vc_042; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-084\",\"route\":\"/mixed/084\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-085 [SECURE]: Attribute Order Permutation
    routes["/mixed/085"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_043=val_043; Path=/; HttpOnly; SameSite=Strict; Secure"},
        "{\"test_id\":\"TEST-085\",\"route\":\"/mixed/085\",\"expected\":\"SECURE\"}"
    };
    // TEST-086 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/086"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_043=vc_043; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-086\",\"route\":\"/mixed/086\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-087 [SECURE]: Attribute Order Permutation
    routes["/mixed/087"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_044=val_044; HttpOnly; SameSite=Strict; Secure; Path=/"},
        "{\"test_id\":\"TEST-087\",\"route\":\"/mixed/087\",\"expected\":\"SECURE\"}"
    };
    // TEST-088 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/088"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_044=vc_044; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-088\",\"route\":\"/mixed/088\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-089 [SECURE]: Attribute Order Permutation
    routes["/mixed/089"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_045=val_045; SameSite=Strict; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-089\",\"route\":\"/mixed/089\",\"expected\":\"SECURE\"}"
    };
    // TEST-090 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/090"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_045=vc_045; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-090\",\"route\":\"/mixed/090\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-091 [SECURE]: Attribute Order Permutation
    routes["/mixed/091"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_046=val_046; SameSite=Strict; Secure; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-091\",\"route\":\"/mixed/091\",\"expected\":\"SECURE\"}"
    };
    // TEST-092 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/092"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_046=vc_046; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-092\",\"route\":\"/mixed/092\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-093 [SECURE]: Attribute Order Permutation
    routes["/mixed/093"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_047=val_047; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-093\",\"route\":\"/mixed/093\",\"expected\":\"SECURE\"}"
    };
    // TEST-094 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/094"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_047=vc_047; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-094\",\"route\":\"/mixed/094\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-095 [SECURE]: Attribute Order Permutation
    routes["/mixed/095"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_048=val_048; Path=/; HttpOnly; SameSite=Strict; Secure"},
        "{\"test_id\":\"TEST-095\",\"route\":\"/mixed/095\",\"expected\":\"SECURE\"}"
    };
    // TEST-096 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/096"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_048=vc_048; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-096\",\"route\":\"/mixed/096\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-097 [SECURE]: Attribute Order Permutation
    routes["/mixed/097"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_049=val_049; HttpOnly; SameSite=Strict; Secure; Path=/"},
        "{\"test_id\":\"TEST-097\",\"route\":\"/mixed/097\",\"expected\":\"SECURE\"}"
    };
    // TEST-098 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/098"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_049=vc_049; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-098\",\"route\":\"/mixed/098\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-099 [SECURE]: Attribute Order Permutation
    routes["/mixed/099"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_ord_050=val_050; SameSite=Strict; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-099\",\"route\":\"/mixed/099\",\"expected\":\"SECURE\"}"
    };
    // TEST-100 [VULNERABLE]: Missing Secure (CWE-614)
    routes["/mixed/100"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_cred_050=vc_050; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-100\",\"route\":\"/mixed/100\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-101 [SECURE]: Casing Variation Hardened
    routes["/mixed/101"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_051=val_051; httponly; secure; samesite=strict; path=/"},
        "{\"test_id\":\"TEST-101\",\"route\":\"/mixed/101\",\"expected\":\"SECURE\"}"
    };
    // TEST-102 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/102"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_051=vr_051; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-102\",\"route\":\"/mixed/102\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-103 [SECURE]: Casing Variation Hardened
    routes["/mixed/103"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_052=val_052; HTTPONLY; SECURE; SAMESITE=STRICT; Path=/"},
        "{\"test_id\":\"TEST-103\",\"route\":\"/mixed/103\",\"expected\":\"SECURE\"}"
    };
    // TEST-104 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/104"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_052=vr_052; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-104\",\"route\":\"/mixed/104\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-105 [SECURE]: Casing Variation Hardened
    routes["/mixed/105"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_053=val_053; HttpOnly; SECURE; samesite=Strict; Path=/"},
        "{\"test_id\":\"TEST-105\",\"route\":\"/mixed/105\",\"expected\":\"SECURE\"}"
    };
    // TEST-106 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/106"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_053=vr_053; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-106\",\"route\":\"/mixed/106\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-107 [SECURE]: Casing Variation Hardened
    routes["/mixed/107"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_054=val_054; sAmEsItE=sTrIcT; hTtPoNlY; sEcUrE; Path=/"},
        "{\"test_id\":\"TEST-107\",\"route\":\"/mixed/107\",\"expected\":\"SECURE\"}"
    };
    // TEST-108 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/108"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_054=vr_054; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-108\",\"route\":\"/mixed/108\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-109 [SECURE]: Casing Variation Hardened
    routes["/mixed/109"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_055=val_055; HTTPONLY; secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-109\",\"route\":\"/mixed/109\",\"expected\":\"SECURE\"}"
    };
    // TEST-110 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/110"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_055=vr_055; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-110\",\"route\":\"/mixed/110\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-111 [SECURE]: Casing Variation Hardened
    routes["/mixed/111"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_056=val_056; httponly; secure; samesite=strict; path=/"},
        "{\"test_id\":\"TEST-111\",\"route\":\"/mixed/111\",\"expected\":\"SECURE\"}"
    };
    // TEST-112 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/112"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_056=vr_056; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-112\",\"route\":\"/mixed/112\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-113 [SECURE]: Casing Variation Hardened
    routes["/mixed/113"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_057=val_057; HTTPONLY; SECURE; SAMESITE=STRICT; Path=/"},
        "{\"test_id\":\"TEST-113\",\"route\":\"/mixed/113\",\"expected\":\"SECURE\"}"
    };
    // TEST-114 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/114"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_057=vr_057; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-114\",\"route\":\"/mixed/114\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-115 [SECURE]: Casing Variation Hardened
    routes["/mixed/115"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_058=val_058; HttpOnly; SECURE; samesite=Strict; Path=/"},
        "{\"test_id\":\"TEST-115\",\"route\":\"/mixed/115\",\"expected\":\"SECURE\"}"
    };
    // TEST-116 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/116"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_058=vr_058; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-116\",\"route\":\"/mixed/116\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-117 [SECURE]: Casing Variation Hardened
    routes["/mixed/117"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_059=val_059; sAmEsItE=sTrIcT; hTtPoNlY; sEcUrE; Path=/"},
        "{\"test_id\":\"TEST-117\",\"route\":\"/mixed/117\",\"expected\":\"SECURE\"}"
    };
    // TEST-118 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/118"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_059=vr_059; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-118\",\"route\":\"/mixed/118\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-119 [SECURE]: Casing Variation Hardened
    routes["/mixed/119"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_060=val_060; HTTPONLY; secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-119\",\"route\":\"/mixed/119\",\"expected\":\"SECURE\"}"
    };
    // TEST-120 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/120"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_060=vr_060; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-120\",\"route\":\"/mixed/120\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-121 [SECURE]: Casing Variation Hardened
    routes["/mixed/121"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_061=val_061; httponly; secure; samesite=strict; path=/"},
        "{\"test_id\":\"TEST-121\",\"route\":\"/mixed/121\",\"expected\":\"SECURE\"}"
    };
    // TEST-122 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/122"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_061=vr_061; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-122\",\"route\":\"/mixed/122\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-123 [SECURE]: Casing Variation Hardened
    routes["/mixed/123"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_062=val_062; HTTPONLY; SECURE; SAMESITE=STRICT; Path=/"},
        "{\"test_id\":\"TEST-123\",\"route\":\"/mixed/123\",\"expected\":\"SECURE\"}"
    };
    // TEST-124 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/124"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_062=vr_062; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-124\",\"route\":\"/mixed/124\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-125 [SECURE]: Casing Variation Hardened
    routes["/mixed/125"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_063=val_063; HttpOnly; SECURE; samesite=Strict; Path=/"},
        "{\"test_id\":\"TEST-125\",\"route\":\"/mixed/125\",\"expected\":\"SECURE\"}"
    };
    // TEST-126 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/126"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_063=vr_063; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-126\",\"route\":\"/mixed/126\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-127 [SECURE]: Casing Variation Hardened
    routes["/mixed/127"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_064=val_064; sAmEsItE=sTrIcT; hTtPoNlY; sEcUrE; Path=/"},
        "{\"test_id\":\"TEST-127\",\"route\":\"/mixed/127\",\"expected\":\"SECURE\"}"
    };
    // TEST-128 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/128"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_064=vr_064; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-128\",\"route\":\"/mixed/128\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-129 [SECURE]: Casing Variation Hardened
    routes["/mixed/129"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_065=val_065; HTTPONLY; secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-129\",\"route\":\"/mixed/129\",\"expected\":\"SECURE\"}"
    };
    // TEST-130 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/130"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_065=vr_065; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-130\",\"route\":\"/mixed/130\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-131 [SECURE]: Casing Variation Hardened
    routes["/mixed/131"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_066=val_066; httponly; secure; samesite=strict; path=/"},
        "{\"test_id\":\"TEST-131\",\"route\":\"/mixed/131\",\"expected\":\"SECURE\"}"
    };
    // TEST-132 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/132"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_066=vr_066; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-132\",\"route\":\"/mixed/132\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-133 [SECURE]: Casing Variation Hardened
    routes["/mixed/133"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_067=val_067; HTTPONLY; SECURE; SAMESITE=STRICT; Path=/"},
        "{\"test_id\":\"TEST-133\",\"route\":\"/mixed/133\",\"expected\":\"SECURE\"}"
    };
    // TEST-134 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/134"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_067=vr_067; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-134\",\"route\":\"/mixed/134\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-135 [SECURE]: Casing Variation Hardened
    routes["/mixed/135"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_068=val_068; HttpOnly; SECURE; samesite=Strict; Path=/"},
        "{\"test_id\":\"TEST-135\",\"route\":\"/mixed/135\",\"expected\":\"SECURE\"}"
    };
    // TEST-136 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/136"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_068=vr_068; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-136\",\"route\":\"/mixed/136\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-137 [SECURE]: Casing Variation Hardened
    routes["/mixed/137"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_069=val_069; sAmEsItE=sTrIcT; hTtPoNlY; sEcUrE; Path=/"},
        "{\"test_id\":\"TEST-137\",\"route\":\"/mixed/137\",\"expected\":\"SECURE\"}"
    };
    // TEST-138 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/138"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_069=vr_069; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-138\",\"route\":\"/mixed/138\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-139 [SECURE]: Casing Variation Hardened
    routes["/mixed/139"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_070=val_070; HTTPONLY; secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-139\",\"route\":\"/mixed/139\",\"expected\":\"SECURE\"}"
    };
    // TEST-140 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/140"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_070=vr_070; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-140\",\"route\":\"/mixed/140\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-141 [SECURE]: Casing Variation Hardened
    routes["/mixed/141"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_071=val_071; httponly; secure; samesite=strict; path=/"},
        "{\"test_id\":\"TEST-141\",\"route\":\"/mixed/141\",\"expected\":\"SECURE\"}"
    };
    // TEST-142 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/142"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_071=vr_071; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-142\",\"route\":\"/mixed/142\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-143 [SECURE]: Casing Variation Hardened
    routes["/mixed/143"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_072=val_072; HTTPONLY; SECURE; SAMESITE=STRICT; Path=/"},
        "{\"test_id\":\"TEST-143\",\"route\":\"/mixed/143\",\"expected\":\"SECURE\"}"
    };
    // TEST-144 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/144"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_072=vr_072; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-144\",\"route\":\"/mixed/144\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-145 [SECURE]: Casing Variation Hardened
    routes["/mixed/145"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_073=val_073; HttpOnly; SECURE; samesite=Strict; Path=/"},
        "{\"test_id\":\"TEST-145\",\"route\":\"/mixed/145\",\"expected\":\"SECURE\"}"
    };
    // TEST-146 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/146"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_073=vr_073; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-146\",\"route\":\"/mixed/146\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-147 [SECURE]: Casing Variation Hardened
    routes["/mixed/147"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_074=val_074; sAmEsItE=sTrIcT; hTtPoNlY; sEcUrE; Path=/"},
        "{\"test_id\":\"TEST-147\",\"route\":\"/mixed/147\",\"expected\":\"SECURE\"}"
    };
    // TEST-148 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/148"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_074=vr_074; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-148\",\"route\":\"/mixed/148\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-149 [SECURE]: Casing Variation Hardened
    routes["/mixed/149"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_case_075=val_075; HTTPONLY; secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-149\",\"route\":\"/mixed/149\",\"expected\":\"SECURE\"}"
    };
    // TEST-150 [VULNERABLE]: Missing Both HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/mixed/150"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_raw_075=vr_075; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-150\",\"route\":\"/mixed/150\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-151 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/151"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_076=deleted; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-151\",\"route\":\"/mixed/151\",\"expected\":\"SECURE\"}"
    };
    // TEST-152 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/152"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_076=vns_076; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-152\",\"route\":\"/mixed/152\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-153 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/153"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_077=deleted; Max-Age=-1; Path=/"},
        "{\"test_id\":\"TEST-153\",\"route\":\"/mixed/153\",\"expected\":\"SECURE\"}"
    };
    // TEST-154 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/154"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_077=vns_077; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-154\",\"route\":\"/mixed/154\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-155 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/155"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_078=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-155\",\"route\":\"/mixed/155\",\"expected\":\"SECURE\"}"
    };
    // TEST-156 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/156"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_078=vns_078; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-156\",\"route\":\"/mixed/156\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-157 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/157"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_079=deleted; Expires=Wed, 31 Dec 1969 23:59:59 GMT; Path=/"},
        "{\"test_id\":\"TEST-157\",\"route\":\"/mixed/157\",\"expected\":\"SECURE\"}"
    };
    // TEST-158 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/158"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_079=vns_079; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-158\",\"route\":\"/mixed/158\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-159 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/159"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_080=deleted; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-159\",\"route\":\"/mixed/159\",\"expected\":\"SECURE\"}"
    };
    // TEST-160 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/160"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_080=vns_080; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-160\",\"route\":\"/mixed/160\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-161 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/161"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_081=deleted; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-161\",\"route\":\"/mixed/161\",\"expected\":\"SECURE\"}"
    };
    // TEST-162 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/162"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_081=vns_081; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-162\",\"route\":\"/mixed/162\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-163 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/163"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_082=deleted; Max-Age=-1; Path=/"},
        "{\"test_id\":\"TEST-163\",\"route\":\"/mixed/163\",\"expected\":\"SECURE\"}"
    };
    // TEST-164 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/164"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_082=vns_082; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-164\",\"route\":\"/mixed/164\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-165 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/165"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_083=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-165\",\"route\":\"/mixed/165\",\"expected\":\"SECURE\"}"
    };
    // TEST-166 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/166"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_083=vns_083; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-166\",\"route\":\"/mixed/166\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-167 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/167"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_084=deleted; Expires=Wed, 31 Dec 1969 23:59:59 GMT; Path=/"},
        "{\"test_id\":\"TEST-167\",\"route\":\"/mixed/167\",\"expected\":\"SECURE\"}"
    };
    // TEST-168 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/168"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_084=vns_084; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-168\",\"route\":\"/mixed/168\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-169 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/169"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_085=deleted; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-169\",\"route\":\"/mixed/169\",\"expected\":\"SECURE\"}"
    };
    // TEST-170 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/170"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_085=vns_085; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-170\",\"route\":\"/mixed/170\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-171 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/171"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_086=deleted; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-171\",\"route\":\"/mixed/171\",\"expected\":\"SECURE\"}"
    };
    // TEST-172 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/172"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_086=vns_086; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-172\",\"route\":\"/mixed/172\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-173 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/173"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_087=deleted; Max-Age=-1; Path=/"},
        "{\"test_id\":\"TEST-173\",\"route\":\"/mixed/173\",\"expected\":\"SECURE\"}"
    };
    // TEST-174 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/174"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_087=vns_087; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-174\",\"route\":\"/mixed/174\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-175 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/175"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_088=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-175\",\"route\":\"/mixed/175\",\"expected\":\"SECURE\"}"
    };
    // TEST-176 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/176"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_088=vns_088; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-176\",\"route\":\"/mixed/176\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-177 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/177"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_089=deleted; Expires=Wed, 31 Dec 1969 23:59:59 GMT; Path=/"},
        "{\"test_id\":\"TEST-177\",\"route\":\"/mixed/177\",\"expected\":\"SECURE\"}"
    };
    // TEST-178 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/178"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_089=vns_089; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-178\",\"route\":\"/mixed/178\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-179 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/179"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_090=deleted; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-179\",\"route\":\"/mixed/179\",\"expected\":\"SECURE\"}"
    };
    // TEST-180 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/180"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_090=vns_090; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-180\",\"route\":\"/mixed/180\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-181 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/181"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_091=deleted; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-181\",\"route\":\"/mixed/181\",\"expected\":\"SECURE\"}"
    };
    // TEST-182 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/182"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_091=vns_091; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-182\",\"route\":\"/mixed/182\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-183 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/183"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_092=deleted; Max-Age=-1; Path=/"},
        "{\"test_id\":\"TEST-183\",\"route\":\"/mixed/183\",\"expected\":\"SECURE\"}"
    };
    // TEST-184 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/184"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_092=vns_092; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-184\",\"route\":\"/mixed/184\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-185 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/185"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_093=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-185\",\"route\":\"/mixed/185\",\"expected\":\"SECURE\"}"
    };
    // TEST-186 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/186"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_093=vns_093; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-186\",\"route\":\"/mixed/186\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-187 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/187"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_094=deleted; Expires=Wed, 31 Dec 1969 23:59:59 GMT; Path=/"},
        "{\"test_id\":\"TEST-187\",\"route\":\"/mixed/187\",\"expected\":\"SECURE\"}"
    };
    // TEST-188 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/188"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_094=vns_094; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-188\",\"route\":\"/mixed/188\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-189 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/189"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_095=deleted; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-189\",\"route\":\"/mixed/189\",\"expected\":\"SECURE\"}"
    };
    // TEST-190 [VULNERABLE]: Missing SameSite Attribute
    routes["/mixed/190"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nosame_095=vns_095; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-190\",\"route\":\"/mixed/190\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-191 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/191"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_096=deleted; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-191\",\"route\":\"/mixed/191\",\"expected\":\"SECURE\"}"
    };
    // TEST-192 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/192"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_096=vlx_096; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-192\",\"route\":\"/mixed/192\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-193 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/193"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_097=deleted; Max-Age=-1; Path=/"},
        "{\"test_id\":\"TEST-193\",\"route\":\"/mixed/193\",\"expected\":\"SECURE\"}"
    };
    // TEST-194 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/194"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_097=vlx_097; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-194\",\"route\":\"/mixed/194\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-195 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/195"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_098=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-195\",\"route\":\"/mixed/195\",\"expected\":\"SECURE\"}"
    };
    // TEST-196 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/196"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_098=vlx_098; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-196\",\"route\":\"/mixed/196\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-197 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/197"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_099=deleted; Expires=Wed, 31 Dec 1969 23:59:59 GMT; Path=/"},
        "{\"test_id\":\"TEST-197\",\"route\":\"/mixed/197\",\"expected\":\"SECURE\"}"
    };
    // TEST-198 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/198"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_099=vlx_099; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-198\",\"route\":\"/mixed/198\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-199 [SECURE]: Cookie Deletion / Invalidation
    routes["/mixed/199"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: old_sess_100=deleted; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"},
        "{\"test_id\":\"TEST-199\",\"route\":\"/mixed/199\",\"expected\":\"SECURE\"}"
    };
    // TEST-200 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/200"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_100=vlx_100; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-200\",\"route\":\"/mixed/200\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-201 [SECURE]: CSP Directive Variation
    routes["/mixed/201"] = {
        {"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_101=val_101; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-201\",\"route\":\"/mixed/201\",\"expected\":\"SECURE\"}"
    };
    // TEST-202 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/202"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_101=vlx_101; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-202\",\"route\":\"/mixed/202\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-203 [SECURE]: CSP Directive Variation
    routes["/mixed/203"] = {
        {"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_102=val_102; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-203\",\"route\":\"/mixed/203\",\"expected\":\"SECURE\"}"
    };
    // TEST-204 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/204"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_102=vlx_102; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-204\",\"route\":\"/mixed/204\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-205 [SECURE]: CSP Directive Variation
    routes["/mixed/205"] = {
        {"Content-Security-Policy: default-src 'self'; img-src https: data:; style-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_103=val_103; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-205\",\"route\":\"/mixed/205\",\"expected\":\"SECURE\"}"
    };
    // TEST-206 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/206"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_103=vlx_103; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-206\",\"route\":\"/mixed/206\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-207 [SECURE]: CSP Directive Variation
    routes["/mixed/207"] = {
        {"Content-Security-Policy: default-src 'none'; form-action 'self'; base-uri 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_104=val_104; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-207\",\"route\":\"/mixed/207\",\"expected\":\"SECURE\"}"
    };
    // TEST-208 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/208"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_104=vlx_104; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-208\",\"route\":\"/mixed/208\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-209 [SECURE]: CSP Directive Variation
    routes["/mixed/209"] = {
        {"Content-Security-Policy: default-src 'self'; object-src 'none'; media-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_105=val_105; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-209\",\"route\":\"/mixed/209\",\"expected\":\"SECURE\"}"
    };
    // TEST-210 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/210"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_105=vlx_105; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-210\",\"route\":\"/mixed/210\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-211 [SECURE]: CSP Directive Variation
    routes["/mixed/211"] = {
        {"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_106=val_106; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-211\",\"route\":\"/mixed/211\",\"expected\":\"SECURE\"}"
    };
    // TEST-212 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/212"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_106=vlx_106; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-212\",\"route\":\"/mixed/212\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-213 [SECURE]: CSP Directive Variation
    routes["/mixed/213"] = {
        {"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_107=val_107; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-213\",\"route\":\"/mixed/213\",\"expected\":\"SECURE\"}"
    };
    // TEST-214 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/214"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_107=vlx_107; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-214\",\"route\":\"/mixed/214\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-215 [SECURE]: CSP Directive Variation
    routes["/mixed/215"] = {
        {"Content-Security-Policy: default-src 'self'; img-src https: data:; style-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_108=val_108; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-215\",\"route\":\"/mixed/215\",\"expected\":\"SECURE\"}"
    };
    // TEST-216 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/216"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_108=vlx_108; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-216\",\"route\":\"/mixed/216\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-217 [SECURE]: CSP Directive Variation
    routes["/mixed/217"] = {
        {"Content-Security-Policy: default-src 'none'; form-action 'self'; base-uri 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_109=val_109; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-217\",\"route\":\"/mixed/217\",\"expected\":\"SECURE\"}"
    };
    // TEST-218 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/218"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_109=vlx_109; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-218\",\"route\":\"/mixed/218\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-219 [SECURE]: CSP Directive Variation
    routes["/mixed/219"] = {
        {"Content-Security-Policy: default-src 'self'; object-src 'none'; media-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_110=val_110; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-219\",\"route\":\"/mixed/219\",\"expected\":\"SECURE\"}"
    };
    // TEST-220 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/220"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_110=vlx_110; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-220\",\"route\":\"/mixed/220\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-221 [SECURE]: CSP Directive Variation
    routes["/mixed/221"] = {
        {"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_111=val_111; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-221\",\"route\":\"/mixed/221\",\"expected\":\"SECURE\"}"
    };
    // TEST-222 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/222"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_111=vlx_111; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-222\",\"route\":\"/mixed/222\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-223 [SECURE]: CSP Directive Variation
    routes["/mixed/223"] = {
        {"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_112=val_112; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-223\",\"route\":\"/mixed/223\",\"expected\":\"SECURE\"}"
    };
    // TEST-224 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/224"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_112=vlx_112; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-224\",\"route\":\"/mixed/224\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-225 [SECURE]: CSP Directive Variation
    routes["/mixed/225"] = {
        {"Content-Security-Policy: default-src 'self'; img-src https: data:; style-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_113=val_113; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-225\",\"route\":\"/mixed/225\",\"expected\":\"SECURE\"}"
    };
    // TEST-226 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/226"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_113=vlx_113; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-226\",\"route\":\"/mixed/226\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-227 [SECURE]: CSP Directive Variation
    routes["/mixed/227"] = {
        {"Content-Security-Policy: default-src 'none'; form-action 'self'; base-uri 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_114=val_114; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-227\",\"route\":\"/mixed/227\",\"expected\":\"SECURE\"}"
    };
    // TEST-228 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/228"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_114=vlx_114; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-228\",\"route\":\"/mixed/228\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-229 [SECURE]: CSP Directive Variation
    routes["/mixed/229"] = {
        {"Content-Security-Policy: default-src 'self'; object-src 'none'; media-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_115=val_115; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-229\",\"route\":\"/mixed/229\",\"expected\":\"SECURE\"}"
    };
    // TEST-230 [VULNERABLE]: Weak SameSite=Lax
    routes["/mixed/230"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_lax_115=vlx_115; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"TEST-230\",\"route\":\"/mixed/230\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-231 [SECURE]: CSP Directive Variation
    routes["/mixed/231"] = {
        {"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_116=val_116; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-231\",\"route\":\"/mixed/231\",\"expected\":\"SECURE\"}"
    };
    // TEST-232 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/232"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_116=vnn_116; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-232\",\"route\":\"/mixed/232\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-233 [SECURE]: CSP Directive Variation
    routes["/mixed/233"] = {
        {"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_117=val_117; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-233\",\"route\":\"/mixed/233\",\"expected\":\"SECURE\"}"
    };
    // TEST-234 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/234"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_117=vnn_117; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-234\",\"route\":\"/mixed/234\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-235 [SECURE]: CSP Directive Variation
    routes["/mixed/235"] = {
        {"Content-Security-Policy: default-src 'self'; img-src https: data:; style-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_118=val_118; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-235\",\"route\":\"/mixed/235\",\"expected\":\"SECURE\"}"
    };
    // TEST-236 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/236"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_118=vnn_118; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-236\",\"route\":\"/mixed/236\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-237 [SECURE]: CSP Directive Variation
    routes["/mixed/237"] = {
        {"Content-Security-Policy: default-src 'none'; form-action 'self'; base-uri 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_119=val_119; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-237\",\"route\":\"/mixed/237\",\"expected\":\"SECURE\"}"
    };
    // TEST-238 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/238"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_119=vnn_119; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-238\",\"route\":\"/mixed/238\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-239 [SECURE]: CSP Directive Variation
    routes["/mixed/239"] = {
        {"Content-Security-Policy: default-src 'self'; object-src 'none'; media-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_120=val_120; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-239\",\"route\":\"/mixed/239\",\"expected\":\"SECURE\"}"
    };
    // TEST-240 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/240"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_120=vnn_120; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-240\",\"route\":\"/mixed/240\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-241 [SECURE]: CSP Directive Variation
    routes["/mixed/241"] = {
        {"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_121=val_121; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-241\",\"route\":\"/mixed/241\",\"expected\":\"SECURE\"}"
    };
    // TEST-242 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/242"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_121=vnn_121; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-242\",\"route\":\"/mixed/242\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-243 [SECURE]: CSP Directive Variation
    routes["/mixed/243"] = {
        {"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_122=val_122; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-243\",\"route\":\"/mixed/243\",\"expected\":\"SECURE\"}"
    };
    // TEST-244 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/244"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_122=vnn_122; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-244\",\"route\":\"/mixed/244\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-245 [SECURE]: CSP Directive Variation
    routes["/mixed/245"] = {
        {"Content-Security-Policy: default-src 'self'; img-src https: data:; style-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_123=val_123; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-245\",\"route\":\"/mixed/245\",\"expected\":\"SECURE\"}"
    };
    // TEST-246 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/246"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_123=vnn_123; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-246\",\"route\":\"/mixed/246\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-247 [SECURE]: CSP Directive Variation
    routes["/mixed/247"] = {
        {"Content-Security-Policy: default-src 'none'; form-action 'self'; base-uri 'none'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_124=val_124; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-247\",\"route\":\"/mixed/247\",\"expected\":\"SECURE\"}"
    };
    // TEST-248 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/248"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_124=vnn_124; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-248\",\"route\":\"/mixed/248\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-249 [SECURE]: CSP Directive Variation
    routes["/mixed/249"] = {
        {"Content-Security-Policy: default-src 'self'; object-src 'none'; media-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_csp_125=val_125; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-249\",\"route\":\"/mixed/249\",\"expected\":\"SECURE\"}"
    };
    // TEST-250 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/250"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_125=vnn_125; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-250\",\"route\":\"/mixed/250\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-251 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/251"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xfo_126=val_126; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-251\",\"route\":\"/mixed/251\",\"expected\":\"SECURE\"}"
    };
    // TEST-252 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/252"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_126=vnn_126; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-252\",\"route\":\"/mixed/252\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-253 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/253"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_xfo_127=val_127; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-253\",\"route\":\"/mixed/253\",\"expected\":\"SECURE\"}"
    };
    // TEST-254 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/254"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_127=vnn_127; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-254\",\"route\":\"/mixed/254\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-255 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/255"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: deny", "Set-Cookie: sec_xfo_128=val_128; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-255\",\"route\":\"/mixed/255\",\"expected\":\"SECURE\"}"
    };
    // TEST-256 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/256"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_128=vnn_128; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-256\",\"route\":\"/mixed/256\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-257 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/257"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Set-Cookie: sec_xfo_129=val_129; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-257\",\"route\":\"/mixed/257\",\"expected\":\"SECURE\"}"
    };
    // TEST-258 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/258"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_129=vnn_129; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-258\",\"route\":\"/mixed/258\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-259 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/259"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: Deny", "Set-Cookie: sec_xfo_130=val_130; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-259\",\"route\":\"/mixed/259\",\"expected\":\"SECURE\"}"
    };
    // TEST-260 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/260"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_130=vnn_130; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-260\",\"route\":\"/mixed/260\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-261 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/261"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xfo_131=val_131; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-261\",\"route\":\"/mixed/261\",\"expected\":\"SECURE\"}"
    };
    // TEST-262 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/262"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_131=vnn_131; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-262\",\"route\":\"/mixed/262\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-263 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/263"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_xfo_132=val_132; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-263\",\"route\":\"/mixed/263\",\"expected\":\"SECURE\"}"
    };
    // TEST-264 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/264"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_132=vnn_132; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-264\",\"route\":\"/mixed/264\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-265 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/265"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: deny", "Set-Cookie: sec_xfo_133=val_133; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-265\",\"route\":\"/mixed/265\",\"expected\":\"SECURE\"}"
    };
    // TEST-266 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/266"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_133=vnn_133; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-266\",\"route\":\"/mixed/266\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-267 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/267"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Set-Cookie: sec_xfo_134=val_134; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-267\",\"route\":\"/mixed/267\",\"expected\":\"SECURE\"}"
    };
    // TEST-268 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/268"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_134=vnn_134; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-268\",\"route\":\"/mixed/268\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-269 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/269"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: Deny", "Set-Cookie: sec_xfo_135=val_135; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-269\",\"route\":\"/mixed/269\",\"expected\":\"SECURE\"}"
    };
    // TEST-270 [VULNERABLE]: SameSite=None without Secure (CWE-614)
    routes["/mixed/270"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_none_135=vnn_135; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-270\",\"route\":\"/mixed/270\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-271 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/271"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xfo_136=val_136; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-271\",\"route\":\"/mixed/271\",\"expected\":\"SECURE\"}"
    };
    // TEST-272 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/272"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_136=vnc_136; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-272\",\"route\":\"/mixed/272\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-273 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/273"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_xfo_137=val_137; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-273\",\"route\":\"/mixed/273\",\"expected\":\"SECURE\"}"
    };
    // TEST-274 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/274"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_137=vnc_137; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-274\",\"route\":\"/mixed/274\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-275 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/275"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: deny", "Set-Cookie: sec_xfo_138=val_138; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-275\",\"route\":\"/mixed/275\",\"expected\":\"SECURE\"}"
    };
    // TEST-276 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/276"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_138=vnc_138; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-276\",\"route\":\"/mixed/276\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-277 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/277"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Set-Cookie: sec_xfo_139=val_139; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-277\",\"route\":\"/mixed/277\",\"expected\":\"SECURE\"}"
    };
    // TEST-278 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/278"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_139=vnc_139; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-278\",\"route\":\"/mixed/278\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-279 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/279"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: Deny", "Set-Cookie: sec_xfo_140=val_140; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-279\",\"route\":\"/mixed/279\",\"expected\":\"SECURE\"}"
    };
    // TEST-280 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/280"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_140=vnc_140; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-280\",\"route\":\"/mixed/280\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-281 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/281"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xfo_141=val_141; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-281\",\"route\":\"/mixed/281\",\"expected\":\"SECURE\"}"
    };
    // TEST-282 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/282"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_141=vnc_141; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-282\",\"route\":\"/mixed/282\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-283 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/283"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_xfo_142=val_142; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-283\",\"route\":\"/mixed/283\",\"expected\":\"SECURE\"}"
    };
    // TEST-284 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/284"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_142=vnc_142; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-284\",\"route\":\"/mixed/284\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-285 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/285"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: deny", "Set-Cookie: sec_xfo_143=val_143; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-285\",\"route\":\"/mixed/285\",\"expected\":\"SECURE\"}"
    };
    // TEST-286 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/286"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_143=vnc_143; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-286\",\"route\":\"/mixed/286\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-287 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/287"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Set-Cookie: sec_xfo_144=val_144; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-287\",\"route\":\"/mixed/287\",\"expected\":\"SECURE\"}"
    };
    // TEST-288 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/288"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_144=vnc_144; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-288\",\"route\":\"/mixed/288\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-289 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/289"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: Deny", "Set-Cookie: sec_xfo_145=val_145; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-289\",\"route\":\"/mixed/289\",\"expected\":\"SECURE\"}"
    };
    // TEST-290 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/290"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_145=vnc_145; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-290\",\"route\":\"/mixed/290\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-291 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/291"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xfo_146=val_146; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-291\",\"route\":\"/mixed/291\",\"expected\":\"SECURE\"}"
    };
    // TEST-292 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/292"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_146=vnc_146; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-292\",\"route\":\"/mixed/292\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-293 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/293"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: sec_xfo_147=val_147; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-293\",\"route\":\"/mixed/293\",\"expected\":\"SECURE\"}"
    };
    // TEST-294 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/294"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_147=vnc_147; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-294\",\"route\":\"/mixed/294\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-295 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/295"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: deny", "Set-Cookie: sec_xfo_148=val_148; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-295\",\"route\":\"/mixed/295\",\"expected\":\"SECURE\"}"
    };
    // TEST-296 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/296"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_148=vnc_148; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-296\",\"route\":\"/mixed/296\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-297 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/297"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: sameorigin", "Set-Cookie: sec_xfo_149=val_149; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-297\",\"route\":\"/mixed/297\",\"expected\":\"SECURE\"}"
    };
    // TEST-298 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/298"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_149=vnc_149; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-298\",\"route\":\"/mixed/298\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-299 [SECURE]: Valid X-Frame-Options Variation
    routes["/mixed/299"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: Deny", "Set-Cookie: sec_xfo_150=val_150; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-299\",\"route\":\"/mixed/299\",\"expected\":\"SECURE\"}"
    };
    // TEST-300 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/300"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_150=vnc_150; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-300\",\"route\":\"/mixed/300\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-301 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/301"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_151=val_151; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-301\",\"route\":\"/mixed/301\",\"expected\":\"SECURE\"}"
    };
    // TEST-302 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/302"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_151=vnc_151; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-302\",\"route\":\"/mixed/302\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-303 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/303"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: NOSNIFF", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_152=val_152; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-303\",\"route\":\"/mixed/303\",\"expected\":\"SECURE\"}"
    };
    // TEST-304 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/304"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_152=vnc_152; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-304\",\"route\":\"/mixed/304\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-305 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/305"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: Nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_153=val_153; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-305\",\"route\":\"/mixed/305\",\"expected\":\"SECURE\"}"
    };
    // TEST-306 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/306"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_153=vnc_153; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-306\",\"route\":\"/mixed/306\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-307 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/307"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_154=val_154; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-307\",\"route\":\"/mixed/307\",\"expected\":\"SECURE\"}"
    };
    // TEST-308 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/308"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_154=vnc_154; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-308\",\"route\":\"/mixed/308\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-309 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/309"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_155=val_155; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-309\",\"route\":\"/mixed/309\",\"expected\":\"SECURE\"}"
    };
    // TEST-310 [VULNERABLE]: Missing Content-Security-Policy
    routes["/mixed/310"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_nocsp_155=vnc_155; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-310\",\"route\":\"/mixed/310\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-311 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/311"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: NOSNIFF", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_156=val_156; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-311\",\"route\":\"/mixed/311\",\"expected\":\"SECURE\"}"
    };
    // TEST-312 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/312"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_156=vec_156; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-312\",\"route\":\"/mixed/312\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-313 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/313"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: Nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_157=val_157; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-313\",\"route\":\"/mixed/313\",\"expected\":\"SECURE\"}"
    };
    // TEST-314 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/314"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_157=vec_157; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-314\",\"route\":\"/mixed/314\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-315 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/315"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_158=val_158; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-315\",\"route\":\"/mixed/315\",\"expected\":\"SECURE\"}"
    };
    // TEST-316 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/316"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_158=vec_158; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-316\",\"route\":\"/mixed/316\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-317 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/317"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_159=val_159; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-317\",\"route\":\"/mixed/317\",\"expected\":\"SECURE\"}"
    };
    // TEST-318 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/318"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_159=vec_159; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-318\",\"route\":\"/mixed/318\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-319 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/319"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: NOSNIFF", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_160=val_160; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-319\",\"route\":\"/mixed/319\",\"expected\":\"SECURE\"}"
    };
    // TEST-320 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/320"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_160=vec_160; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-320\",\"route\":\"/mixed/320\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-321 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/321"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: Nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_161=val_161; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-321\",\"route\":\"/mixed/321\",\"expected\":\"SECURE\"}"
    };
    // TEST-322 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/322"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_161=vec_161; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-322\",\"route\":\"/mixed/322\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-323 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/323"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_162=val_162; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-323\",\"route\":\"/mixed/323\",\"expected\":\"SECURE\"}"
    };
    // TEST-324 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/324"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_162=vec_162; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-324\",\"route\":\"/mixed/324\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-325 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/325"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_163=val_163; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-325\",\"route\":\"/mixed/325\",\"expected\":\"SECURE\"}"
    };
    // TEST-326 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/326"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_163=vec_163; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-326\",\"route\":\"/mixed/326\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-327 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/327"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: NOSNIFF", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_164=val_164; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-327\",\"route\":\"/mixed/327\",\"expected\":\"SECURE\"}"
    };
    // TEST-328 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/328"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_164=vec_164; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-328\",\"route\":\"/mixed/328\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-329 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/329"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: Nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_165=val_165; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-329\",\"route\":\"/mixed/329\",\"expected\":\"SECURE\"}"
    };
    // TEST-330 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/330"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_165=vec_165; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-330\",\"route\":\"/mixed/330\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-331 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/331"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_166=val_166; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-331\",\"route\":\"/mixed/331\",\"expected\":\"SECURE\"}"
    };
    // TEST-332 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/332"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_166=vec_166; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-332\",\"route\":\"/mixed/332\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-333 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/333"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_167=val_167; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-333\",\"route\":\"/mixed/333\",\"expected\":\"SECURE\"}"
    };
    // TEST-334 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/334"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_167=vec_167; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-334\",\"route\":\"/mixed/334\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-335 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/335"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: NOSNIFF", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_168=val_168; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-335\",\"route\":\"/mixed/335\",\"expected\":\"SECURE\"}"
    };
    // TEST-336 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/336"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_168=vec_168; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-336\",\"route\":\"/mixed/336\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-337 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/337"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: Nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_169=val_169; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-337\",\"route\":\"/mixed/337\",\"expected\":\"SECURE\"}"
    };
    // TEST-338 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/338"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_169=vec_169; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-338\",\"route\":\"/mixed/338\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-339 [SECURE]: Valid X-Content-Type-Options
    routes["/mixed/339"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_xcto_170=val_170; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-339\",\"route\":\"/mixed/339\",\"expected\":\"SECURE\"}"
    };
    // TEST-340 [VULNERABLE]: Empty Content-Security-Policy
    routes["/mixed/340"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ecsp_170=vec_170; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-340\",\"route\":\"/mixed/340\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-341 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/341"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_171=at_171; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_171=ct_171; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-341\",\"route\":\"/mixed/341\",\"expected\":\"SECURE\"}"
    };
    // TEST-342 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/342"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_171=vnx_171; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-342\",\"route\":\"/mixed/342\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-343 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/343"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_172=at_172; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_172=ct_172; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-343\",\"route\":\"/mixed/343\",\"expected\":\"SECURE\"}"
    };
    // TEST-344 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/344"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_172=vnx_172; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-344\",\"route\":\"/mixed/344\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-345 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/345"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_173=at_173; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_173=ct_173; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-345\",\"route\":\"/mixed/345\",\"expected\":\"SECURE\"}"
    };
    // TEST-346 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/346"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_173=vnx_173; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-346\",\"route\":\"/mixed/346\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-347 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/347"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_174=at_174; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_174=ct_174; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-347\",\"route\":\"/mixed/347\",\"expected\":\"SECURE\"}"
    };
    // TEST-348 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/348"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_174=vnx_174; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-348\",\"route\":\"/mixed/348\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-349 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/349"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_175=at_175; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_175=ct_175; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-349\",\"route\":\"/mixed/349\",\"expected\":\"SECURE\"}"
    };
    // TEST-350 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/350"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_175=vnx_175; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-350\",\"route\":\"/mixed/350\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-351 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/351"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_176=at_176; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_176=ct_176; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-351\",\"route\":\"/mixed/351\",\"expected\":\"SECURE\"}"
    };
    // TEST-352 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/352"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_176=vnx_176; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-352\",\"route\":\"/mixed/352\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-353 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/353"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_177=at_177; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_177=ct_177; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-353\",\"route\":\"/mixed/353\",\"expected\":\"SECURE\"}"
    };
    // TEST-354 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/354"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_177=vnx_177; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-354\",\"route\":\"/mixed/354\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-355 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/355"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_178=at_178; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_178=ct_178; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-355\",\"route\":\"/mixed/355\",\"expected\":\"SECURE\"}"
    };
    // TEST-356 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/356"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_178=vnx_178; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-356\",\"route\":\"/mixed/356\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-357 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/357"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_179=at_179; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_179=ct_179; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-357\",\"route\":\"/mixed/357\",\"expected\":\"SECURE\"}"
    };
    // TEST-358 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/358"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_179=vnx_179; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-358\",\"route\":\"/mixed/358\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-359 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/359"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_180=at_180; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_180=ct_180; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-359\",\"route\":\"/mixed/359\",\"expected\":\"SECURE\"}"
    };
    // TEST-360 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/360"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_180=vnx_180; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-360\",\"route\":\"/mixed/360\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-361 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/361"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_181=at_181; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_181=ct_181; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-361\",\"route\":\"/mixed/361\",\"expected\":\"SECURE\"}"
    };
    // TEST-362 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/362"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_181=vnx_181; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-362\",\"route\":\"/mixed/362\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-363 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/363"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_182=at_182; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_182=ct_182; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-363\",\"route\":\"/mixed/363\",\"expected\":\"SECURE\"}"
    };
    // TEST-364 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/364"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_182=vnx_182; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-364\",\"route\":\"/mixed/364\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-365 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/365"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_183=at_183; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_183=ct_183; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-365\",\"route\":\"/mixed/365\",\"expected\":\"SECURE\"}"
    };
    // TEST-366 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/366"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_183=vnx_183; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-366\",\"route\":\"/mixed/366\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-367 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/367"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_184=at_184; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_184=ct_184; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-367\",\"route\":\"/mixed/367\",\"expected\":\"SECURE\"}"
    };
    // TEST-368 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/368"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_184=vnx_184; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-368\",\"route\":\"/mixed/368\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-369 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/369"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_185=at_185; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_185=ct_185; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-369\",\"route\":\"/mixed/369\",\"expected\":\"SECURE\"}"
    };
    // TEST-370 [VULNERABLE]: Missing X-Content-Type-Options
    routes["/mixed/370"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: vuln_noxcto_185=vnx_185; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-370\",\"route\":\"/mixed/370\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-371 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/371"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_186=at_186; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_186=ct_186; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-371\",\"route\":\"/mixed/371\",\"expected\":\"SECURE\"}"
    };
    // TEST-372 [VULNERABLE]: Invalid X-Content-Type-Options (sniff)
    routes["/mixed/372"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: sniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_186=vix_186; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-372\",\"route\":\"/mixed/372\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-373 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/373"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_187=at_187; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_187=ct_187; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-373\",\"route\":\"/mixed/373\",\"expected\":\"SECURE\"}"
    };
    // TEST-374 [VULNERABLE]: Invalid X-Content-Type-Options (false)
    routes["/mixed/374"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_187=vix_187; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-374\",\"route\":\"/mixed/374\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-375 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/375"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_188=at_188; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_188=ct_188; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-375\",\"route\":\"/mixed/375\",\"expected\":\"SECURE\"}"
    };
    // TEST-376 [VULNERABLE]: Invalid X-Content-Type-Options (none)
    routes["/mixed/376"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: none", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_188=vix_188; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-376\",\"route\":\"/mixed/376\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-377 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/377"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_189=at_189; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_189=ct_189; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-377\",\"route\":\"/mixed/377\",\"expected\":\"SECURE\"}"
    };
    // TEST-378 [VULNERABLE]: Invalid X-Content-Type-Options (ALLOWALL)
    routes["/mixed/378"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: ALLOWALL", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_189=vix_189; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-378\",\"route\":\"/mixed/378\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-379 [SECURE]: Multi-Cookie Dual Hardened
    routes["/mixed/379"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: auth_tk_190=at_190; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: csrf_tk_190=ct_190; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-379\",\"route\":\"/mixed/379\",\"expected\":\"SECURE\"}"
    };
    // TEST-380 [VULNERABLE]: Invalid X-Content-Type-Options (text/html)
    routes["/mixed/380"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: text/html", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_190=vix_190; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-380\",\"route\":\"/mixed/380\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-381 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/381"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_191=na_191; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_191=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-381\",\"route\":\"/mixed/381\",\"expected\":\"SECURE\"}"
    };
    // TEST-382 [VULNERABLE]: Invalid X-Content-Type-Options (sniff)
    routes["/mixed/382"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: sniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_191=vix_191; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-382\",\"route\":\"/mixed/382\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-383 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/383"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_192=na_192; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_192=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-383\",\"route\":\"/mixed/383\",\"expected\":\"SECURE\"}"
    };
    // TEST-384 [VULNERABLE]: Invalid X-Content-Type-Options (false)
    routes["/mixed/384"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_192=vix_192; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-384\",\"route\":\"/mixed/384\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-385 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/385"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_193=na_193; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_193=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-385\",\"route\":\"/mixed/385\",\"expected\":\"SECURE\"}"
    };
    // TEST-386 [VULNERABLE]: Invalid X-Content-Type-Options (none)
    routes["/mixed/386"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: none", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_193=vix_193; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-386\",\"route\":\"/mixed/386\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-387 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/387"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_194=na_194; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_194=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-387\",\"route\":\"/mixed/387\",\"expected\":\"SECURE\"}"
    };
    // TEST-388 [VULNERABLE]: Invalid X-Content-Type-Options (ALLOWALL)
    routes["/mixed/388"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: ALLOWALL", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_194=vix_194; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-388\",\"route\":\"/mixed/388\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-389 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/389"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_195=na_195; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_195=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-389\",\"route\":\"/mixed/389\",\"expected\":\"SECURE\"}"
    };
    // TEST-390 [VULNERABLE]: Invalid X-Content-Type-Options (text/html)
    routes["/mixed/390"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: text/html", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_195=vix_195; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-390\",\"route\":\"/mixed/390\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-391 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/391"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_196=na_196; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_196=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-391\",\"route\":\"/mixed/391\",\"expected\":\"SECURE\"}"
    };
    // TEST-392 [VULNERABLE]: Invalid X-Content-Type-Options (sniff)
    routes["/mixed/392"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: sniff", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_196=vix_196; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-392\",\"route\":\"/mixed/392\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-393 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/393"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_197=na_197; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_197=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-393\",\"route\":\"/mixed/393\",\"expected\":\"SECURE\"}"
    };
    // TEST-394 [VULNERABLE]: Invalid X-Content-Type-Options (false)
    routes["/mixed/394"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_197=vix_197; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-394\",\"route\":\"/mixed/394\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-395 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/395"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_198=na_198; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_198=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-395\",\"route\":\"/mixed/395\",\"expected\":\"SECURE\"}"
    };
    // TEST-396 [VULNERABLE]: Invalid X-Content-Type-Options (none)
    routes["/mixed/396"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: none", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_198=vix_198; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-396\",\"route\":\"/mixed/396\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-397 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/397"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_199=na_199; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_199=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-397\",\"route\":\"/mixed/397\",\"expected\":\"SECURE\"}"
    };
    // TEST-398 [VULNERABLE]: Invalid X-Content-Type-Options (ALLOWALL)
    routes["/mixed/398"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: ALLOWALL", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_199=vix_199; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-398\",\"route\":\"/mixed/398\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-399 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/399"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_200=na_200; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_200=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-399\",\"route\":\"/mixed/399\",\"expected\":\"SECURE\"}"
    };
    // TEST-400 [VULNERABLE]: Invalid X-Content-Type-Options (text/html)
    routes["/mixed/400"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: text/html", "X-Frame-Options: DENY", "Set-Cookie: vuln_ixcto_200=vix_200; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-400\",\"route\":\"/mixed/400\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-401 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/401"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_201=na_201; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_201=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-401\",\"route\":\"/mixed/401\",\"expected\":\"SECURE\"}"
    };
    // TEST-402 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/402"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_201=vnf_201; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-402\",\"route\":\"/mixed/402\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-403 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/403"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_202=na_202; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_202=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-403\",\"route\":\"/mixed/403\",\"expected\":\"SECURE\"}"
    };
    // TEST-404 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/404"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_202=vnf_202; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-404\",\"route\":\"/mixed/404\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-405 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/405"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_203=na_203; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_203=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-405\",\"route\":\"/mixed/405\",\"expected\":\"SECURE\"}"
    };
    // TEST-406 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/406"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_203=vnf_203; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-406\",\"route\":\"/mixed/406\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-407 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/407"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_204=na_204; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_204=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-407\",\"route\":\"/mixed/407\",\"expected\":\"SECURE\"}"
    };
    // TEST-408 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/408"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_204=vnf_204; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-408\",\"route\":\"/mixed/408\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-409 [SECURE]: Multi-Cookie Active Hardened + Deletion
    routes["/mixed/409"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: new_auth_205=na_205; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: old_auth_205=del; Max-Age=0; Path=/"},
        "{\"test_id\":\"TEST-409\",\"route\":\"/mixed/409\",\"expected\":\"SECURE\"}"
    };
    // TEST-410 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/410"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_205=vnf_205; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-410\",\"route\":\"/mixed/410\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-411 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/411"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-411\",\"route\":\"/mixed/411\",\"expected\":\"SECURE\"}"
    };
    // TEST-412 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/412"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_206=vnf_206; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-412\",\"route\":\"/mixed/412\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-413 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/413"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-413\",\"route\":\"/mixed/413\",\"expected\":\"SECURE\"}"
    };
    // TEST-414 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/414"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_207=vnf_207; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-414\",\"route\":\"/mixed/414\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-415 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/415"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-415\",\"route\":\"/mixed/415\",\"expected\":\"SECURE\"}"
    };
    // TEST-416 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/416"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_208=vnf_208; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-416\",\"route\":\"/mixed/416\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-417 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/417"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-417\",\"route\":\"/mixed/417\",\"expected\":\"SECURE\"}"
    };
    // TEST-418 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/418"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_209=vnf_209; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-418\",\"route\":\"/mixed/418\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-419 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/419"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-419\",\"route\":\"/mixed/419\",\"expected\":\"SECURE\"}"
    };
    // TEST-420 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/420"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_210=vnf_210; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-420\",\"route\":\"/mixed/420\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-421 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/421"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-421\",\"route\":\"/mixed/421\",\"expected\":\"SECURE\"}"
    };
    // TEST-422 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/422"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_211=vnf_211; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-422\",\"route\":\"/mixed/422\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-423 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/423"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-423\",\"route\":\"/mixed/423\",\"expected\":\"SECURE\"}"
    };
    // TEST-424 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/424"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_212=vnf_212; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-424\",\"route\":\"/mixed/424\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-425 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/425"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-425\",\"route\":\"/mixed/425\",\"expected\":\"SECURE\"}"
    };
    // TEST-426 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/426"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_213=vnf_213; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-426\",\"route\":\"/mixed/426\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-427 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/427"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-427\",\"route\":\"/mixed/427\",\"expected\":\"SECURE\"}"
    };
    // TEST-428 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/428"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_214=vnf_214; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-428\",\"route\":\"/mixed/428\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-429 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/429"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-429\",\"route\":\"/mixed/429\",\"expected\":\"SECURE\"}"
    };
    // TEST-430 [VULNERABLE]: Missing X-Frame-Options
    routes["/mixed/430"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: vuln_noxfo_215=vnf_215; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-430\",\"route\":\"/mixed/430\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-431 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/431"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-431\",\"route\":\"/mixed/431\",\"expected\":\"SECURE\"}"
    };
    // TEST-432 [VULNERABLE]: Invalid X-Frame-Options (ALLOWALL)
    routes["/mixed/432"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: vuln_ixfo_216=vif_216; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-432\",\"route\":\"/mixed/432\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-433 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/433"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-433\",\"route\":\"/mixed/433\",\"expected\":\"SECURE\"}"
    };
    // TEST-434 [VULNERABLE]: Invalid X-Frame-Options (NONE)
    routes["/mixed/434"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: NONE", "Set-Cookie: vuln_ixfo_217=vif_217; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-434\",\"route\":\"/mixed/434\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-435 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/435"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-435\",\"route\":\"/mixed/435\",\"expected\":\"SECURE\"}"
    };
    // TEST-436 [VULNERABLE]: Invalid X-Frame-Options (BYPASS)
    routes["/mixed/436"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: BYPASS", "Set-Cookie: vuln_ixfo_218=vif_218; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-436\",\"route\":\"/mixed/436\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-437 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/437"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-437\",\"route\":\"/mixed/437\",\"expected\":\"SECURE\"}"
    };
    // TEST-438 [VULNERABLE]: Invalid X-Frame-Options (false)
    routes["/mixed/438"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: false", "Set-Cookie: vuln_ixfo_219=vif_219; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-438\",\"route\":\"/mixed/438\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-439 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/439"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-439\",\"route\":\"/mixed/439\",\"expected\":\"SECURE\"}"
    };
    // TEST-440 [VULNERABLE]: Invalid X-Frame-Options (OPEN)
    routes["/mixed/440"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: OPEN", "Set-Cookie: vuln_ixfo_220=vif_220; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-440\",\"route\":\"/mixed/440\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-441 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/441"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-441\",\"route\":\"/mixed/441\",\"expected\":\"SECURE\"}"
    };
    // TEST-442 [VULNERABLE]: Invalid X-Frame-Options (ALLOWALL)
    routes["/mixed/442"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: vuln_ixfo_221=vif_221; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-442\",\"route\":\"/mixed/442\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-443 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/443"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-443\",\"route\":\"/mixed/443\",\"expected\":\"SECURE\"}"
    };
    // TEST-444 [VULNERABLE]: Invalid X-Frame-Options (NONE)
    routes["/mixed/444"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: NONE", "Set-Cookie: vuln_ixfo_222=vif_222; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-444\",\"route\":\"/mixed/444\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-445 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/445"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-445\",\"route\":\"/mixed/445\",\"expected\":\"SECURE\"}"
    };
    // TEST-446 [VULNERABLE]: Invalid X-Frame-Options (BYPASS)
    routes["/mixed/446"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: BYPASS", "Set-Cookie: vuln_ixfo_223=vif_223; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-446\",\"route\":\"/mixed/446\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-447 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/447"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-447\",\"route\":\"/mixed/447\",\"expected\":\"SECURE\"}"
    };
    // TEST-448 [VULNERABLE]: Invalid X-Frame-Options (false)
    routes["/mixed/448"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: false", "Set-Cookie: vuln_ixfo_224=vif_224; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-448\",\"route\":\"/mixed/448\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-449 [SECURE]: Non-Cookie Endpoint with Hardened Headers
    routes["/mixed/449"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"test_id\":\"TEST-449\",\"route\":\"/mixed/449\",\"expected\":\"SECURE\"}"
    };
    // TEST-450 [VULNERABLE]: Invalid X-Frame-Options (OPEN)
    routes["/mixed/450"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: OPEN", "Set-Cookie: vuln_ixfo_225=vif_225; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-450\",\"route\":\"/mixed/450\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-451 [SECURE]: Status Code Hardened (201)
    routes["/mixed/451"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_226=val_226; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-451\",\"route\":\"/mixed/451\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 201 Created"
    };
    // TEST-452 [VULNERABLE]: Invalid X-Frame-Options (ALLOWALL)
    routes["/mixed/452"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: vuln_ixfo_226=vif_226; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-452\",\"route\":\"/mixed/452\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-453 [SECURE]: Status Code Hardened (202)
    routes["/mixed/453"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_227=val_227; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-453\",\"route\":\"/mixed/453\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 202 Accepted"
    };
    // TEST-454 [VULNERABLE]: Invalid X-Frame-Options (NONE)
    routes["/mixed/454"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: NONE", "Set-Cookie: vuln_ixfo_227=vif_227; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-454\",\"route\":\"/mixed/454\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-455 [SECURE]: Status Code Hardened (204)
    routes["/mixed/455"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "",
        "HTTP/1.1 204 No Content"
    };
    // TEST-456 [VULNERABLE]: Invalid X-Frame-Options (BYPASS)
    routes["/mixed/456"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: BYPASS", "Set-Cookie: vuln_ixfo_228=vif_228; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-456\",\"route\":\"/mixed/456\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-457 [SECURE]: Status Code Hardened (301)
    routes["/mixed/457"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: sec_st_229=val_229; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-457\",\"route\":\"/mixed/457\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 301 Moved Permanently"
    };
    // TEST-458 [VULNERABLE]: Invalid X-Frame-Options (false)
    routes["/mixed/458"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: false", "Set-Cookie: vuln_ixfo_229=vif_229; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-458\",\"route\":\"/mixed/458\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-459 [SECURE]: Status Code Hardened (302)
    routes["/mixed/459"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: sec_st_230=val_230; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-459\",\"route\":\"/mixed/459\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 302 Found"
    };
    // TEST-460 [VULNERABLE]: Invalid X-Frame-Options (OPEN)
    routes["/mixed/460"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: OPEN", "Set-Cookie: vuln_ixfo_230=vif_230; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-460\",\"route\":\"/mixed/460\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-461 [SECURE]: Status Code Hardened (304)
    routes["/mixed/461"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /"},
        "{\"test_id\":\"TEST-461\",\"route\":\"/mixed/461\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 304 Not Modified"
    };
    // TEST-462 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/462"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_231=ga_231; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_231=bm_231; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-462\",\"route\":\"/mixed/462\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-463 [SECURE]: Status Code Hardened (400)
    routes["/mixed/463"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_232=val_232; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-463\",\"route\":\"/mixed/463\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 400 Bad Request"
    };
    // TEST-464 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/464"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_232=ga_232; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_232=bm_232; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-464\",\"route\":\"/mixed/464\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-465 [SECURE]: Status Code Hardened (401)
    routes["/mixed/465"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "WWW-Authenticate: Bearer", "Set-Cookie: sec_st_233=val_233; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-465\",\"route\":\"/mixed/465\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // TEST-466 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/466"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_233=ga_233; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_233=bm_233; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-466\",\"route\":\"/mixed/466\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-467 [SECURE]: Status Code Hardened (403)
    routes["/mixed/467"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_234=val_234; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-467\",\"route\":\"/mixed/467\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // TEST-468 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/468"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_234=ga_234; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_234=bm_234; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-468\",\"route\":\"/mixed/468\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-469 [SECURE]: Status Code Hardened (500)
    routes["/mixed/469"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_235=val_235; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-469\",\"route\":\"/mixed/469\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // TEST-470 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/470"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_235=ga_235; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_235=bm_235; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-470\",\"route\":\"/mixed/470\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-471 [SECURE]: Status Code Hardened (201)
    routes["/mixed/471"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_236=val_236; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-471\",\"route\":\"/mixed/471\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 201 Created"
    };
    // TEST-472 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/472"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_236=ga_236; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_236=bm_236; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-472\",\"route\":\"/mixed/472\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-473 [SECURE]: Status Code Hardened (202)
    routes["/mixed/473"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sec_st_237=val_237; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-473\",\"route\":\"/mixed/473\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 202 Accepted"
    };
    // TEST-474 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/474"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_237=ga_237; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_237=bm_237; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-474\",\"route\":\"/mixed/474\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-475 [SECURE]: Status Code Hardened (204)
    routes["/mixed/475"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "",
        "HTTP/1.1 204 No Content"
    };
    // TEST-476 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/476"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_238=ga_238; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_238=bm_238; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-476\",\"route\":\"/mixed/476\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-477 [SECURE]: Status Code Hardened (301)
    routes["/mixed/477"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: sec_st_239=val_239; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-477\",\"route\":\"/mixed/477\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 301 Moved Permanently"
    };
    // TEST-478 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/478"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_239=ga_239; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_239=bm_239; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-478\",\"route\":\"/mixed/478\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-479 [SECURE]: Status Code Hardened (302)
    routes["/mixed/479"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: sec_st_240=val_240; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-479\",\"route\":\"/mixed/479\",\"expected\":\"SECURE\"}",
        "HTTP/1.1 302 Found"
    };
    // TEST-480 [VULNERABLE]: Multi-Cookie: First Hardened, Second Missing HttpOnly
    routes["/mixed/480"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: good_auth_240=ga_240; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: bad_meta_240=bm_240; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-480\",\"route\":\"/mixed/480\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-481 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/481"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Host-auth=241; Secure; Path=/; HttpOnly; SameSite=Strict"},
        "{\"test_id\":\"TEST-481\",\"route\":\"/mixed/481\",\"expected\":\"SECURE\"}"
    };
    // TEST-482 [VULNERABLE]: Status Code Flawed (302 - Missing Secure)
    routes["/mixed/482"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: st_flaw_241=sf_241; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-482\",\"route\":\"/mixed/482\",\"expected\":\"VULNERABLE\"}",
        "HTTP/1.1 302 Found"
    };
    // TEST-483 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/483"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Secure-sess=242; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-483\",\"route\":\"/mixed/483\",\"expected\":\"SECURE\"}"
    };
    // TEST-484 [VULNERABLE]: Status Code Flawed (401 - Missing Secure)
    routes["/mixed/484"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "WWW-Authenticate: Bearer", "Set-Cookie: st_flaw_242=sf_242; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-484\",\"route\":\"/mixed/484\",\"expected\":\"VULNERABLE\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // TEST-485 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/485"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: quoted_val=243; \"xyz123\"; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-485\",\"route\":\"/mixed/485\",\"expected\":\"SECURE\"}"
    };
    // TEST-486 [VULNERABLE]: Status Code Flawed (403 - Missing Secure)
    routes["/mixed/486"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: st_flaw_243=sf_243; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-486\",\"route\":\"/mixed/486\",\"expected\":\"VULNERABLE\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // TEST-487 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/487"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Host-token=244; Path=/; Secure; HttpOnly; SameSite=Strict"},
        "{\"test_id\":\"TEST-487\",\"route\":\"/mixed/487\",\"expected\":\"SECURE\"}"
    };
    // TEST-488 [VULNERABLE]: Status Code Flawed (500 - Missing Secure)
    routes["/mixed/488"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: st_flaw_244=sf_244; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-488\",\"route\":\"/mixed/488\",\"expected\":\"VULNERABLE\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // TEST-489 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/489"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Secure-token=245; Secure; SameSite=Strict; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-489\",\"route\":\"/mixed/489\",\"expected\":\"SECURE\"}"
    };
    // TEST-490 [VULNERABLE]: Status Code Flawed (301 - Missing Secure)
    routes["/mixed/490"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Location: /", "Set-Cookie: st_flaw_245=sf_245; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-490\",\"route\":\"/mixed/490\",\"expected\":\"VULNERABLE\"}",
        "HTTP/1.1 301 Moved Permanently"
    };
    // TEST-491 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/491"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Host-auth=246; Secure; Path=/; HttpOnly; SameSite=Strict"},
        "{\"test_id\":\"TEST-491\",\"route\":\"/mixed/491\",\"expected\":\"SECURE\"}"
    };
    // TEST-492 [VULNERABLE]: Edge Case Flaw (Malformed Cookie Flags)
    routes["/mixed/492"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_flaw_246=ef_246; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"TEST-492\",\"route\":\"/mixed/492\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-493 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/493"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Secure-sess=247; Secure; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-493\",\"route\":\"/mixed/493\",\"expected\":\"SECURE\"}"
    };
    // TEST-494 [VULNERABLE]: Edge Case Flaw (Invalid SameSite Value)
    routes["/mixed/494"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_flaw_247=ef_247; HttpOnly; SameSite=Invalid; Path=/"},
        "{\"test_id\":\"TEST-494\",\"route\":\"/mixed/494\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-495 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/495"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: quoted_val=248; \"xyz123\"; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-495\",\"route\":\"/mixed/495\",\"expected\":\"SECURE\"}"
    };
    // TEST-496 [VULNERABLE]: Edge Case Flaw (Missing HttpOnly and Weak SameSite)
    routes["/mixed/496"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_flaw_248=ef_248; Path=/; Secure; SameSite=Lax"},
        "{\"test_id\":\"TEST-496\",\"route\":\"/mixed/496\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-497 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/497"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Host-token=249; Path=/; Secure; HttpOnly; SameSite=Strict"},
        "{\"test_id\":\"TEST-497\",\"route\":\"/mixed/497\",\"expected\":\"SECURE\"}"
    };
    // TEST-498 [VULNERABLE]: Edge Case Flaw (Missing HttpOnly)
    routes["/mixed/498"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_flaw_249=ef_249; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"TEST-498\",\"route\":\"/mixed/498\",\"expected\":\"VULNERABLE\"}"
    };
    // TEST-499 [SECURE]: Hardened Cookie Prefix / Quoted Format
    routes["/mixed/499"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: __Secure-token=250; Secure; SameSite=Strict; HttpOnly; Path=/"},
        "{\"test_id\":\"TEST-499\",\"route\":\"/mixed/499\",\"expected\":\"SECURE\"}"
    };
    // TEST-500 [VULNERABLE]: Edge Case Flaw (Missing SameSite)
    routes["/mixed/500"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_flaw_250=ef_250; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"TEST-500\",\"route\":\"/mixed/500\",\"expected\":\"VULNERABLE\"}"
    };
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <port>" << std::endl;
        return 1;
    }
    int port = std::atoi(argv[1]);

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }
#endif

    std::map<std::string, ResponseData> routes;
    init_routes(routes);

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
    address.sin_port = htons(port);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) != 0) {
        std::cerr << "Bind failed on port " << port << std::endl;
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    if (listen(server_fd, 128) != 0) {
        std::cerr << "Listen failed" << std::endl;
        CLOSE_SOCKET(server_fd);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    std::cout << "Interleaved Mixed 500 Server listening on 127.0.0.1:" << port << std::endl;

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
                size_t q = path.find('?');
                if (q != std::string::npos) {
                    path = path.substr(0, q);
                }
            }
        }

        if (path == "/shutdown") {
            std::string resp = "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nServer shutting";
            send(client_fd, resp.c_str(), (int)resp.size(), 0);
            CLOSE_SOCKET(client_fd);
            break;
        }

        std::map<std::string, ResponseData>::const_iterator it = routes.find(path);
        if (it != routes.end()) {
            std::string resp = build_http_response(it->second);
            send(client_fd, resp.c_str(), (int)resp.size(), 0);
        } else {
            std::string not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            send(client_fd, not_found.c_str(), (int)not_found.size(), 0);
        }

        CLOSE_SOCKET(client_fd);
    }

    CLOSE_SOCKET(server_fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
