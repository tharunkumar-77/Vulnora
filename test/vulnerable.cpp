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
// 01: Login - Missing HttpOnly (CWE-1004)
    routes["/vuln/01"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: auth_sess=a1b2c3d4; Secure; SameSite=Strict; Path=/"},
        "{\"status\":\"logged_in\",\"route\":\"/vuln/01\"}"
    };
// 02: Remember Me - Missing Secure (CWE-614)
    routes["/vuln/02"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: remember_me=rem_98765; HttpOnly; SameSite=Strict; Path=/"},
        "{\"status\":\"remembered\",\"route\":\"/vuln/02\"}"
    };
// 03: Token Refresh - Missing HttpOnly and Secure (CWE-1004, CWE-614)
    routes["/vuln/03"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: refresh_tk=rf_334455; SameSite=Strict; Path=/auth"},
        "{\"status\":\"refreshed\",\"route\":\"/vuln/03\"}"
    };
// 04: Active Session - Missing SameSite attribute
    routes["/vuln/04"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: active_sess=act_556677; HttpOnly; Secure; Path=/"},
        "{\"status\":\"session_active\",\"route\":\"/vuln/04\"}"
    };
// 05: Session Heartbeat - Weak SameSite=Lax
    routes["/vuln/05"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: heartbeat_id=hb_778899; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"status\":\"heartbeat_ok\",\"route\":\"/vuln/05\"}"
    };
// 06: OAuth Callback - SameSite=None without Secure (CWE-614)
    routes["/vuln/06"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: oauth_state=st_12345; HttpOnly; SameSite=None; Path=/oauth"},
        "{\"status\":\"oauth_verified\",\"route\":\"/vuln/06\"}"
    };
// 07: User Profile - Missing CSP
    routes["/vuln/07"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: profile_sid=prf_889900; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"user\":\"alice\",\"route\":\"/vuln/07\"}"
    };
// 08: User Settings - Empty CSP
    routes["/vuln/08"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: user_pref=theme_dark; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"theme\":\"dark\",\"route\":\"/vuln/08\"}"
    };
// 09: Checkout Cart - Missing X-Content-Type-Options
    routes["/vuln/09"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY",
         "Set-Cookie: cart_sess=crt_112233; HttpOnly; Secure; SameSite=Strict; Path=/cart"},
        "{\"items\":2,\"route\":\"/vuln/09\"}"
    };
// 10: Checkout Payment - Invalid X-Content-Type-Options
    routes["/vuln/10"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: sniff", "X-Frame-Options: DENY",
         "Set-Cookie: pay_intent=pi_998877; HttpOnly; Secure; SameSite=Strict; Path=/pay"},
        "{\"amount\":100,\"route\":\"/vuln/10\"}"
    };
// 11: Checkout Receipt - Missing X-Frame-Options
    routes["/vuln/11"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff",
         "Set-Cookie: receipt_id=rc_445566; HttpOnly; Secure; SameSite=Strict; Path=/receipt"},
        "{\"receipt\":\"#1049\",\"route\":\"/vuln/11\"}"
    };
// 12: Account Security - Invalid X-Frame-Options ALLOWALL
    routes["/vuln/12"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL",
         "Set-Cookie: sec_level=high; HttpOnly; Secure; SameSite=Strict; Path=/security"},
        "{\"level\":\"high\",\"route\":\"/vuln/12\"}"
    };
// 13: API Auth - Multi-cookie: access_tk secure, refresh_tk missing HttpOnly (CWE-1004)
    routes["/vuln/13"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: access_tk=at_1111; HttpOnly; Secure; SameSite=Strict; Path=/api",
         "Set-Cookie: client_meta=cm_2222; Secure; SameSite=Strict; Path=/api"},
        "{\"api_auth\":\"partial_hardened\",\"route\":\"/vuln/13\"}"
    };
// 14: API User - Multi-cookie: session secure, csrf_token missing Secure (CWE-614)
    routes["/vuln/14"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: api_session=as_3333; HttpOnly; Secure; SameSite=Strict; Path=/api",
         "Set-Cookie: csrf_token=csrf_4444; HttpOnly; SameSite=Strict; Path=/api"},
        "{\"api_user\":\"alice\",\"route\":\"/vuln/14\"}"
    };
// 15: Admin Console - Missing HttpOnly and missing X-Frame-Options
    routes["/vuln/15"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff",
         "Set-Cookie: admin_sid=adm_5555; Secure; SameSite=Strict; Path=/admin"},
        "{\"admin\":\"console\",\"route\":\"/vuln/15\"}"
    };
// 16: Admin Users - Missing Secure and missing CSP
    routes["/vuln/16"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: admin_user_mgr=mgr_6666; HttpOnly; SameSite=Strict; Path=/admin"},
        "{\"users\":[\"root\",\"bob\"],\"route\":\"/vuln/16\"}"
    };
// 17: Admin Audit - Missing HttpOnly, Secure, SameSite (CWE-1004, CWE-614)
    routes["/vuln/17"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: audit_viewer=aud_7777; Path=/admin/audit"},
        "{\"audit\":\"events\",\"route\":\"/vuln/17\"}"
    };
// 18: Dashboard Overview - Missing CSP and missing X-Frame-Options
    routes["/vuln/18"] = {
        {"X-Content-Type-Options: nosniff",
         "Set-Cookie: dash_view=dv_8888; HttpOnly; Secure; SameSite=Strict; Path=/dashboard"},
        "{\"dash\":\"overview\",\"route\":\"/vuln/18\"}"
    };
// 19: Dashboard Analytics - SameSite=Lax and missing X-Content-Type-Options
    routes["/vuln/19"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY",
         "Set-Cookie: analytics_sid=an_9999; HttpOnly; Secure; SameSite=Lax; Path=/dashboard"},
        "{\"analytics\":\"metrics\",\"route\":\"/vuln/19\"}"
    };
// 20: Static Docs - No cookie, missing CSP and missing X-Frame-Options
    routes["/vuln/20"] = {
        {"X-Content-Type-Options: nosniff"},
        "{\"docs\":\"v1.0\",\"route\":\"/vuln/20\"}"
    };
// 21: Health Status - No cookie, missing X-Content-Type-Options
    routes["/vuln/21"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY"},
        "{\"health\":\"ok\",\"route\":\"/vuln/21\"}"
    };
// 22: Prometheus Metrics - No cookie, missing all security headers
    routes["/vuln/22"] = {
        {},
        "prom_http_requests_total 42\n"
    };
// 23: API Tokens - Missing HttpOnly (CWE-1004)
    routes["/vuln/23"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: bearer_tracker=bt_1010; Secure; SameSite=Strict; Path=/api"},
        "{\"token_type\":\"bearer\",\"route\":\"/vuln/23\"}"
    };
// 24: SAML SSO - Missing Secure (CWE-614)
    routes["/vuln/24"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: saml_relay=sml_2020; HttpOnly; SameSite=Strict; Path=/sso"},
        "{\"sso\":\"saml2\",\"route\":\"/vuln/24\"}"
    };
// 25: MFA Verification - Missing HttpOnly & Secure (CWE-1004, CWE-614)
    routes["/vuln/25"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: mfa_ticket=mfa_3030; SameSite=Strict; Path=/mfa"},
        "{\"mfa\":\"pending\",\"route\":\"/vuln/25\"}"
    };
// 26: Billing Invoices - SameSite=None without Secure (CWE-614)
    routes["/vuln/26"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: billing_scope=inv_4040; HttpOnly; SameSite=None; Path=/billing"},
        "{\"invoice_count\":5,\"route\":\"/vuln/26\"}"
    };
// 27: Billing Subscription - Missing SameSite
    routes["/vuln/27"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: sub_tier=pro_5050; HttpOnly; Secure; Path=/billing"},
        "{\"plan\":\"pro\",\"route\":\"/vuln/27\"}"
    };
// 28: Support Tickets - Missing CSP
    routes["/vuln/28"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: support_agent=sup_6060; HttpOnly; Secure; SameSite=Strict; Path=/support"},
        "{\"ticket_id\":\"#990\",\"route\":\"/vuln/28\"}"
    };
// 29: Support Chat - Missing X-Frame-Options
    routes["/vuln/29"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff",
         "Set-Cookie: chat_session=cs_7070; HttpOnly; Secure; SameSite=Strict; Path=/chat"},
        "{\"channel\":\"live_chat\",\"route\":\"/vuln/29\"}"
    };
// 30: Orders History - Missing X-Content-Type-Options
    routes["/vuln/30"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: SAMEORIGIN",
         "Set-Cookie: order_vault=ord_8080; HttpOnly; Secure; SameSite=Strict; Path=/orders"},
        "{\"orders\":[1,2,3],\"route\":\"/vuln/30\"}"
    };
// 31: Orders Track - Invalid X-Frame-Options
    routes["/vuln/31"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: INVALID_VALUE",
         "Set-Cookie: track_id=trk_9090; HttpOnly; Secure; SameSite=Strict; Path=/orders"},
        "{\"tracking\":\"in_transit\",\"route\":\"/vuln/31\"}"
    };
// 32: Search Preferences - Missing CSP and missing X-Content-Type-Options
    routes["/vuln/32"] = {
        {"X-Frame-Options: DENY",
         "Set-Cookie: search_filter=flt_0101; HttpOnly; Secure; SameSite=Strict; Path=/search"},
        "{\"filter\":\"recent\",\"route\":\"/vuln/32\"}"
    };
// 33: Notifications Stream - Missing HttpOnly (CWE-1004)
    routes["/vuln/33"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: sse_auth=sse_1212; Secure; SameSite=Strict; Path=/notifications"},
        "{\"stream\":\"online\",\"route\":\"/vuln/33\"}"
    };
// 34: Notification Preferences - Missing Secure (CWE-614)
    routes["/vuln/34"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: notify_cfg=cfg_2323; HttpOnly; SameSite=Strict; Path=/notifications"},
        "{\"email_enabled\":true,\"route\":\"/vuln/34\"}"
    };
// 35: Export CSV - Missing HttpOnly and SameSite (CWE-1004)
    routes["/vuln/35"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: export_job=exp_3434; Secure; Path=/export"},
        "{\"job\":\"ready\",\"route\":\"/vuln/35\"}"
    };
// 36: Import Batch - Missing Secure and SameSite (CWE-614)
    routes["/vuln/36"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: import_job=imp_4545; HttpOnly; Path=/import"},
        "{\"job\":\"processing\",\"route\":\"/vuln/36\"}"
    };
// 37: Webhooks Manage - Missing HttpOnly, Secure, CSP (CWE-1004, CWE-614)
    routes["/vuln/37"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: hook_auth=wh_5656; SameSite=Strict; Path=/webhooks"},
        "{\"endpoints\":3,\"route\":\"/vuln/37\"}"
    };
// 38: Slack Integration - Missing Secure and missing X-Frame-Options (CWE-614)
    routes["/vuln/38"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff",
         "Set-Cookie: slack_link=slk_6767; HttpOnly; SameSite=Strict; Path=/integrations"},
        "{\"integrated\":\"slack\",\"route\":\"/vuln/38\"}"
    };
// 39: GitHub Integration - Missing HttpOnly and missing X-Content-Type-Options (CWE-1004)
    routes["/vuln/39"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY",
         "Set-Cookie: gh_link=gh_7878; Secure; SameSite=Strict; Path=/integrations"},
        "{\"integrated\":\"github\",\"route\":\"/vuln/39\"}"
    };
// 40: CDN Manifest - No cookie, missing CSP
    routes["/vuln/40"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN"},
        "{\"version\":\"2.4.1\",\"route\":\"/vuln/40\"}"
    };
// 41: GraphQL Query - Missing HttpOnly (CWE-1004)
    routes["/vuln/41"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: gql_sess=gql_8989; Secure; SameSite=Strict; Path=/graphql"},
        "{\"data\":{\"schema\":\"ok\"},\"route\":\"/vuln/41\"}"
    };
// 42: REST v3 API - Missing Secure (CWE-614)
    routes["/vuln/42"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: rest_v3_sid=rst_9090; HttpOnly; SameSite=Strict; Path=/api/v3"},
        "{\"api_version\":\"3.0\",\"route\":\"/vuln/42\"}"
    };
// 43: Avatar Upload - Missing X-Frame-Options and missing X-Content-Type-Options
    routes["/vuln/43"] = {
        {"Content-Security-Policy: default-src 'self'",
         "Set-Cookie: upload_ctx=upl_0102; HttpOnly; Secure; SameSite=Strict; Path=/upload"},
        "{\"upload_url\":\"/storage/avatar.png\",\"route\":\"/vuln/43\"}"
    };
// 44: Password Change - Missing HttpOnly (CWE-1004)
    routes["/vuln/44"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: pwd_nonce=pn_1213; Secure; SameSite=Strict; Path=/password"},
        "{\"nonce_valid\":true,\"route\":\"/vuln/44\"}"
    };
// 45: Email Confirm - Missing Secure (CWE-614)
    routes["/vuln/45"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: email_ticket=em_2324; HttpOnly; SameSite=Strict; Path=/email"},
        "{\"email_sent\":true,\"route\":\"/vuln/45\"}"
    };
// 46: System Status - No cookie, empty CSP
    routes["/vuln/46"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"system\":\"operational\",\"route\":\"/vuln/46\"}"
    };
// 47: System Logs - No cookie, invalid X-Content-Type-Options
    routes["/vuln/47"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY"},
        "{\"logs\":[],\"route\":\"/vuln/47\"}"
    };
// 48: System Config - Missing HttpOnly, Secure, SameSite, CSP, XFO, XCTO
    routes["/vuln/48"] = {
        {"Set-Cookie: raw_config=rc_3435; Path=/"},
        "{\"config\":\"insecure\",\"route\":\"/vuln/48\"}"
    };
// 49: Partner Portal - SameSite=Lax and missing HttpOnly (CWE-1004)
    routes["/vuln/49"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: partner_scope=prt_4546; Secure; SameSite=Lax; Path=/partner"},
        "{\"partner\":\"approved\",\"route\":\"/vuln/49\"}"
    };
// 50: Vendor Portal - SameSite=None without Secure (CWE-614)
    routes["/vuln/50"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: vendor_auth=vnd_5657; HttpOnly; SameSite=None; Path=/vendor"},
        "{\"vendor\":\"active\",\"route\":\"/vuln/50\"}"
    };
// 51: Logout Endpoint - Missing Secure (CWE-614)
    routes["/vuln/51"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: logout_token=lg_6768; HttpOnly; SameSite=Strict; Path=/logout"},
        "{\"logged_out\":true,\"route\":\"/vuln/51\"}"
    };
// 52: Magic Link - Missing HttpOnly (CWE-1004)
    routes["/vuln/52"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: magic_auth=mg_7879; Secure; SameSite=Strict; Path=/magic"},
        "{\"magic_valid\":true,\"route\":\"/vuln/52\"}"
    };
// 53: Feedback Submit - Missing CSP and missing X-Frame-Options
    routes["/vuln/53"] = {
        {"X-Content-Type-Options: nosniff",
         "Set-Cookie: feedback_token=fb_8980; HttpOnly; Secure; SameSite=Strict; Path=/feedback"},
        "{\"received\":true,\"route\":\"/vuln/53\"}"
    };
// 54: Help FAQ - No cookie, missing X-Frame-Options
    routes["/vuln/54"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff"},
        "{\"faqs\":[\"How to login\",\"Reset password\"],\"route\":\"/vuln/54\"}"
    };
// 55: Swagger UI - No cookie, missing X-Content-Type-Options and CSP
    routes["/vuln/55"] = {
        {"X-Frame-Options: DENY"},
        "{\"swagger\":\"2.0\",\"info\":{\"title\":\"API\"},\"route\":\"/vuln/55\"}"
    };
// 56: Key Rotation - Missing HttpOnly and Secure (CWE-1004, CWE-614)
    routes["/vuln/56"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: rotated_key=rk_9091; SameSite=Strict; Path=/keys"},
        "{\"rotated\":true,\"route\":\"/vuln/56\"}"
    };
// 57: Financial Reports - Multi-cookie: fin_auth secure, fin_tracker missing HttpOnly (CWE-1004)
    routes["/vuln/57"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: fin_auth=fa_0102; HttpOnly; Secure; SameSite=Strict; Path=/finance",
         "Set-Cookie: fin_tracker=ft_0304; Secure; SameSite=Strict; Path=/finance"},
        "{\"quarter\":\"Q3\",\"route\":\"/vuln/57\"}"
    };
// 58: Compliance Audit - Multi-cookie: comp_sess secure, comp_log missing Secure (CWE-614)
    routes["/vuln/58"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
         "Set-Cookie: comp_sess=cs_0506; HttpOnly; Secure; SameSite=Strict; Path=/compliance",
         "Set-Cookie: comp_log=cl_0708; HttpOnly; SameSite=Strict; Path=/compliance"},
        "{\"compliance\":\"soc2\",\"route\":\"/vuln/58\"}"
    };
// 59: Backup Download - Missing X-Frame-Options
    routes["/vuln/59"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff",
         "Set-Cookie: backup_auth=bk_0910; HttpOnly; Secure; SameSite=Strict; Path=/backup"},
        "{\"backup_size_mb\":512,\"route\":\"/vuln/59\"}"
    };
// 60: Gateway Status - Missing all security headers
    routes["/vuln/60"] = {
        {},
        "{\"gateway\":\"active\",\"uptime\":3600,\"route\":\"/vuln/60\"}"
    };
    // VULN-061: Root Landing - Missing CSP and Missing X-Frame-Options (Expected: Missing CSP and Missing XFO)
    routes["/"] = {
        {"X-Content-Type-Options: nosniff"},
        "{\"name\":\"VulnApp\",\"route\":\"/\"}"
    };
    // VULN-062: Admin Dashboard - Missing CSP and Missing X-Frame-Options (Expected: Missing CSP, Missing X-Frame-Options)
    routes["/admin"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: adm_sess=adm_root_61; HttpOnly; Secure; SameSite=Strict; Path=/admin"},
        "{\"admin\":\"console\",\"route\":\"/admin\"}"
    };
    // VULN-063: Admin Users - Missing Secure Attribute on Session Cookie (CWE-614) (Expected: CWE-614 (Missing Secure))
    routes["/admin/users"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: adm_usr_tok=adm_tok_62; HttpOnly; SameSite=Strict; Path=/admin/users"},
        "{\"users\":[\"admin\",\"auditor\"],\"route\":\"/admin/users\"}"
    };
    // VULN-064: API Documentation - Missing Content-Security-Policy and X-Frame-Options (Expected: Missing CSP, Missing XFO)
    routes["/docs"] = {
        {"X-Content-Type-Options: nosniff"},
        "{\"docs_version\":\"2.0\",\"route\":\"/docs\"}"
    };
    // VULN-065: OpenAPI Spec - Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/openapi.json"] = {
        {"Content-Security-Policy: default-src 'none'", "X-Frame-Options: DENY"},
        "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"Vuln API\"},\"route\":\"/openapi.json\"}"
    };
    // VULN-066: User Login - Missing HttpOnly on Auth Token (CWE-1004) (Expected: CWE-1004 (Missing HttpOnly))
    routes["/login"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: user_auth=uauth_65; Secure; SameSite=Strict; Path=/"},
        "{\"authenticated\":true,\"route\":\"/login\"}"
    };
    // VULN-067: User Profile - Missing Secure on Profile Session (CWE-614) (Expected: CWE-614 (Missing Secure))
    routes["/profile"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: profile_sess=prf_66; HttpOnly; SameSite=Strict; Path=/profile"},
        "{\"username\":\"alice\",\"route\":\"/profile\"}"
    };
    // VULN-068: User Dashboard - Weak SameSite=Lax Attribute (Expected: Weak SameSite=Lax)
    routes["/dashboard"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: dash_sid=dsh_67; HttpOnly; Secure; SameSite=Lax; Path=/dashboard"},
        "{\"dashboard\":\"overview\",\"route\":\"/dashboard\"}"
    };
    // VULN-069: API Users - Missing SameSite Attribute (Expected: Missing SameSite)
    routes["/api/users"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: api_user_jwt=usr_68; HttpOnly; Secure; Path=/api/users"},
        "{\"users_count\":42,\"route\":\"/api/users\"}"
    };
    // VULN-070: API Orders - Multi-cookie: First missing HttpOnly, Second missing Secure (Expected: CWE-1004 & CWE-614)
    routes["/api/orders"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: order_tk=ord_69a; Secure; SameSite=Strict; Path=/api/orders", "Set-Cookie: cart_sync=ord_69b; HttpOnly; SameSite=Strict; Path=/api/orders"},
        "{\"orders_active\":3,\"route\":\"/api/orders\"}"
    };
    // VULN-071: System Health - Empty Content-Security-Policy Header (Expected: Empty CSP)
    routes["/health"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY"},
        "{\"status\":\"UP\",\"route\":\"/health\"}"
    };
    // VULN-072: Test 61: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/61"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_61=sf_61; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-072\",\"route\":\"/vuln/61\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-073: Test 62: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/62"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_62=h_62; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_62=f_62; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-073\",\"route\":\"/vuln/62\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-074: Test 63: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/63"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_63=sf_63; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-074\",\"route\":\"/vuln/63\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-075: Test 64: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/64"] = {
        {"Set-Cookie: raw_64=r_64; Path=/"},
        "{\"test_id\":\"VULN-075\",\"route\":\"/vuln/64\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-076: Test 65: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/65"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_65=rd_65; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-076\",\"route\":\"/vuln/65\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-077: Test 66: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/66"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-077\",\"route\":\"/vuln/66\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-078: Test 67: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/67"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_67=bk_67; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-078\",\"route\":\"/vuln/67\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-079: Test 68: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/68"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_68=dbg_68; Path=/"},
        "{\"test_id\":\"VULN-079\",\"route\":\"/vuln/68\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-080: Test 69: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/69"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_69=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-080\",\"route\":\"/vuln/69\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-081: Test 70: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/70"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_70=tok_70; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-081\",\"route\":\"/vuln/70\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-082: Test 71: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/71"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_71=sec_71; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-082\",\"route\":\"/vuln/71\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-083: Test 72: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/72"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_72=pv_72; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-083\",\"route\":\"/vuln/72\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-084: Test 73: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/73"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_73=tr_73; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-084\",\"route\":\"/vuln/73\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-085: Test 74: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/74"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_74=lx_74; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-085\",\"route\":\"/vuln/74\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-086: Test 75: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/75"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_75=cr_75; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-086\",\"route\":\"/vuln/75\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-087: Test 76: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/76"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_76=sf_76; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-087\",\"route\":\"/vuln/76\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-088: Test 77: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/77"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_77=sf_77; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-088\",\"route\":\"/vuln/77\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-089: Test 78: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/78"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_78=sf_78; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-089\",\"route\":\"/vuln/78\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-090: Test 79: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/79"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_79=sf_79; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-090\",\"route\":\"/vuln/79\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-091: Test 80: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/80"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_80=sf_80; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-091\",\"route\":\"/vuln/80\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-092: Test 81: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/81"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_81=sf_81; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-092\",\"route\":\"/vuln/81\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-093: Test 82: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/82"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_82=h_82; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_82=f_82; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-093\",\"route\":\"/vuln/82\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-094: Test 83: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/83"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_83=sf_83; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-094\",\"route\":\"/vuln/83\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-095: Test 84: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/84"] = {
        {"Set-Cookie: raw_84=r_84; Path=/"},
        "{\"test_id\":\"VULN-095\",\"route\":\"/vuln/84\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-096: Test 85: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/85"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_85=rd_85; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-096\",\"route\":\"/vuln/85\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-097: Test 86: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/86"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-097\",\"route\":\"/vuln/86\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-098: Test 87: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/87"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_87=bk_87; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-098\",\"route\":\"/vuln/87\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-099: Test 88: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/88"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_88=dbg_88; Path=/"},
        "{\"test_id\":\"VULN-099\",\"route\":\"/vuln/88\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-100: Test 89: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/89"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_89=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-100\",\"route\":\"/vuln/89\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-101: Test 90: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/90"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_90=tok_90; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-101\",\"route\":\"/vuln/90\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-102: Test 91: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/91"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_91=sec_91; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-102\",\"route\":\"/vuln/91\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-103: Test 92: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/92"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_92=pv_92; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-103\",\"route\":\"/vuln/92\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-104: Test 93: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/93"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_93=tr_93; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-104\",\"route\":\"/vuln/93\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-105: Test 94: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/94"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_94=lx_94; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-105\",\"route\":\"/vuln/94\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-106: Test 95: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/95"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_95=cr_95; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-106\",\"route\":\"/vuln/95\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-107: Test 96: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/96"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_96=sf_96; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-107\",\"route\":\"/vuln/96\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-108: Test 97: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/97"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_97=sf_97; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-108\",\"route\":\"/vuln/97\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-109: Test 98: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/98"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_98=sf_98; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-109\",\"route\":\"/vuln/98\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-110: Test 99: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/99"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_99=sf_99; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-110\",\"route\":\"/vuln/99\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-111: Test 100: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/100"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_100=sf_100; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-111\",\"route\":\"/vuln/100\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-112: Test 101: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/101"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_101=sf_101; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-112\",\"route\":\"/vuln/101\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-113: Test 102: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/102"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_102=h_102; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_102=f_102; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-113\",\"route\":\"/vuln/102\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-114: Test 103: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/103"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_103=sf_103; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-114\",\"route\":\"/vuln/103\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-115: Test 104: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/104"] = {
        {"Set-Cookie: raw_104=r_104; Path=/"},
        "{\"test_id\":\"VULN-115\",\"route\":\"/vuln/104\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-116: Test 105: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/105"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_105=rd_105; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-116\",\"route\":\"/vuln/105\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-117: Test 106: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/106"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-117\",\"route\":\"/vuln/106\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-118: Test 107: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/107"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_107=bk_107; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-118\",\"route\":\"/vuln/107\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-119: Test 108: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/108"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_108=dbg_108; Path=/"},
        "{\"test_id\":\"VULN-119\",\"route\":\"/vuln/108\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-120: Test 109: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/109"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_109=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-120\",\"route\":\"/vuln/109\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-121: Test 110: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/110"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_110=tok_110; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-121\",\"route\":\"/vuln/110\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-122: Test 111: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/111"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_111=sec_111; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-122\",\"route\":\"/vuln/111\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-123: Test 112: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/112"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_112=pv_112; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-123\",\"route\":\"/vuln/112\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-124: Test 113: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/113"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_113=tr_113; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-124\",\"route\":\"/vuln/113\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-125: Test 114: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/114"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_114=lx_114; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-125\",\"route\":\"/vuln/114\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-126: Test 115: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/115"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_115=cr_115; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-126\",\"route\":\"/vuln/115\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-127: Test 116: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/116"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_116=sf_116; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-127\",\"route\":\"/vuln/116\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-128: Test 117: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/117"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_117=sf_117; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-128\",\"route\":\"/vuln/117\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-129: Test 118: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/118"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_118=sf_118; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-129\",\"route\":\"/vuln/118\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-130: Test 119: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/119"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_119=sf_119; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-130\",\"route\":\"/vuln/119\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-131: Test 120: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/120"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_120=sf_120; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-131\",\"route\":\"/vuln/120\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-132: Test 121: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/121"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_121=sf_121; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-132\",\"route\":\"/vuln/121\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-133: Test 122: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/122"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_122=h_122; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_122=f_122; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-133\",\"route\":\"/vuln/122\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-134: Test 123: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/123"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_123=sf_123; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-134\",\"route\":\"/vuln/123\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-135: Test 124: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/124"] = {
        {"Set-Cookie: raw_124=r_124; Path=/"},
        "{\"test_id\":\"VULN-135\",\"route\":\"/vuln/124\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-136: Test 125: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/125"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_125=rd_125; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-136\",\"route\":\"/vuln/125\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-137: Test 126: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/126"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-137\",\"route\":\"/vuln/126\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-138: Test 127: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/127"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_127=bk_127; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-138\",\"route\":\"/vuln/127\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-139: Test 128: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/128"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_128=dbg_128; Path=/"},
        "{\"test_id\":\"VULN-139\",\"route\":\"/vuln/128\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-140: Test 129: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/129"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_129=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-140\",\"route\":\"/vuln/129\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-141: Test 130: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/130"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_130=tok_130; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-141\",\"route\":\"/vuln/130\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-142: Test 131: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/131"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_131=sec_131; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-142\",\"route\":\"/vuln/131\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-143: Test 132: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/132"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_132=pv_132; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-143\",\"route\":\"/vuln/132\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-144: Test 133: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/133"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_133=tr_133; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-144\",\"route\":\"/vuln/133\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-145: Test 134: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/134"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_134=lx_134; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-145\",\"route\":\"/vuln/134\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-146: Test 135: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/135"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_135=cr_135; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-146\",\"route\":\"/vuln/135\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-147: Test 136: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/136"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_136=sf_136; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-147\",\"route\":\"/vuln/136\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-148: Test 137: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/137"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_137=sf_137; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-148\",\"route\":\"/vuln/137\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-149: Test 138: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/138"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_138=sf_138; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-149\",\"route\":\"/vuln/138\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-150: Test 139: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/139"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_139=sf_139; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-150\",\"route\":\"/vuln/139\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-151: Test 140: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/140"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_140=sf_140; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-151\",\"route\":\"/vuln/140\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-152: Test 141: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/141"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_141=sf_141; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-152\",\"route\":\"/vuln/141\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-153: Test 142: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/142"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_142=h_142; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_142=f_142; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-153\",\"route\":\"/vuln/142\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-154: Test 143: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/143"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_143=sf_143; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-154\",\"route\":\"/vuln/143\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-155: Test 144: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/144"] = {
        {"Set-Cookie: raw_144=r_144; Path=/"},
        "{\"test_id\":\"VULN-155\",\"route\":\"/vuln/144\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-156: Test 145: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/145"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_145=rd_145; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-156\",\"route\":\"/vuln/145\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-157: Test 146: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/146"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-157\",\"route\":\"/vuln/146\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-158: Test 147: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/147"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_147=bk_147; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-158\",\"route\":\"/vuln/147\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-159: Test 148: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/148"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_148=dbg_148; Path=/"},
        "{\"test_id\":\"VULN-159\",\"route\":\"/vuln/148\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-160: Test 149: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/149"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_149=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-160\",\"route\":\"/vuln/149\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-161: Test 150: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/150"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_150=tok_150; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-161\",\"route\":\"/vuln/150\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-162: Test 151: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/151"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_151=sec_151; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-162\",\"route\":\"/vuln/151\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-163: Test 152: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/152"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_152=pv_152; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-163\",\"route\":\"/vuln/152\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-164: Test 153: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/153"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_153=tr_153; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-164\",\"route\":\"/vuln/153\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-165: Test 154: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/154"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_154=lx_154; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-165\",\"route\":\"/vuln/154\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-166: Test 155: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/155"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_155=cr_155; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-166\",\"route\":\"/vuln/155\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-167: Test 156: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/156"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_156=sf_156; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-167\",\"route\":\"/vuln/156\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-168: Test 157: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/157"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_157=sf_157; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-168\",\"route\":\"/vuln/157\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-169: Test 158: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/158"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_158=sf_158; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-169\",\"route\":\"/vuln/158\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-170: Test 159: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/159"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_159=sf_159; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-170\",\"route\":\"/vuln/159\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-171: Test 160: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/160"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_160=sf_160; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-171\",\"route\":\"/vuln/160\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-172: Test 161: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/161"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_161=sf_161; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-172\",\"route\":\"/vuln/161\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-173: Test 162: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/162"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_162=h_162; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_162=f_162; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-173\",\"route\":\"/vuln/162\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-174: Test 163: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/163"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_163=sf_163; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-174\",\"route\":\"/vuln/163\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-175: Test 164: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/164"] = {
        {"Set-Cookie: raw_164=r_164; Path=/"},
        "{\"test_id\":\"VULN-175\",\"route\":\"/vuln/164\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-176: Test 165: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/165"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_165=rd_165; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-176\",\"route\":\"/vuln/165\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-177: Test 166: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/166"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-177\",\"route\":\"/vuln/166\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-178: Test 167: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/167"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_167=bk_167; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-178\",\"route\":\"/vuln/167\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-179: Test 168: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/168"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_168=dbg_168; Path=/"},
        "{\"test_id\":\"VULN-179\",\"route\":\"/vuln/168\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-180: Test 169: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/169"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_169=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-180\",\"route\":\"/vuln/169\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-181: Test 170: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/170"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_170=tok_170; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-181\",\"route\":\"/vuln/170\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-182: Test 171: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/171"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_171=sec_171; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-182\",\"route\":\"/vuln/171\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-183: Test 172: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/172"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_172=pv_172; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-183\",\"route\":\"/vuln/172\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-184: Test 173: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/173"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_173=tr_173; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-184\",\"route\":\"/vuln/173\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-185: Test 174: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/174"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_174=lx_174; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-185\",\"route\":\"/vuln/174\",\"category\":\"Weak SameSite=Lax\"}"
    };
    // VULN-186: Test 175: Weak SameSite=None without Secure (CWE-614) (Expected: Weak SameSite=None without Secure (CWE-614))
    routes["/vuln/175"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: cross_175=cr_175; HttpOnly; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-186\",\"route\":\"/vuln/175\",\"category\":\"Weak SameSite=None without Secure (CWE-614)\"}"
    };
    // VULN-187: Test 176: Missing Content-Security-Policy (Expected: Missing Content-Security-Policy)
    routes["/vuln/176"] = {
        {"X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_176=sf_176; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-187\",\"route\":\"/vuln/176\",\"category\":\"Missing Content-Security-Policy\"}"
    };
    // VULN-188: Test 177: Empty Content-Security-Policy (Expected: Empty Content-Security-Policy)
    routes["/vuln/177"] = {
        {"Content-Security-Policy: ", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: safe_177=sf_177; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-188\",\"route\":\"/vuln/177\",\"category\":\"Empty Content-Security-Policy\"}"
    };
    // VULN-189: Test 178: Missing X-Content-Type-Options (Expected: Missing X-Content-Type-Options)
    routes["/vuln/178"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY", "Set-Cookie: safe_178=sf_178; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-189\",\"route\":\"/vuln/178\",\"category\":\"Missing X-Content-Type-Options\"}"
    };
    // VULN-190: Test 179: Invalid X-Content-Type-Options (Expected: Invalid X-Content-Type-Options)
    routes["/vuln/179"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: false", "X-Frame-Options: DENY", "Set-Cookie: safe_179=sf_179; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-190\",\"route\":\"/vuln/179\",\"category\":\"Invalid X-Content-Type-Options\"}"
    };
    // VULN-191: Test 180: Missing X-Frame-Options (Expected: Missing X-Frame-Options)
    routes["/vuln/180"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "Set-Cookie: safe_180=sf_180; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-191\",\"route\":\"/vuln/180\",\"category\":\"Missing X-Frame-Options\"}"
    };
    // VULN-192: Test 181: Invalid X-Frame-Options (Expected: Invalid X-Frame-Options)
    routes["/vuln/181"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: ALLOWALL", "Set-Cookie: safe_181=sf_181; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-192\",\"route\":\"/vuln/181\",\"category\":\"Invalid X-Frame-Options\"}"
    };
    // VULN-193: Test 182: Multi-Cookie Mixed Flaws (Expected: Multi-Cookie Mixed Flaws)
    routes["/vuln/182"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: hardened_182=h_182; HttpOnly; Secure; SameSite=Strict; Path=/", "Set-Cookie: flawed_182=f_182; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-193\",\"route\":\"/vuln/182\",\"category\":\"Multi-Cookie Mixed Flaws\"}"
    };
    // VULN-194: Test 183: Compound: Missing CSP + Missing XFO (Expected: Compound: Missing CSP + Missing XFO)
    routes["/vuln/183"] = {
        {"X-Content-Type-Options: nosniff", "Set-Cookie: safe_183=sf_183; HttpOnly; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-194\",\"route\":\"/vuln/183\",\"category\":\"Compound: Missing CSP + Missing XFO\"}"
    };
    // VULN-195: Test 184: Compound: Missing Headers + Insecure Cookie (Expected: Compound: Missing Headers + Insecure Cookie)
    routes["/vuln/184"] = {
        {"Set-Cookie: raw_184=r_184; Path=/"},
        "{\"test_id\":\"VULN-195\",\"route\":\"/vuln/184\",\"category\":\"Compound: Missing Headers + Insecure Cookie\"}"
    };
    // VULN-196: Test 185: Non-200 Status: 302 Redirect Insecure Cookie (Expected: Non-200 Status: 302 Redirect Insecure Cookie)
    routes["/vuln/185"] = {
        {"Location: /login", "Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: redir_tk_185=rd_185; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-196\",\"route\":\"/vuln/185\",\"category\":\"Non-200 Status: 302 Redirect Insecure Cookie\"}",
        "HTTP/1.1 302 Found"
    };
    // VULN-197: Test 186: Non-200 Status: 401 Unauthorized Missing CSP & XFO (Expected: Non-200 Status: 401 Unauthorized Missing CSP & XFO)
    routes["/vuln/186"] = {
        {"WWW-Authenticate: Bearer", "X-Content-Type-Options: nosniff"},
        "{\"test_id\":\"VULN-197\",\"route\":\"/vuln/186\",\"category\":\"Non-200 Status: 401 Unauthorized Missing CSP & XFO\"}",
        "HTTP/1.1 401 Unauthorized"
    };
    // VULN-198: Test 187: Non-200 Status: 403 Forbidden Missing Secure (CWE-614) (Expected: Non-200 Status: 403 Forbidden Missing Secure (CWE-614))
    routes["/vuln/187"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: block_tk_187=bk_187; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-198\",\"route\":\"/vuln/187\",\"category\":\"Non-200 Status: 403 Forbidden Missing Secure (CWE-614)\"}",
        "HTTP/1.1 403 Forbidden"
    };
    // VULN-199: Test 188: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly (Expected: Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly)
    routes["/vuln/188"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: err_debug_188=dbg_188; Path=/"},
        "{\"test_id\":\"VULN-199\",\"route\":\"/vuln/188\",\"category\":\"Non-200 Status: 500 Server Error Debug Cookie Missing HttpOnly\"}",
        "HTTP/1.1 500 Internal Server Error"
    };
    // VULN-200: Test 189: Edge Case: Trailing spaces & malformed attributes (Expected: Edge Case: Trailing spaces & malformed attributes)
    routes["/vuln/189"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: edge_189=val; httponly=0; secure=0; SameSite=None; Path=/"},
        "{\"test_id\":\"VULN-200\",\"route\":\"/vuln/189\",\"category\":\"Edge Case: Trailing spaces & malformed attributes\"}"
    };
    // VULN-201: Test 190: Missing HttpOnly (CWE-1004) (Expected: Missing HttpOnly (CWE-1004))
    routes["/vuln/190"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: sess_190=tok_190; Secure; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-201\",\"route\":\"/vuln/190\",\"category\":\"Missing HttpOnly (CWE-1004)\"}"
    };
    // VULN-202: Test 191: Missing Secure (CWE-614) (Expected: Missing Secure (CWE-614))
    routes["/vuln/191"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: SAMEORIGIN", "Set-Cookie: cred_191=sec_191; HttpOnly; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-202\",\"route\":\"/vuln/191\",\"category\":\"Missing Secure (CWE-614)\"}"
    };
    // VULN-203: Test 192: Missing HttpOnly & Secure (CWE-1004, CWE-614) (Expected: Missing HttpOnly & Secure (CWE-1004, CWE-614))
    routes["/vuln/192"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: priv_192=pv_192; SameSite=Strict; Path=/"},
        "{\"test_id\":\"VULN-203\",\"route\":\"/vuln/192\",\"category\":\"Missing HttpOnly & Secure (CWE-1004, CWE-614)\"}"
    };
    // VULN-204: Test 193: Missing SameSite (Expected: Missing SameSite)
    routes["/vuln/193"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: track_193=tr_193; HttpOnly; Secure; Path=/"},
        "{\"test_id\":\"VULN-204\",\"route\":\"/vuln/193\",\"category\":\"Missing SameSite\"}"
    };
    // VULN-205: Test 194: Weak SameSite=Lax (Expected: Weak SameSite=Lax)
    routes["/vuln/194"] = {
        {"Content-Security-Policy: default-src 'self'", "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY", "Set-Cookie: lax_sid_194=lx_194; HttpOnly; Secure; SameSite=Lax; Path=/"},
        "{\"test_id\":\"VULN-205\",\"route\":\"/vuln/194\",\"category\":\"Weak SameSite=Lax\"}"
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

    std::cout << "Vulnerable test server listening on 127.0.0.1:" << port << std::endl;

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
