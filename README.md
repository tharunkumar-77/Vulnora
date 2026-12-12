# C++ HTTP DAST Pipeline & Security Audit Framework

A lightweight, self-contained Dynamic Application Security Testing (DAST) framework designed to compile arbitrary C++ HTTP server applications, launch them in isolated environments on ephemeral ports, dynamically discover routes (via static source extraction and crawling), probe endpoints over raw HTTP, and audit response headers and cookie configurations against industry standards (**CWE-614**, **CWE-1004**, and OWASP recommended headers).

---

## Key Features

- **Zero External Python Dependencies**: Built entirely with Python's standard library (`http.client`, `socket`, `subprocess`, `argparse`, `json`, etc.). No `pip install` required.
- **Cross-Platform C++ Server Support**: Zero external C++ dependencies. Uses raw sockets compatible with both Windows (`winsock2.h`, `-lws2_32`) and POSIX systems (`sys/socket.h`). Auto-detects `clang++` and `g++`.
- **Decoupled Architecture**:
  - `pipeline.py`: Handles compilation, ephemeral port binding, server lifecycle, route discovery, HTTP probing, and raw evidence capture.
  - `audit.py`: Independent rule engine that evaluates security findings, generates terminal tables, and writes structured JSON reports. Can re-audit saved evidence without recompiling or relaunching servers.
- **High-Coverage Test Suite (400+ Routes)**:
  - `test/vulnerable.cpp`: **205 distinct vulnerable test cases** spanning 20+ vulnerability categories (100% flaw detection rate).
  - `test/secure.cpp`: **205 hardened test cases** testing attribute order permutations, casing variations, multi-cookie configurations, and deletion semantics (0% false positive rate).
  - Realistic targets: `test/orders.cpp`, `test/custom_vulnerable_shop.cpp`, `test/custom_secure_shop.cpp`, `test/custom_mixed_server.cpp`, and `test/custom_edge_server.cpp`.
- **Automated Graceful Teardown**: Automatically handles server shutdown via `/shutdown` endpoints with process termination fallbacks.

---

## Security Audit Rules & CWE Coverage

| Rule Name | Target | Standard / Severity | Expected Configuration |
| :--- | :--- | :--- | :--- |
| `cookie_httponly` | `Set-Cookie` | **CWE-1004** (HIGH) | `HttpOnly` flag present to prevent script access. |
| `cookie_secure` | `Set-Cookie` | **CWE-614** (HIGH) | `Secure` flag present for transport security. |
| `cookie_samesite` | `Set-Cookie` | Best Practice (MEDIUM) | `SameSite=Strict` (flags weak `Lax`, `None`, or missing). |
| `csp_missing` / `csp_empty` | Headers | Best Practice (MEDIUM) | Non-empty `Content-Security-Policy` header. |
| `xcto_missing` / `xcto_invalid` | Headers | Best Practice (LOW) | `X-Content-Type-Options: nosniff`. |
| `xfo_missing` / `xfo_invalid` | Headers | Best Practice (MEDIUM) | `X-Frame-Options: DENY` or `SAMEORIGIN`. |
| *Cookie Deletions* | `Set-Cookie` | Safe Exemption | Cookies with `Max-Age=0` or past `Expires` dates are handled without false positives. |

---

## Project Structure

```text
├── pipeline.py                # Main DAST collection, compilation, and probing engine
├── audit.py                   # Rule engine, terminal renderer, and JSON reporter
├── REPORT.txt                 # Detailed architecture and implementation report
├── README.md                  # Project overview and documentation
├── test/                      # C++ HTTP test servers
│   ├── vulnerable.cpp         # 205 vulnerable test cases (100% vulnerability rate)
│   ├── secure.cpp             # 205 secure test cases (0% false positive rate)
│   ├── mixed_500.cpp          # 500 test cases (250 secure + 250 vulnerable balanced benchmark)
│   ├── orders.cpp             # Realistic e-commerce store test target
│   ├── custom_vulnerable_shop.cpp # Complex vulnerable e-commerce server (23 routes)
│   ├── custom_secure_shop.cpp     # Complex hardened e-commerce server (23 routes)
│   ├── custom_mixed_server.cpp    # Mixed security server (14 routes)
│   └── custom_edge_server.cpp     # Edge-case server (empty body, 204, long headers)
└── reports/                   # Auto-generated JSON scan reports and raw evidence
    ├── raw_<target>_<timestamp>.json
    ├── report_<target>_<timestamp>.json
    └── latest.json            # Symlink / copy of the latest audit report
```

---

## Prerequisites

1. **Python**: Python 3.8+
2. **C++ Compiler**:
   - **Windows**: Clang++ (LLVM) or MinGW GCC (`clang++` or `g++`)
   - **Linux / macOS**: `clang++` or `g++`

---

## Usage

### 1. Basic Scan

Scan any C++ source file directly:

```bash
python pipeline.py test/orders.cpp
```

### 2. Verify Benchmark Suites

Run the 205-route benchmark suites:

```bash
# Verify 205 vulnerable test vectors (Expect 100% VULNERABLE detection)
python pipeline.py test/vulnerable.cpp

# Verify 205 hardened test vectors (Expect 100% PASS / 0 false positives)
python pipeline.py test/secure.cpp

# Run the 500-route balanced benchmark (250 Secure + 250 Vulnerable)
python pipeline.py test/mixed_500.cpp
```

### 3. Scan Multiple Files or an Entire Directory

Scan every `.cpp` test server in a directory:

```bash
python pipeline.py test/
```

### 4. Advanced CLI Options

```bash
# Enable built-in route wordlist discovery (opt-in)
python pipeline.py test/orders.cpp --wordlist

# Display 404 NOT_FOUND routes in the results table
python pipeline.py test/orders.cpp --show-404

# Specify custom routes to probe
python pipeline.py test/orders.cpp --routes /cart /checkout /api/v1/user

# Read route list from a text file
python pipeline.py test/orders.cpp --routes-file routes.txt

# Specify port binding mode: arg (default, argv[1]), env (PORT env var), or none (fixed port)
python pipeline.py target.cpp --port-mode env

# Pass custom compiler / linker flags
python pipeline.py target.cpp --std c++20 --cxxflags "-O2" --libs "-lws2_32"
```

### 5. Standalone Re-Auditing (No Recompilation)

Re-evaluate or review any previously generated raw evidence capture or report:

```bash
# Re-audit the latest scan
python audit.py reports/latest.json

# Re-audit a specific historical raw evidence file
python audit.py reports/raw_orders_20261126_103917.json
```

---

## Sample Terminal Output

```text
[*] Processing target: orders.cpp (D:\Tharun\Python\New dast\test\orders.cpp)
[+] Compiling with C:\Program Files\LLVM\bin\clang++.EXE (c++17)...
[+] Launching server process on port 59338 (mode: arg)...
[+] Initial route discovery: 5 route(s)
[+] Raw evidence saved to reports\raw_orders_20261126_103917.json

======================================================================================================
Target :: Route                                                        | Status         | Severity    
------------------------------------------------------------------------------------------------------
orders.cpp :: /                                                        | VULNERABLE     | HIGH        
orders.cpp :: /api/orders                                              | VULNERABLE     | MEDIUM      
orders.cpp :: /cart                                                    | VULNERABLE     | HIGH        
orders.cpp :: /checkout                                                | VULNERABLE     | MEDIUM      
orders.cpp :: /track                                                   | PASS           | NONE        
======================================================================================================

FINDINGS DETAIL - orders.cpp
--------------------------------------------------------------------------------

Route: / (HTTP 200)
  1. [HIGH] cookie_httponly (CWE-1004) [Cookie: shop_sid]: Cookie 'shop_sid' missing HttpOnly attribute

Route: /api/orders (HTTP 200)
  1. [MEDIUM] xfo_invalid: Invalid X-Frame-Options value: 'ALLOWALL' (expected 'DENY' or 'SAMEORIGIN')

Route: /cart (HTTP 200)
  1. [HIGH] cookie_secure (CWE-614) [Cookie: cart_id]: Cookie 'cart_id' missing Secure attribute

Route: /checkout (HTTP 200)
  1. [MEDIUM] csp_missing: Missing Content-Security-Policy header

AUDIT SUMMARY: orders.cpp
---------------------------------------------
Verdict                   : VULNERABLE
Discovered Routes         : 5
Probed Routes             : 5
PASS Routes               : 1
VULNERABLE Routes         : 4
NOT_FOUND Routes (404)    : 0
ERROR Routes              : 0
Findings by Severity      : HIGH=2, MEDIUM=2, LOW=0
Findings by CWE           : CWE-1004: 1, CWE-614: 1
Duration                  : 6.117s
---------------------------------------------

[+] Audit report written to reports\report_orders_20261126_103917.json and reports\latest.json
```

---

## JSON Report Structure

Each scan produces structured JSON reports in `reports/`:

```json
{
  "metadata": {
    "target_name": "orders.cpp",
    "timestamp_iso": "2026-11-26T10:39:17Z",
    "compiler": "clang++",
    "verdict": "VULNERABLE"
  },
  "summary": {
    "verdict": "VULNERABLE",
    "discovered_routes": 5,
    "probed_routes": 5,
    "pass": 1,
    "vulnerable": 4,
    "not_found": 0,
    "error": 0,
    "severity_counts": { "HIGH": 2, "MEDIUM": 2, "LOW": 0 },
    "cwe_counts": { "CWE-1004": 1, "CWE-614": 1 }
  },
  "routes": [
    {
      "endpoint": "/",
      "status_code": 200,
      "status": "VULNERABLE",
      "highest_severity": "HIGH",
      "findings": [
        {
          "rule": "cookie_httponly",
          "cwe": "CWE-1004",
          "severity": "HIGH",
          "cookie_name": "shop_sid",
          "detail": "Cookie 'shop_sid' missing HttpOnly attribute"
        }
      ]
    }
  ]
}
```

---

## License

MIT License. Designed for security evaluation, automated CI/CD security gating, and DAST benchmarking.
