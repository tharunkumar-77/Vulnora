"""
checks/headers.py - Security headers check (CSP, X-Content-Type-Options, X-Frame-Options, HSTS).
"""

from checks.base import BaseCheck


class SecurityHeadersCheck(BaseCheck):
    id = "security_headers"
    mode = "passive"

    def analyze(self, route_evidence: dict) -> list[dict]:
        findings = []

        # Build case-insensitive header map
        header_map = route_evidence.get("header_map")
        if header_map is None:
            raw_headers = route_evidence.get("headers", [])
            header_map = {}
            for k, v in raw_headers:
                header_map.setdefault(k.lower(), []).append(v)

        # 1. Content-Security-Policy (MEDIUM)
        csp_vals = header_map.get("content-security-policy", [])
        if not csp_vals:
            findings.append({
                "rule": "csp_missing",
                "cwe": None,
                "severity": "MEDIUM",
                "detail": "Missing Content-Security-Policy header"
            })
        else:
            combined = "".join(csp_vals).strip()
            if not combined:
                findings.append({
                    "rule": "csp_empty",
                    "cwe": None,
                    "severity": "MEDIUM",
                    "detail": "Empty Content-Security-Policy header"
                })

        # 2. X-Content-Type-Options (LOW)
        xcto_vals = header_map.get("x-content-type-options", [])
        if not xcto_vals:
            findings.append({
                "rule": "xcto_missing",
                "cwe": None,
                "severity": "LOW",
                "detail": "Missing X-Content-Type-Options header"
            })
        else:
            val = xcto_vals[0].strip().lower()
            if val != "nosniff":
                findings.append({
                    "rule": "xcto_invalid",
                    "cwe": None,
                    "severity": "LOW",
                    "detail": f"Invalid X-Content-Type-Options value: '{val}' (expected 'nosniff')"
                })

        # 3. X-Frame-Options (MEDIUM)
        xfo_vals = header_map.get("x-frame-options", [])
        if not xfo_vals:
            findings.append({
                "rule": "xfo_missing",
                "cwe": None,
                "severity": "MEDIUM",
                "detail": "Missing X-Frame-Options header"
            })
        else:
            val = xfo_vals[0].strip().upper()
            if val not in ("DENY", "SAMEORIGIN"):
                findings.append({
                    "rule": "xfo_invalid",
                    "cwe": None,
                    "severity": "MEDIUM",
                    "detail": f"Invalid X-Frame-Options value: '{val}' (expected 'DENY' or 'SAMEORIGIN')"
                })

        # 4. Strict-Transport-Security (HSTS) on HTTPS (CWE-319, MEDIUM)
        scheme = route_evidence.get("scheme", "").lower()
        if scheme == "https":
            hsts_vals = header_map.get("strict-transport-security", [])
            if not hsts_vals or not "".join(hsts_vals).strip():
                findings.append({
                    "rule": "hsts_missing",
                    "cwe": "CWE-319",
                    "severity": "MEDIUM",
                    "detail": "Missing Strict-Transport-Security header on HTTPS endpoint"
                })

        return findings
