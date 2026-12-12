"""
checks/cors.py - Active CORS misconfiguration check (CWE-942).
"""

from checks.base import BaseCheck


class CorsMisconfigCheck(BaseCheck):
    id = "cors_misconfig"
    mode = "active"

    def analyze(self, route_evidence: dict) -> list[dict]:
        findings = []
        cors_probe = route_evidence.get("active_probes", {}).get("cors")
        if not cors_probe:
            return findings

        # Check if probe produced an error or failed to respond
        if cors_probe.get("error") or cors_probe.get("status_code", 0) == 0:
            return findings

        headers = cors_probe.get("headers", [])
        header_map = {}
        if isinstance(headers, dict):
            for k, v in headers.items():
                header_map[k.lower()] = v if isinstance(v, str) else (v[0] if v else "")
        else:
            for k, v in headers:
                header_map[k.lower()] = v

        acao = header_map.get("access-control-allow-origin", "").strip()
        acac = header_map.get("access-control-allow-credentials", "").strip().lower()

        probe_origin = "https://evil-dast-test.invalid"

        # 1. Arbitrary Origin with Credentials (CWE-942, HIGH)
        if acao == probe_origin and acac == "true":
            findings.append({
                "rule": "cors_arbitrary_origin_credentials",
                "cwe": "CWE-942",
                "severity": "HIGH",
                "detail": f"CORS reflects arbitrary origin '{probe_origin}' with Access-Control-Allow-Credentials: true"
            })
        # 2. Arbitrary Origin without Credentials (CWE-942, MEDIUM)
        elif acao == probe_origin:
            findings.append({
                "rule": "cors_arbitrary_origin",
                "cwe": "CWE-942",
                "severity": "MEDIUM",
                "detail": f"CORS reflects arbitrary origin '{probe_origin}'"
            })
        # 3. Wildcard with Credentials (CWE-942, HIGH)
        elif acao == "*" and acac == "true":
            findings.append({
                "rule": "cors_wildcard_credentials",
                "cwe": "CWE-942",
                "severity": "HIGH",
                "detail": "CORS allows wildcard origin '*' with Access-Control-Allow-Credentials: true"
            })

        return findings
