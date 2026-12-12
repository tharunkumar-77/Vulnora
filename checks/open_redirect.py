"""
checks/open_redirect.py - Active Open Redirect vulnerability check (CWE-601).
"""

import urllib.parse
from checks.base import BaseCheck


class OpenRedirectCheck(BaseCheck):
    id = "open_redirect"
    mode = "active"

    def analyze(self, route_evidence: dict) -> list[dict]:
        findings = []
        probes = route_evidence.get("active_probes", {}).get("open_redirect", [])
        if not probes:
            return findings

        target_host = "evil-dast-redirect.invalid"

        for item in probes:
            if item.get("error"):
                continue

            status_code = item.get("status_code", 0)
            if status_code not in (301, 302, 303, 307, 308):
                continue

            loc = item.get("location", "").strip()
            if not loc:
                continue

            # Check if location redirects to evil target
            is_redirect_to_evil = False
            if loc.startswith(f"//{target_host}") or loc.startswith(f"https://{target_host}") or loc.startswith(f"http://{target_host}"):
                is_redirect_to_evil = True
            else:
                try:
                    parsed = urllib.parse.urlsplit(loc)
                    hostname = (parsed.hostname or "").lower()
                    if hostname == target_host:
                        is_redirect_to_evil = True
                except Exception:
                    pass

            if is_redirect_to_evil:
                param_name = item.get("param", "unknown")
                findings.append({
                    "rule": "open_redirect",
                    "cwe": "CWE-601",
                    "severity": "MEDIUM",
                    "param": param_name,
                    "detail": f"Open redirect via parameter '{param_name}' to '{loc}' (HTTP {status_code})"
                })

        return findings
