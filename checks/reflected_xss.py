"""
checks/reflected_xss.py - Active Reflected XSS vulnerability check (CWE-79).
"""

from checks.base import BaseCheck


class ReflectedXssCheck(BaseCheck):
    id = "reflected_xss"
    mode = "active"

    def analyze(self, route_evidence: dict) -> list[dict]:
        findings = []
        probes = route_evidence.get("active_probes", {}).get("reflected_xss", [])
        if not probes:
            return findings

        for item in probes:
            if item.get("error"):
                continue

            content_type = (item.get("content_type") or "").lower()
            # Only flag when content_type indicates HTML (ignore JSON, text/plain, etc.)
            if not ("text/html" in content_type or "application/xhtml+xml" in content_type):
                continue

            if not item.get("token_reflected", False):
                continue

            unescaped_chars = item.get("unescaped_chars", [])
            # Must contain at least '<' OR both '"' and "'"
            has_dangerous = ("<" in unescaped_chars) or ('"' in unescaped_chars and "'" in unescaped_chars)
            if not has_dangerous:
                continue

            param_name = item.get("param", "unknown")
            snippet = item.get("snippet", "")
            chars_str = ", ".join(repr(c) for c in unescaped_chars)
            detail = f"Reflected XSS via parameter '{param_name}' with unescaped metacharacters [{chars_str}]"
            if snippet:
                detail += f" near snippet: {snippet}"

            findings.append({
                "rule": "reflected_xss",
                "cwe": "CWE-79",
                "severity": "HIGH",
                "param": param_name,
                "detail": detail
            })

        return findings
