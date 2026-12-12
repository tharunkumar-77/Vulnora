"""
checks/cookies.py - Cookie security check (HttpOnly, Secure, SameSite, Expiration).
"""

from datetime import datetime, timezone
import email.utils
from checks.base import BaseCheck


def is_cookie_deletion(attrs: set, attr_values: dict) -> bool:
    """
    Check if a Set-Cookie header represents a deletion/expiration.
    e.g., Max-Age <= 0 or Expires in the past.
    """
    if "max-age" in attr_values:
        try:
            val = int(attr_values["max-age"].strip("\"'"))
            if val <= 0:
                return True
        except ValueError:
            pass

    if "expires" in attr_values:
        expires_str = attr_values["expires"].strip("\"'")
        try:
            exp_dt = email.utils.parsedate_to_datetime(expires_str)
            if exp_dt:
                now_dt = datetime.now(timezone.utc)
                if exp_dt < now_dt:
                    return True
        except Exception:
            # Fallback simple year check
            if "1970" in expires_str or "1969" in expires_str:
                return True

    return False


def evaluate_cookie(cookie_header: str) -> tuple[list[dict], bool, str]:
    """
    Evaluate a single Set-Cookie string.
    Returns (findings_list, is_deletion, cookie_name).
    """
    findings = []
    parts = [p.strip() for p in cookie_header.split(";") if p.strip()]
    if not parts:
        return findings, False, ""

    name_part = parts[0]
    cookie_name = name_part.split("=")[0].strip() if "=" in name_part else name_part

    attrs = set()
    attr_values = {}

    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            k_low = k.strip().lower()
            v_low = v.strip().lower()
            attrs.add(k_low)
            attr_values[k_low] = v.strip()
        else:
            k_low = p.strip().lower()
            attrs.add(k_low)
            attr_values[k_low] = ""

    # Check deletion
    if is_cookie_deletion(attrs, attr_values):
        return findings, True, cookie_name

    # Check HttpOnly (CWE-1004, HIGH)
    if "httponly" not in attrs:
        findings.append({
            "rule": "cookie_httponly",
            "cwe": "CWE-1004",
            "severity": "HIGH",
            "cookie_name": cookie_name,
            "detail": f"Cookie '{cookie_name}' missing HttpOnly attribute"
        })

    # Check Secure (CWE-614, HIGH)
    if "secure" not in attrs:
        findings.append({
            "rule": "cookie_secure",
            "cwe": "CWE-614",
            "severity": "HIGH",
            "cookie_name": cookie_name,
            "detail": f"Cookie '{cookie_name}' missing Secure attribute"
        })

    # Check SameSite (No CWE, MEDIUM; expects Strict)
    if "samesite" not in attrs:
        findings.append({
            "rule": "cookie_samesite",
            "cwe": None,
            "severity": "MEDIUM",
            "cookie_name": cookie_name,
            "detail": f"Cookie '{cookie_name}' missing SameSite attribute (expected Strict)"
        })
    else:
        s_val = attr_values.get("samesite", "").lower()
        if s_val != "strict":
            findings.append({
                "rule": "cookie_samesite",
                "cwe": None,
                "severity": "MEDIUM",
                "cookie_name": cookie_name,
                "detail": f"Cookie '{cookie_name}' has weak SameSite='{s_val}' (expected Strict)"
            })

    return findings, False, cookie_name


class CookieSecurityCheck(BaseCheck):
    id = "cookie_security"
    mode = "passive"

    def analyze(self, route_evidence: dict) -> list[dict]:
        findings = []
        set_cookies = route_evidence.get("set_cookies")
        if set_cookies is None:
            # Extract from raw headers if not provided
            raw_headers = route_evidence.get("headers", [])
            set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]

        for c_header in set_cookies:
            c_findings, is_del, _ = evaluate_cookie(c_header)
            if not is_del:
                findings.extend(c_findings)

        return findings
