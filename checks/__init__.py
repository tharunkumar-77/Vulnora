"""
checks package - Modular security audit checks for Python DAST.
"""

from checks.base import BaseCheck
from checks.cookies import CookieSecurityCheck, is_cookie_deletion, evaluate_cookie
from checks.headers import SecurityHeadersCheck
from checks.cors import CorsMisconfigCheck
from checks.open_redirect import OpenRedirectCheck
from checks.reflected_xss import ReflectedXssCheck

ALL_CHECKS = [
    CookieSecurityCheck(),
    SecurityHeadersCheck(),
    CorsMisconfigCheck(),
    OpenRedirectCheck(),
    ReflectedXssCheck()
]

__all__ = [
    "BaseCheck",
    "CookieSecurityCheck",
    "SecurityHeadersCheck",
    "CorsMisconfigCheck",
    "OpenRedirectCheck",
    "ReflectedXssCheck",
    "ALL_CHECKS",
    "is_cookie_deletion",
    "evaluate_cookie"
]
