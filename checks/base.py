"""
checks/base.py - Abstract base class for security audit checks.
"""

from abc import ABC, abstractmethod


class BaseCheck(ABC):
    id: str = ""
    mode: str = "passive"  # "passive" or "active"

    @abstractmethod
    def analyze(self, route_evidence: dict) -> list[dict]:
        """
        Analyze route evidence and return a list of finding dicts.
        Each finding dict should have:
            rule: str
            cwe: str or None
            severity: str ("HIGH", "MEDIUM", "LOW", "INFO")
            detail: str
            (optional) cookie_name: str
        """
        pass
