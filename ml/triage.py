"""
ml/triage.py - Machine learning triage engine for scoring DAST vulnerability findings.
Applies deterministic bypass for passive checks and ML scoring for active probes.
"""

import sys
from pathlib import Path

project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from typing import Any, Dict, Optional
import joblib

from ml.features import extract_finding_features


PASSIVE_RULE_PREFIXES = ("cookie_", "csp_", "xcto_", "xfo_", "hsts_")
ACTIVE_RULES = {
    "cors_arbitrary_origin_credentials",
    "cors_arbitrary_origin",
    "cors_wildcard_credentials",
    "open_redirect",
    "reflected_xss",
}
ACTIVE_CWES = {"CWE-942", "CWE-601", "CWE-79"}


class TriageEngine:
    """
    ML Triage Engine that annotates vulnerability findings with confidence scores
    and triage status, filtering likely false positives while preserving deterministic
    rules for passive header and cookie checks.
    """

    def __init__(self, model_path: str = "ml/triage_model.joblib", threshold: float = 0.55):
        self.model_path = Path(model_path)
        self.threshold = threshold
        self.model: Optional[Any] = None
        self.feature_columns: Optional[list] = None
        self._load_model()

    def _load_model(self) -> None:
        if not self.model_path.is_file():
            self.model = None
            return

        try:
            artifact = joblib.load(self.model_path)
            if isinstance(artifact, dict):
                self.model = artifact.get("model")
                self.feature_columns = artifact.get("feature_columns")
                self.threshold = artifact.get("threshold", self.threshold)
            else:
                self.model = artifact
        except Exception:
            self.model = None

    def is_passive_finding(self, finding: Dict[str, Any]) -> bool:
        rule = str(finding.get("rule", ""))
        cwe = str(finding.get("cwe", ""))

        if rule in ACTIVE_RULES or cwe in ACTIVE_CWES:
            return False
        for prefix in PASSIVE_RULE_PREFIXES:
            if rule.startswith(prefix):
                return True
        return True

    def score_finding(self, finding: Dict[str, Any], route_evidence: Dict[str, Any]) -> Dict[str, Any]:
        """
        Score a finding against route evidence.
        - Deterministic bypass for passive checks: confidence=1.0, status="CONFIRMED".
        - ML scoring for active checks: confidence >= 0.55 -> CONFIRMED, < 0.55 -> LIKELY_FP.
        - Graceful fallback to UNSCORED if model is missing.
        """
        # 1. Deterministic bypass for passive checks
        if self.is_passive_finding(finding):
            finding["confidence"] = 1.0
            finding["triage_status"] = "CONFIRMED"
            finding["triage_source"] = "deterministic"
            finding.setdefault("original_severity", finding.get("severity", "LOW"))
            return finding

        # 2. Active checks scoring
        original_sev = finding.get("severity", "LOW")
        finding.setdefault("original_severity", original_sev)

        if self.model is None:
            finding["confidence"] = None
            finding["triage_status"] = "UNSCORED"
            finding["triage_source"] = "unscored"
            return finding

        try:
            vec = extract_finding_features(finding, route_evidence)
            probs = self.model.predict_proba([vec])[0]

            if hasattr(self.model, "classes_") and 1 in self.model.classes_:
                class_idx = list(self.model.classes_).index(1)
                prob_tp = float(probs[class_idx])
            else:
                prob_tp = float(probs[1]) if len(probs) > 1 else float(probs[0])

            confidence = round(prob_tp, 4)
            finding["confidence"] = confidence
            finding["triage_source"] = "ml"

            if confidence >= self.threshold:
                finding["triage_status"] = "CONFIRMED"
            else:
                finding["triage_status"] = "LIKELY_FP"
                finding["severity"] = "INFO"

        except Exception as e:
            finding["confidence"] = None
            finding["triage_status"] = "UNSCORED"
            finding["triage_source"] = f"error: {e}"

        return finding
