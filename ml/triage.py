"""Advisory annotations only. Scoring never changes the audit evidence or severity."""
import hashlib
import io
import math
import os
from pathlib import Path

from ml.features import FEATURE_COLUMNS, extract_finding_features

MODEL_PATH = Path(__file__).with_name("triage_local.joblib")
SCHEMA = 2
THRESHOLD = 0.55

ACTIVE_RULES = {
    "cors_arbitrary_origin_credentials",
    "cors_arbitrary_origin",
    "cors_wildcard_credentials",
    "open_redirect",
    "reflected_xss",
}
ACTIVE_CWES = {"CWE-942", "CWE-601", "CWE-79"}


class TriageEngine:
    """Load only a locally trusted model and abstain on failures."""

    def __init__(self, model_path=MODEL_PATH):
        self.model_path = Path(model_path)
        self.model = None
        self.threshold = THRESHOLD
        self.state = self._load_model()

    def _load_model(self):
        # joblib uses pickle. Verify exactly the bytes to deserialize against an
        # operator-provided digest, never a checksum shipped with the artifact.
        expected = os.environ.get("VULNORA_MODEL_SHA256", "").strip().lower()
        if not expected:
            return "not_configured"
        try:
            payload = self.model_path.read_bytes()
        except OSError:
            return "unavailable"
        if hashlib.sha256(payload).hexdigest() != expected:
            return "digest_mismatch"
        try:
            import joblib

            artifact = joblib.load(io.BytesIO(payload))
            model = artifact["model"]
            if (artifact["schema"] != SCHEMA or artifact["feature_columns"] != FEATURE_COLUMNS
                    or artifact["threshold"] != THRESHOLD or artifact["data_audit"]["blockers"]
                    or model.n_features_in_ != len(FEATURE_COLUMNS)
                    or list(model.classes_) != [0, 1]):
                return "incompatible"
            self.model = model
        except Exception:
            return "invalid_model"
        return "ready"

    def is_passive_finding(self, finding):
        return finding.get("rule") not in ACTIVE_RULES and finding.get("cwe") not in ACTIVE_CWES

    def score_finding(self, finding, route_evidence):
        finding.setdefault("original_severity", finding.get("severity"))
        finding.update(confidence=None, triage_status="UNSCORED", triage_source=self.state)
        if self.is_passive_finding(finding):
            finding.update(triage_status="RULE_ONLY", triage_source="deterministic")
        elif self.model is not None:
            try:
                vector = extract_finding_features(finding, route_evidence)
                score = float(self.model.predict_proba([vector])[0][1])
                if not math.isfinite(score) or not 0 <= score <= 1:
                    raise ValueError("invalid probability")
                finding.update(confidence=score, triage_source="ml",
                               triage_status="SCORED" if score >= self.threshold else "BELOW_THRESHOLD")
            except Exception:
                finding["triage_source"] = "scoring_error"
        return finding
