"""
ml/features.py - Shared feature extractor for DAST ML false-positive triage.
Ensures identical feature ordering and transformation across training and inference.
"""

from typing import Any, Dict, List, Union


FEATURE_COLUMNS: List[str] = [
    "probe_type_cors",
    "probe_type_open_redirect",
    "probe_type_reflected_xss",
    "baseline_status",
    "probe_status",
    "status_delta",
    "content_type_html",
    "content_type_json",
    "content_type_text",
    "content_type_other",
    "baseline_body_len",
    "token_reflected",
    "unescaped_char_count",
    "acao_reflected",
    "acac_true",
    "location_host_match",
]


def categorize_content_type(ct_str: str) -> str:
    """Categorize Content-Type header string into one of: html, json, text, other."""
    if not ct_str:
        return "other"
    ct = str(ct_str).lower()
    if "html" in ct or "xhtml" in ct:
        return "html"
    if "json" in ct:
        return "json"
    if "text" in ct:
        return "text"
    return "other"


def extract_raw_features_from_evidence(finding: Dict[str, Any], route_evidence: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract raw feature attributes from a finding and its associated route evidence.
    """
    rule = finding.get("rule", "")
    cwe = finding.get("cwe", "")
    param = finding.get("param", "")

    # Identify probe type
    if rule.startswith("cors_") or cwe == "CWE-942":
        probe_type = "cors"
    elif rule == "open_redirect" or cwe == "CWE-601":
        probe_type = "open_redirect"
    elif rule == "reflected_xss" or cwe == "CWE-79":
        probe_type = "reflected_xss"
    else:
        probe_type = "other"

    baseline_status = int(route_evidence.get("status_code", 0) or 0)
    baseline_ct = route_evidence.get("content_type", "")
    baseline_body_len = int(route_evidence.get("body_length", 0) or 0)
    probes = route_evidence.get("active_probes", {})

    probe_status = 0
    status_delta = 0
    ct_cat = categorize_content_type(baseline_ct)
    token_reflected = 0
    unescaped_char_count = 0
    acao_reflected = 0
    acac_true = 0
    location_host_match = 0

    if probe_type == "cors":
        cors_probe = probes.get("cors", {})
        if isinstance(cors_probe, dict):
            probe_status = int(cors_probe.get("status_code", 0) or 0)
            status_delta = (probe_status - baseline_status) if (probe_status and baseline_status) else 0

            headers = cors_probe.get("headers", [])
            h_map = {}
            if isinstance(headers, dict):
                h_map = {k.lower(): v for k, v in headers.items()}
            else:
                for k, v in headers:
                    h_map[k.lower()] = v

            acao = h_map.get("access-control-allow-origin", "").strip()
            acac = h_map.get("access-control-allow-credentials", "").strip().lower()

            if "evil-dast-test.invalid" in acao:
                acao_reflected = 1
            if acac == "true":
                acac_true = 1

            if h_map.get("content-type"):
                ct_cat = categorize_content_type(h_map.get("content-type"))

    elif probe_type == "open_redirect":
        redir_probes = probes.get("open_redirect", [])
        matched = None
        if isinstance(redir_probes, list):
            for item in redir_probes:
                if param and item.get("param") == param:
                    matched = item
                    break
            if not matched and redir_probes:
                matched = redir_probes[0]
        elif isinstance(redir_probes, dict):
            matched = redir_probes

        if matched:
            probe_status = int(matched.get("status_code", 0) or 0)
            status_delta = (probe_status - baseline_status) if (probe_status and baseline_status) else 0
            loc = matched.get("location", "")
            if "evil-dast-redirect.invalid" in loc:
                location_host_match = 1

    elif probe_type == "reflected_xss":
        xss_probes = probes.get("reflected_xss", [])
        matched = None
        if isinstance(xss_probes, list):
            for item in xss_probes:
                if param and item.get("param") == param:
                    matched = item
                    break
            if not matched and xss_probes:
                matched = xss_probes[0]
        elif isinstance(xss_probes, dict):
            matched = xss_probes

        if matched:
            probe_status = int(matched.get("status_code", 0) or 0)
            status_delta = (probe_status - baseline_status) if (probe_status and baseline_status) else 0
            token_reflected = 1 if matched.get("token_reflected") else 0
            raw_unescaped = matched.get("unescaped_chars", [])
            unescaped_char_count = len(raw_unescaped) if isinstance(raw_unescaped, (list, tuple)) else int(raw_unescaped or 0)
            probe_ct = matched.get("content_type")
            if probe_ct:
                ct_cat = categorize_content_type(probe_ct)

    return {
        "probe_type": probe_type,
        "baseline_status": baseline_status,
        "probe_status": probe_status,
        "status_delta": status_delta,
        "content_type_cat": ct_cat,
        "baseline_body_len": baseline_body_len,
        "token_reflected": token_reflected,
        "unescaped_char_count": unescaped_char_count,
        "acao_reflected": acao_reflected,
        "acac_true": acac_true,
        "location_host_match": location_host_match,
    }


def raw_dict_to_vector(raw: Dict[str, Any]) -> List[float]:
    """
    Convert raw feature dictionary into fixed numeric vector matching FEATURE_COLUMNS.
    """
    probe_type = str(raw.get("probe_type", "")).lower()
    ct_cat = str(raw.get("content_type_cat", "other")).lower()

    vec: Dict[str, float] = {
        "probe_type_cors": 1.0 if probe_type == "cors" else 0.0,
        "probe_type_open_redirect": 1.0 if probe_type == "open_redirect" else 0.0,
        "probe_type_reflected_xss": 1.0 if probe_type == "reflected_xss" else 0.0,
        "baseline_status": float(raw.get("baseline_status", 0) or 0),
        "probe_status": float(raw.get("probe_status", 0) or 0),
        "status_delta": float(raw.get("status_delta", 0) or 0),
        "content_type_html": 1.0 if ct_cat == "html" else 0.0,
        "content_type_json": 1.0 if ct_cat == "json" else 0.0,
        "content_type_text": 1.0 if ct_cat == "text" else 0.0,
        "content_type_other": 1.0 if ct_cat not in ("html", "json", "text") else 0.0,
        "baseline_body_len": float(raw.get("baseline_body_len", 0) or 0),
        "token_reflected": float(raw.get("token_reflected", 0) or 0),
        "unescaped_char_count": float(raw.get("unescaped_char_count", 0) or 0),
        "acao_reflected": float(raw.get("acao_reflected", 0) or 0),
        "acac_true": float(raw.get("acac_true", 0) or 0),
        "location_host_match": float(raw.get("location_host_match", 0) or 0),
    }

    return [vec[col] for col in FEATURE_COLUMNS]


def extract_finding_features(finding: Dict[str, Any], route_evidence: Dict[str, Any]) -> List[float]:
    """Extract numeric feature vector for a finding in its route context."""
    raw = extract_raw_features_from_evidence(finding, route_evidence)
    return raw_dict_to_vector(raw)


def extract_row_features(row: Union[Dict[str, Any], Any]) -> List[float]:
    """Extract numeric feature vector from a CSV row or pandas Series."""
    d = dict(row)
    return raw_dict_to_vector(d)
