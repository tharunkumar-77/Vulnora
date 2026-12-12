#!/usr/bin/env python3
"""
benchmark/export_dataset.py - Extract active probe features into an ML-ready CSV dataset.
Reads one or more raw_*.json files and creates datasets/triage_dataset.csv.
"""

import sys
import os
import glob
import json
import csv
import argparse
import urllib.parse
from pathlib import Path


def categorize_content_type(ct_str):
    if not ct_str:
        return "other"
    ct = ct_str.lower()
    if "html" in ct or "xhtml" in ct:
        return "html"
    if "json" in ct:
        return "json"
    if "text" in ct:
        return "text"
    return "other"


def match_ground_truth(endpoint, rule_name, ground_truth):
    if not ground_truth:
        return None

    for ef in ground_truth.get("expected_findings", []):
        if ef.get("endpoint") == endpoint:
            if ef.get("rule") == rule_name or ef.get("rule_or_cwe") == rule_name:
                return "expected"

    for en in ground_truth.get("expected_negatives", []):
        if en.get("endpoint") == endpoint:
            if en.get("rule") == rule_name or en.get("rule_or_cwe") == rule_name:
                return "negative_trap"

    return "unmodeled"


def process_raw_file(file_path, ground_truth=None):
    with open(file_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    rows = []
    targets = data.get("targets", [])
    if not targets and "routes" in data:
        targets = [data]

    for t in targets:
        target_name = t.get("target_name") or t.get("source_file") or Path(file_path).stem
        routes = t.get("routes", [])

        for r in routes:
            endpoint = r.get("endpoint", "")
            baseline_status = r.get("status_code", 0)
            baseline_ct = r.get("content_type", "")
            ct_cat = categorize_content_type(baseline_ct)
            baseline_body_len = r.get("body_length", 0)
            probes = r.get("active_probes", {})

            # 1. CORS Active Probe
            cors_probe = probes.get("cors")
            if cors_probe and isinstance(cors_probe, dict) and not cors_probe.get("error"):
                probe_status = cors_probe.get("status_code", 0)
                status_delta = probe_status - baseline_status if (probe_status and baseline_status) else 0

                headers = cors_probe.get("headers", [])
                h_map = {}
                if isinstance(headers, dict):
                    h_map = {k.lower(): v for k, v in headers.items()}
                else:
                    for k, v in headers:
                        h_map[k.lower()] = v

                acao = h_map.get("access-control-allow-origin", "").strip()
                acac = h_map.get("access-control-allow-credentials", "").strip().lower()

                acao_reflected = 1 if acao == "https://evil-dast-test.invalid" else 0
                acac_true = 1 if acac == "true" else 0

                rule_triggered = 1 if (acao_reflected or (acao == "*" and acac_true)) else 0

                label = "UNLABELED"
                if ground_truth:
                    gt_status = match_ground_truth(endpoint, "cors_arbitrary_origin_credentials", ground_truth) or \
                                match_ground_truth(endpoint, "CWE-942", ground_truth)
                    if gt_status == "expected":
                        label = "TP" if rule_triggered else "FN"
                    elif gt_status == "negative_trap":
                        label = "FP" if rule_triggered else "TN"
                    else:
                        label = "FP" if rule_triggered else "TN"

                rows.append({
                    "target": target_name,
                    "endpoint": endpoint,
                    "probe_type": "cors",
                    "baseline_status": baseline_status,
                    "probe_status": probe_status,
                    "status_delta": status_delta,
                    "content_type_cat": ct_cat,
                    "baseline_body_len": baseline_body_len,
                    "token_reflected": 0,
                    "unescaped_char_count": 0,
                    "acao_reflected": acao_reflected,
                    "acac_true": acac_true,
                    "location_host_match": 0,
                    "rule_triggered": rule_triggered,
                    "label": label
                })

            # 2. Open Redirect Probes
            redir_probes = probes.get("open_redirect", [])
            for item in redir_probes:
                probe_status = item.get("status_code", 0)
                status_delta = probe_status - baseline_status if (probe_status and baseline_status) else 0
                loc = item.get("location", "")

                loc_match = 0
                if "evil-dast-redirect.invalid" in loc:
                    loc_match = 1

                rule_triggered = 1 if (probe_status in (301, 302, 303, 307, 308) and loc_match) else 0

                label = "UNLABELED"
                if ground_truth:
                    gt_status = match_ground_truth(endpoint, "open_redirect", ground_truth) or \
                                match_ground_truth(endpoint, "CWE-601", ground_truth)
                    if gt_status == "expected":
                        label = "TP" if rule_triggered else "FN"
                    elif gt_status == "negative_trap":
                        label = "FP" if rule_triggered else "TN"
                    else:
                        label = "FP" if rule_triggered else "TN"

                rows.append({
                    "target": target_name,
                    "endpoint": endpoint,
                    "probe_type": "open_redirect",
                    "baseline_status": baseline_status,
                    "probe_status": probe_status,
                    "status_delta": status_delta,
                    "content_type_cat": ct_cat,
                    "baseline_body_len": baseline_body_len,
                    "token_reflected": 0,
                    "unescaped_char_count": 0,
                    "acao_reflected": 0,
                    "acac_true": 0,
                    "location_host_match": loc_match,
                    "rule_triggered": rule_triggered,
                    "label": label
                })

            # 3. Reflected XSS Probes
            xss_probes = probes.get("reflected_xss", [])
            for item in xss_probes:
                probe_status = item.get("status_code", 0)
                status_delta = probe_status - baseline_status if (probe_status and baseline_status) else 0
                token_ref = 1 if item.get("token_reflected") else 0
                unescaped = item.get("unescaped_chars", [])
                unescaped_count = len(unescaped)

                item_ct = categorize_content_type(item.get("content_type", baseline_ct))
                has_dangerous = ("<" in unescaped) or ('"' in unescaped and "'" in unescaped)
                rule_triggered = 1 if (item_ct == "html" and token_ref and has_dangerous) else 0

                label = "UNLABELED"
                if ground_truth:
                    gt_status = match_ground_truth(endpoint, "reflected_xss", ground_truth) or \
                                match_ground_truth(endpoint, "CWE-79", ground_truth)
                    if gt_status == "expected":
                        label = "TP" if rule_triggered else "FN"
                    elif gt_status == "negative_trap":
                        label = "FP" if rule_triggered else "TN"
                    else:
                        label = "FP" if rule_triggered else "TN"

                rows.append({
                    "target": target_name,
                    "endpoint": endpoint,
                    "probe_type": "reflected_xss",
                    "baseline_status": baseline_status,
                    "probe_status": probe_status,
                    "status_delta": status_delta,
                    "content_type_cat": item_ct,
                    "baseline_body_len": baseline_body_len,
                    "token_reflected": token_ref,
                    "unescaped_char_count": unescaped_count,
                    "acao_reflected": 0,
                    "acac_true": 0,
                    "location_host_match": 0,
                    "rule_triggered": rule_triggered,
                    "label": label
                })

    return rows


def main():
    parser = argparse.ArgumentParser(description="Export active probe exchanges into an ML-ready CSV dataset.")
    parser.add_argument("raw_files", nargs="+", help="Paths or globs of raw evidence JSON files")
    parser.add_argument("--out", default="datasets/triage_dataset.csv", help="Output CSV path (default: datasets/triage_dataset.csv)")
    parser.add_argument("--ground-truth", default=None, help="Optional path to ground truth JSON for labeling")
    args = parser.parse_args()

    ground_truth = None
    if args.ground_truth:
        gt_path = Path(args.ground_truth)
        if gt_path.is_file():
            with open(gt_path, "r", encoding="utf-8") as f:
                ground_truth = json.load(f)

    # Expand globs
    matched_files = []
    for arg in args.raw_files:
        for p in glob.glob(arg):
            matched_files.append(Path(p))

    if not matched_files:
        print(f"[-] No raw JSON files matched pattern(s): {args.raw_files}", file=sys.stderr)
        return 1

    all_rows = []
    for fpath in matched_files:
        try:
            rows = process_raw_file(fpath, ground_truth=ground_truth)
            all_rows.extend(rows)
        except Exception as e:
            print(f"[-] Warning: Failed to process {fpath}: {e}", file=sys.stderr)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "target", "endpoint", "probe_type", "baseline_status", "probe_status",
        "status_delta", "content_type_cat", "baseline_body_len", "token_reflected",
        "unescaped_char_count", "acao_reflected", "acac_true", "location_host_match",
        "rule_triggered", "label"
    ]

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"[+] Exported {len(all_rows)} active probe exchange(s) from {len(matched_files)} file(s) to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
