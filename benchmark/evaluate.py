#!/usr/bin/env python3
"""
benchmark/evaluate.py - Benchmark evaluation scorecard against ground truth.
Calculates TP, FP, FN, Precision, Recall, and F1 Score (overall and per rule/CWE).
"""

import sys
import os
import json
import argparse
from pathlib import Path
from datetime import datetime, timezone

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from audit import audit_results


def colorize(text, code):
    if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
        return f"\033[{code}m{text}\033[0m"
    return text


def green(t):
    return colorize(t, "32;1")


def red(t):
    return colorize(t, "31;1")


def yellow(t):
    return colorize(t, "33;1")


def cyan(t):
    return colorize(t, "36;1")


def bold(t):
    return colorize(t, "1")


def match_finding_spec(finding, spec):
    """Check if an observed finding matches a ground-truth specification."""
    f_rule = finding.get("rule", "")
    f_cwe = finding.get("cwe")
    
    s_rule = spec.get("rule")
    s_cwe = spec.get("cwe")
    s_rule_or_cwe = spec.get("rule_or_cwe")

    if s_rule and f_rule == s_rule:
        return True
    if s_cwe and f_cwe == s_cwe:
        return True
    if s_rule_or_cwe:
        if f_rule == s_rule_or_cwe or f_cwe == s_rule_or_cwe:
            return True

    return False


def load_findings_from_report(report_path):
    """
    Extract route findings map from report_*.json or raw_*.json.
    Returns (target_name, dict of {endpoint: list[findings]}).
    """
    with open(report_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # If it's a report_*.json with "routes"
    if "routes" in data:
        target_name = data.get("metadata", {}).get("target_file", Path(report_path).stem)
        route_map = {}
        for r in data["routes"]:
            ep = r.get("endpoint", "")
            route_map.setdefault(ep, []).extend(r.get("findings", []))
        return target_name, route_map

    # If it's raw_*.json with "targets"
    if "targets" in data:
        reports, _ = audit_results(data, print_output=False, write_reports=False)
        target_name = list(reports.keys())[0] if reports else Path(report_path).stem
        rep = reports.get(target_name, {})
        route_map = {}
        for r in rep.get("routes", []):
            ep = r.get("endpoint", "")
            route_map.setdefault(ep, []).extend(r.get("findings", []))
        return target_name, route_map

    raise ValueError(f"Unrecognized report format in {report_path}")


def evaluate(report_path, ground_truth_path, out_file=None):
    with open(ground_truth_path, "r", encoding="utf-8") as f:
        gt = json.load(f)

    target_name, route_findings = load_findings_from_report(report_path)

    expected_findings = gt.get("expected_findings", [])
    expected_negatives = gt.get("expected_negatives", [])

    tp_list = []
    fn_list = []
    fp_list = []

    # 1. Evaluate expected findings (TP vs FN)
    for ef in expected_findings:
        ep = ef.get("endpoint", "")
        observed_for_ep = route_findings.get(ep, [])
        matched = None
        for f in observed_for_ep:
            if match_finding_spec(f, ef):
                matched = f
                break

        if matched:
            tp_list.append({
                "endpoint": ep,
                "expected": ef,
                "observed": matched
            })
        else:
            fn_list.append({
                "endpoint": ep,
                "expected": ef
            })

    # 2. Evaluate expected negatives (Explicit FP traps)
    for en in expected_negatives:
        ep = en.get("endpoint", "")
        observed_for_ep = route_findings.get(ep, [])
        for f in observed_for_ep:
            if match_finding_spec(f, en):
                fp_list.append({
                    "endpoint": ep,
                    "trap": en,
                    "observed": f,
                    "reason": en.get("description") or en.get("reason", "Triggered expected negative trap")
                })

    # 3. Check for any active alerts triggered outside expected findings (Active FP detection)
    active_rules = {"open_redirect", "reflected_xss"}
    for ep, findings in route_findings.items():
        for f in findings:
            r_name = f.get("rule", "")
            if r_name in active_rules:
                # Check if this active finding was already part of expected_findings
                is_expected = False
                for ef in expected_findings:
                    if ef.get("endpoint") == ep and match_finding_spec(f, ef):
                        is_expected = True
                        break
                # Check if already added to fp_list via expected_negatives
                already_fp = any(fp["endpoint"] == ep and fp["observed"].get("rule") == r_name for fp in fp_list)
                if not is_expected and not already_fp:
                    fp_list.append({
                        "endpoint": ep,
                        "trap": None,
                        "observed": f,
                        "reason": f"Active rule '{r_name}' triggered on unmodeled route"
                    })

    # Compute overall metrics
    tp = len(tp_list)
    fn = len(fn_list)
    fp = len(fp_list)

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else (0.0 if tp == 0 else 1.0)
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0

    # Grouped metrics per rule/CWE
    categories = set()
    for ef in expected_findings:
        tag = ef.get("rule_or_cwe") or ef.get("rule") or ef.get("cwe")
        if tag:
            categories.add(tag)
    for fp_item in fp_list:
        f = fp_item["observed"]
        tag = f.get("rule") or f.get("cwe")
        if tag:
            categories.add(tag)

    per_category = {}
    for cat in sorted(categories):
        cat_tp = sum(1 for item in tp_list if item["expected"].get("rule_or_cwe") == cat or item["expected"].get("rule") == cat or item["expected"].get("cwe") == cat)
        cat_fn = sum(1 for item in fn_list if item["expected"].get("rule_or_cwe") == cat or item["expected"].get("rule") == cat or item["expected"].get("cwe") == cat)
        cat_fp = sum(1 for item in fp_list if item["observed"].get("rule") == cat or item["observed"].get("cwe") == cat)

        cat_prec = round(cat_tp / (cat_tp + cat_fp), 4) if (cat_tp + cat_fp) > 0 else (0.0 if cat_tp == 0 else 1.0)
        cat_rec = round(cat_tp / (cat_tp + cat_fn), 4) if (cat_tp + cat_fn) > 0 else 1.0
        cat_f1 = round((2 * cat_prec * cat_rec) / (cat_prec + cat_rec), 4) if (cat_prec + cat_rec) > 0 else 0.0

        per_category[cat] = {
            "tp": cat_tp,
            "fp": cat_fp,
            "fn": cat_fn,
            "precision": cat_prec,
            "recall": cat_rec,
            "f1": cat_f1
        }

    # Print terminal scorecard
    print()
    print(bold("=" * 75))
    print(bold(f"BENCHMARK SCORECARD: {gt.get('target', target_name)}"))
    print(bold("-" * 75))
    print(f"Report File           : {report_path}")
    print(f"Ground Truth File     : {ground_truth_path}")
    print(f"True Positives (TP)   : {green(str(tp))}")
    print(f"False Positives (FP)  : {red(str(fp)) if fp > 0 else green(str(fp))}")
    print(f"False Negatives (FN)  : {red(str(fn)) if fn > 0 else green(str(fn))}")
    print(bold("-" * 75))
    print(f"Precision             : {cyan(f'{precision * 100:.1f}%')} ({precision})")
    print(f"Recall                : {cyan(f'{recall * 100:.1f}%')} ({recall})")
    print(f"F1 Score              : {green(f'{f1 * 100:.1f}%') if f1 >= 0.8 else yellow(f'{f1 * 100:.1f}%')} ({f1})")
    print(bold("=" * 75))

    # Detailed Category Breakdown Table
    col_w_cat = 32
    col_w_stat = 6
    print(bold(f"\n{'Rule / Category':<{col_w_cat}} | {'TP':^{col_w_stat}} | {'FP':^{col_w_stat}} | {'FN':^{col_w_stat}} | {'Precision':^11} | {'Recall':^11} | {'F1':^11}"))
    print(bold("-" * 92))
    for cat, m in per_category.items():
        p_str = f"{m['precision']*100:.1f}%"
        r_str = f"{m['recall']*100:.1f}%"
        f_str = f"{m['f1']*100:.1f}%"
        print(f"{cat:<{col_w_cat}} | {m['tp']:^{col_w_stat}} | {m['fp']:^{col_w_stat}} | {m['fn']:^{col_w_stat}} | {p_str:^11} | {r_str:^11} | {f_str:^11}")
    print(bold("=" * 92) + "\n")

    # Detailed lists
    if fp_list:
        print(red(bold(f"[!] FALSE POSITIVES ({len(fp_list)}):")))
        for item in fp_list:
            print(red(f"  • {item['endpoint']} -> {item['observed'].get('rule')}: {item['reason']}"))
        print()

    if fn_list:
        print(yellow(bold(f"[!] FALSE NEGATIVES ({len(fn_list)}):")))
        for item in fn_list:
            ef = item["expected"]
            print(yellow(f"  • {item['endpoint']} -> expected {ef.get('rule_or_cwe') or ef.get('rule')}: {ef.get('description', '')}"))
        print()

    # Save benchmark JSON output
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if not out_file:
        reports_dir = Path("reports")
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_file = reports_dir / f"benchmark_juiceshop_{timestamp}.json"
    else:
        out_file = Path(out_file)
        out_file.parent.mkdir(parents=True, exist_ok=True)

    result_data = {
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": gt.get("target", target_name),
            "report_file": str(report_path),
            "ground_truth_file": str(ground_truth_path)
        },
        "metrics": {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "f1_score": f1
        },
        "per_category": per_category,
        "true_positives": tp_list,
        "false_positives": fp_list,
        "false_negatives": fn_list
    }

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(result_data, f, indent=2)

    print(cyan(f"[+] Benchmark scorecard written to {out_file}\n"))
    return result_data


def main():
    parser = argparse.ArgumentParser(description="Evaluate DAST audit report findings against ground truth.")
    parser.add_argument("report", help="Path to audit report JSON (report_*.json or raw_*.json)")
    parser.add_argument("--ground-truth", default="benchmark/juiceshop_ground_truth.json", help="Path to ground truth JSON manifest")
    parser.add_argument("--out", help="Optional output path for benchmark JSON report")
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.is_file():
        print(red(f"[-] Report file not found: {report_path}"), file=sys.stderr)
        return 1

    gt_path = Path(args.ground_truth)
    if not gt_path.is_file():
        print(red(f"[-] Ground truth file not found: {gt_path}"), file=sys.stderr)
        return 1

    res = evaluate(report_path, gt_path, out_file=args.out)
    return 0 if (res["metrics"]["false_negatives"] == 0 and res["metrics"]["false_positives"] == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
