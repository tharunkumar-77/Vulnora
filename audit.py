#!/usr/bin/env python3
"""
audit.py - Security audit analysis and reporting engine for HTTP DAST evidence.
Can be imported (from audit import audit_results) or executed standalone:
    python audit.py reports/raw_<name>_<ts>.json [--show-404]
"""

import sys
import os
import json
import shutil
import argparse
from pathlib import Path
from datetime import datetime, timezone
import email.utils
import re
import urllib.parse

from checks import ALL_CHECKS
from checks.cookies import is_cookie_deletion, evaluate_cookie

# Enable VT100 / ANSI escape sequences on Windows if running in a terminal
if sys.platform == "win32":
    os.system("")

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "NONE": -1}


def is_tty():
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def colorize(text, color_code):
    if not is_tty():
        return text
    return f"\033[{color_code}m{text}\033[0m"


def red(text):
    return colorize(text, "31;1")


def green(text):
    return colorize(text, "32;1")


def yellow(text):
    return colorize(text, "33;1")


def cyan(text):
    return colorize(text, "36;1")


def magenta(text):
    return colorize(text, "35;1")


def bold(text):
    return colorize(text, "1")


def dim(text):
    return colorize(text, "2")


def safe_stem(target_id):
    """Generate a Windows-safe filename stem for file paths or URLs."""
    s = str(target_id).strip()
    if s.startswith("http://") or s.startswith("https://"):
        parsed = urllib.parse.urlsplit(s)
        netloc_clean = re.sub(r"[:/\\]", "_", parsed.netloc)
        path_clean = re.sub(r"[:/\\]", "_", parsed.path.strip("/"))
        stem = f"{parsed.scheme}_{netloc_clean}"
        if path_clean:
            stem += f"_{path_clean}"
        return re.sub(r"[^\w\-.]", "_", stem).strip("_")
    return Path(s).stem


def evaluate_route_evidence(route_evidence):
    """
    Evaluate HTTP route evidence using the checks plugin architecture.
    Returns (findings, cwe_ids, set_cookies, observed_headers_dict).
    """
    raw_headers = route_evidence.get("headers", [])
    header_map = {}
    observed_headers = {}
    set_cookies = []

    for k, v in raw_headers:
        lower_k = k.lower()
        header_map.setdefault(lower_k, []).append(v)
        observed_headers.setdefault(k, []).append(v)
        if lower_k == "set-cookie":
            set_cookies.append(v)

    norm_observed = {
        k: (v[0] if len(v) == 1 else v) for k, v in observed_headers.items()
    }

    evidence_with_map = dict(route_evidence)
    if "header_map" not in evidence_with_map:
        evidence_with_map["header_map"] = header_map

    findings = []
    for check in ALL_CHECKS:
        try:
            check_findings = check.analyze(evidence_with_map)
            if check_findings:
                findings.extend(check_findings)
        except Exception:
            pass

    cwe_ids = list(dict.fromkeys(f["cwe"] for f in findings if f.get("cwe")))
    return findings, cwe_ids, set_cookies, norm_observed


def evaluate_route_headers(raw_headers, scheme="http", active_probes=None):
    """
    Backward-compatible wrapper for evaluate_route_evidence.
    raw_headers is a list of (key, value) pairs.
    """
    route_evidence = {
        "headers": raw_headers,
        "scheme": scheme,
        "active_probes": active_probes or {},
    }
    return evaluate_route_evidence(route_evidence)


def get_highest_severity(findings):
    if not findings:
        return "NONE"
    highest = "LOW"
    for f in findings:
        sev = f.get("severity", "LOW")
        if SEVERITY_ORDER.get(sev, 0) > SEVERITY_ORDER.get(highest, 0):
            highest = sev
    return highest


def truncate_text(text, max_len):
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def extract_source_route_order(src_path):
    """Extract route strings from source file in the exact order they appear."""
    if not src_path:
        return {}
    p = Path(src_path)
    if not p.is_file():
        candidates = [p, Path("test") / p.name, Path(p.name)]
        for c in candidates:
            if c.is_file():
                p = c
                break
        else:
            return {}

    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return {}

    clean = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
    clean = re.sub(r"//.*", "", clean)

    order_map = {}
    idx = 0
    for match in re.finditer(r'"([^"\\]*(?:\\.[^"\\]*)*)"', clean):
        literal = match.group(1)
        get_m = re.match(r"GET\s+(/[^\s\?\#\%]*)", literal)
        if get_m:
            path = get_m.group(1)
            if path != "/shutdown" and path not in order_map:
                order_map[path] = idx
                idx += 1
            continue

        if literal.startswith("/") and not literal.startswith("//"):
            if " " in literal or "%" in literal or "\\" in literal:
                continue
            path = literal.split("?")[0].split("#")[0]
            if path != "/shutdown" and path not in order_map:
                order_map[path] = idx
                idx += 1

    return order_map


def print_audit_table(target_name, audited_routes, show_404=False):
    term_width = shutil.get_terminal_size((120, 24)).columns
    max_table_width = max(85, term_width - 1)
    col_sno = 5
    col_status = 14
    col_sev = 12
    col_target = max(40, min(70, max_table_width - (col_sno + col_status + col_sev + 9)))
    sep_len = col_sno + 3 + col_target + 3 + col_status + 3 + col_sev

    header = (
        f"{'S.No':<{col_sno}} | "
        f"{'Target :: Route':<{col_target}} | "
        f"{'Status':<{col_status}} | "
        f"{'Severity':<{col_sev}}"
    )

    print()
    print(bold('=' * sep_len))
    print(bold(header))
    print(bold('-' * sep_len))

    s_no = 0
    for r in audited_routes:
        route_display = f"{target_name} :: {r['endpoint']}"
        status = r["status"]
        sev = r["highest_severity"]
        is_from_source = "static" in r.get("discovered_via", [])

        if status == "NOT_FOUND":
            # If not show_404, only display if it was extracted from C++ source
            if not show_404 and not is_from_source:
                continue

        s_no += 1
        r["display_s_no"] = s_no

        # Colorize status
        if status == "VULNERABLE":
            stat_colored = red(f"{status:<{col_status}}")
        elif status == "PASS":
            stat_colored = green(f"{status:<{col_status}}")
        elif status == "NOT_FOUND":
            stat_colored = yellow(f"{status:<{col_status}}")
        elif status == "ERROR":
            stat_colored = magenta(f"{status:<{col_status}}")
        else:
            stat_colored = f"{status:<{col_status}}"

        # Colorize severity
        if sev == "HIGH":
            sev_colored = red(f"{sev:<{col_sev}}")
        elif sev == "MEDIUM":
            sev_colored = yellow(f"{sev:<{col_sev}}")
        elif sev == "LOW":
            sev_colored = cyan(f"{sev:<{col_sev}}")
        else:
            sev_colored = dim(f"{sev:<{col_sev}}")

        trunc_route = truncate_text(route_display, col_target)

        line = (
            f"{s_no:<{col_sno}} | "
            f"{trunc_route:<{col_target}} | "
            f"{stat_colored} | "
            f"{sev_colored}"
        )
        print(line)

    print(bold("=" * sep_len))
    print()


RULE_EXPLANATIONS = {
    "cookie_httponly": "Cookie missing HttpOnly flag (vulnerable to script/XSS theft)",
    "cookie_secure": "Cookie missing Secure flag (transmitted over unencrypted HTTP)",
    "cookie_samesite": "Cookie missing SameSite attribute or not Strict (CSRF risk)",
    "csp_missing": "Missing Content-Security-Policy header",
    "csp_empty": "Empty Content-Security-Policy header",
    "xcto_missing": "Missing X-Content-Type-Options header (MIME-sniffing risk)",
    "xcto_invalid": "Invalid X-Content-Type-Options header (expected 'nosniff')",
    "xfo_missing": "Missing X-Frame-Options header (Clickjacking risk)",
    "xfo_invalid": "Invalid X-Frame-Options header (expected 'DENY' or 'SAMEORIGIN')",
    "hsts_missing": "Missing Strict-Transport-Security header on HTTPS (Cleartext transmission risk)",
    "cors_arbitrary_origin_credentials": "CORS policy reflects arbitrary origin with credentials enabled (CWE-942)",
    "cors_arbitrary_origin": "CORS policy reflects arbitrary untrusted origin (CWE-942)",
    "cors_wildcard_credentials": "CORS policy allows wildcard origin with credentials enabled (CWE-942)",
    "open_redirect": "Unvalidated redirect allows redirection to untrusted external URLs (CWE-601)",
    "reflected_xss": "Reflected Cross-Site Scripting via unescaped input parameter (CWE-79)"
}


def print_findings_detail(target_name, vulnerable_routes):
    if not vulnerable_routes:
        return

    print(bold('FINDINGS - ' + target_name))
    print(bold("-" * 80))
    print()

    for idx_r, r in enumerate(vulnerable_routes):
        if idx_r > 0:
            print()
        sno_prefix = f"[#{r['display_s_no']}] " if r.get('display_s_no') else ""
        print(cyan(f"{sno_prefix}Route: {r['endpoint']} (HTTP {r.get('status_code', '200')})"))
        for idx, f in enumerate(r.get("findings", []), 1):
            sev = f.get("severity", "LOW")
            if sev == "HIGH":
                sev_str = red(f"[{sev}]")
            elif sev == "MEDIUM":
                sev_str = yellow(f"[{sev}]")
            else:
                sev_str = cyan(f"[{sev}]")

            cwe_tag = f" ({f['cwe']})" if f.get("cwe") else ""
            cookie_tag = f" [Cookie: {f['cookie_name']}]" if f.get("cookie_name") else ""
            param_tag = f" [Param: {f['param']}]" if f.get("param") else ""
            triage_tag = ""
            if f.get("triage_status"):
                conf_str = f"{f['confidence'] * 100:.1f}%" if f.get("confidence") is not None else "N/A"
                triage_tag = f" [{f['triage_status']} ({conf_str})]"
            print(f"  • {sev_str}{triage_tag} {bold(f['rule'])}{cwe_tag}{cookie_tag}{param_tag}: {f['detail']}")

    print()
    print(bold("-" * 80))
    print()


def print_target_summary(target_name, summary, duration=None):
    verdict = summary["verdict"]
    if verdict == "VULNERABLE":
        v_str = red(verdict)
    elif verdict == "SECURE":
        v_str = green(verdict)
    else:
        v_str = yellow(verdict)

    print(bold('AUDIT SUMMARY: ' + target_name))
    print(bold("-" * 45))
    print(f"Verdict                   : {v_str}")
    print(f"Discovered Routes         : {summary['discovered_routes']}")
    print(f"Probed Routes             : {summary['probed_routes']}")
    print(f"PASS Routes               : {summary['pass']}")
    print(f"VULNERABLE Routes         : {summary['vulnerable']}")
    print(f"NOT_FOUND Routes (404)    : {summary['not_found']}")
    print(f"ERROR Routes              : {summary['error']}")
    print(f"Findings by Severity      : HIGH={summary['severity_counts']['HIGH']}, "
          f"MEDIUM={summary['severity_counts']['MEDIUM']}, LOW={summary['severity_counts']['LOW']}")
    cwe_items = [f"{k}: {v}" for k, v in summary['cwe_counts'].items()]
    cwe_summary = ", ".join(cwe_items) if cwe_items else "None"
    print(f"Findings by CWE           : {cwe_summary}")
    if triage := summary.get("triage"):
        counts = triage["counts"]
        print(f"ML advisory ({triage['state']}): "
              f"{counts['SCORED'] + counts['BELOW_THRESHOLD']} scored, "
              f"{counts['UNSCORED']} unscored, {counts['RULE_ONLY']} rule-only")
    elif summary.get("likely_fp_filtered"):
        print(f"Legacy report, filtered findings: {summary['likely_fp_filtered']}")
    if duration is not None:
        print(f"Duration                  : {duration:.3f}s")
    print(bold("-" * 45) + "\n")


def audit_target_evidence(target_evidence, enable_ml_triage=False):
    """
    Process raw probe evidence for a single target.
    Returns (audited_routes, summary, not_found_list, errors_list).
    """
    target_name = target_evidence.get("target_name", "unknown")
    raw_routes = target_evidence.get("routes", [])

    audited_routes = []
    not_found_list = []
    errors_list = []

    pass_count = 0
    vuln_count = 0
    not_found_count = 0
    error_count = 0
    triage_counts = {"SCORED": 0, "BELOW_THRESHOLD": 0, "UNSCORED": 0, "RULE_ONLY": 0}

    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    cwe_counts = {}

    triage_engine = None
    triage_state = "disabled"
    if enable_ml_triage:
        try:
            from ml.triage import TriageEngine
            triage_engine = TriageEngine()
            triage_state = triage_engine.state
        except ImportError:
            triage_state = "unavailable"

    for r in raw_routes:
        endpoint = r.get("endpoint", "")
        disc_via = r.get("discovered_via", [])
        status_code = r.get("status_code", 0)
        raw_headers = r.get("headers", [])
        err_msg = r.get("error", "")

        if err_msg or status_code == 0:
            status = "ERROR"
            findings = []
            cwe_ids = []
            highest_sev = "HIGH"
            norm_headers = {}
            set_cookies = []
            error_count += 1
            errors_list.append({"endpoint": endpoint, "error": err_msg})
        elif status_code == 404:
            status = "NOT_FOUND"
            findings = []
            cwe_ids = []
            highest_sev = "NONE"
            norm_headers = {}
            set_cookies = []
            not_found_count += 1
            note = "found in source but returns 404" if "static" in disc_via else "Not found"
            not_found_list.append({"endpoint": endpoint, "note": note})
        else:
            findings, cwe_ids, set_cookies, norm_headers = evaluate_route_evidence(r)
            if triage_engine and findings:
                for f in findings:
                    triage_engine.score_finding(f, r)
                    triage_counts[f["triage_status"]] += 1

            actionable_findings = [f for f in findings if f.get("severity") in ("HIGH", "MEDIUM", "LOW")]

            if actionable_findings:
                status = "VULNERABLE"
                vuln_count += 1
                highest_sev = get_highest_severity(actionable_findings)
                for f in findings:
                    sev = f.get("severity", "LOW")
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                    if f.get("cwe") and sev != "INFO":
                        cwe_counts[f["cwe"]] = cwe_counts.get(f["cwe"], 0) + 1
            elif status_code in (405, 501):
                status = "UNUSABLE"
                highest_sev = "NONE"
            else:
                status = "PASS"
                pass_count += 1
                highest_sev = "INFO" if findings else "NONE"
                for f in findings:
                    sev = f.get("severity", "INFO")
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1

        audited_routes.append({
            "endpoint": endpoint,
            "discovered_via": disc_via,
            "status_code": status_code,
            "status": status,
            "highest_severity": highest_sev,
            "cwe_ids": cwe_ids,
            "findings": findings,
            "params": r.get("params", []),
            "content_type": r.get("content_type", ""),
            "body_length": r.get("body_length", 0),
            "observed_headers": norm_headers,
            "set_cookies": set_cookies,
            "error": err_msg
        })

    # Verdict determination
    usable_count = pass_count + vuln_count
    if vuln_count > 0 and pass_count > 0:
        verdict = "MIXED"
    elif vuln_count > 0:
        verdict = "VULNERABLE"
    elif usable_count > 0:
        verdict = "SECURE"
    else:
        verdict = "INCONCLUSIVE"

    # Order routes according to source file order if source file is available (skip for URLs)
    src_file = target_evidence.get("source_file") or target_name
    if src_file and not (src_file.startswith("http://") or src_file.startswith("https://")):
        order_map = extract_source_route_order(src_file)
        if order_map:
            audited_routes.sort(key=lambda r: order_map.get(r["endpoint"], 999999))

    summary = {
        "verdict": verdict,
        "discovered_routes": target_evidence.get("discovered_routes_count", len(raw_routes)),
        "probed_routes": len(raw_routes),
        "pass": pass_count,
        "vulnerable": vuln_count,
        "not_found": not_found_count,
        "error": error_count,
        "likely_fp_filtered": 0,  # Compatibility with older clients and ScanJob records.
        "triage": {
            "state": triage_state,
            "counts": triage_counts,
        },
        "severity_counts": severity_counts,
        "cwe_counts": cwe_counts
    }

    return audited_routes, summary, not_found_list, errors_list


def audit_results(raw_data, print_output=True, write_reports=True, show_404=False, show_details=True, enable_ml_triage=False):
    """
    Main programmatic entry point.
    Accepts raw evidence dict (from pipeline or raw JSON file).
    Analyzes all targets, prints tables and detail, and saves reports.
    Returns dict of {target_name: report_dict} and overall status code (0, 1, 2).
    """
    metadata = raw_data.get("metadata", {})
    options = metadata.get("options", {})
    if not show_404:
        show_404 = options.get("show_404", False)

    targets_data = raw_data.get("targets", [])
    if not targets_data and "routes" in raw_data and "summary" in raw_data:
        target_name = Path(raw_data.get("metadata", {}).get("target_file", "target")).name
        summary = raw_data["summary"]
        audited_routes = raw_data["routes"]
        duration = raw_data.get("metadata", {}).get("duration")
        if print_output:
            print_audit_table(target_name, audited_routes, show_404=show_404)
            if show_details:
                vuln_routes = [r for r in audited_routes if r["status"] == "VULNERABLE"]
                print_findings_detail(target_name, vuln_routes)
            print_target_summary(target_name, summary, duration)
        exit_code = 1 if (summary.get("verdict") in ("VULNERABLE", "MIXED") or summary.get("vulnerable", 0) > 0) else 0
        return {target_name: raw_data}, exit_code
    reports_dir = Path("reports")
    if write_reports:
        reports_dir.mkdir(parents=True, exist_ok=True)

    timestamp = metadata.get("timestamp_compact") or datetime.now().strftime("%Y%m%d_%H%M%S")
    target_reports = {}
    any_vulnerable = False
    any_error_or_inconclusive = False

    for target in targets_data:
        target_name = target.get("target_name", "target")
        src_path = target.get("source_file", target_name)
        file_stem = safe_stem(src_path)

        # Check if compile or launch failed entirely
        if target.get("compile_error"):
            print(red(f"\n[-] Target {target_name} failed compilation: {target.get('compile_error')}"))
            any_error_or_inconclusive = True
            continue
        if target.get("launch_error"):
            print(red(f"\n[-] Target {target_name} failed launch: {target.get('launch_error')}"))
            any_error_or_inconclusive = True
            continue

        audited_routes, summary, not_found_list, errors_list = audit_target_evidence(target, enable_ml_triage=enable_ml_triage)

        if summary["verdict"] in ("VULNERABLE", "MIXED"):
            any_vulnerable = True
        elif summary["verdict"] == "INCONCLUSIVE":
            any_error_or_inconclusive = True

        if summary["error"] > 0:
            any_error_or_inconclusive = True

        target_report = {
            "metadata": {
                "timestamp": metadata.get("timestamp_iso", datetime.now(timezone.utc).isoformat()),
                "compiler": metadata.get("compiler", "unknown"),
                "target_file": src_path,
                "options": options,
                "duration": target.get("duration", 0.0)
            },
            "summary": summary,
            "routes": audited_routes,
            "not_found": not_found_list,
            "errors": errors_list
        }
        target_reports[target_name] = target_report

        if print_output:
            print_audit_table(target_name, audited_routes, show_404=show_404)
            if show_details:
                vuln_routes = [r for r in audited_routes if r["status"] == "VULNERABLE"]
                print_findings_detail(target_name, vuln_routes)
            print_target_summary(target_name, summary, target.get("duration"))

        if write_reports:
            report_file = reports_dir / f"report_{file_stem}_{timestamp}.json"
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(target_report, f, indent=2)

            latest_file = reports_dir / "latest.json"
            with open(latest_file, "w", encoding="utf-8") as f:
                json.dump(target_report, f, indent=2)

            if print_output:
                print(cyan(f"[+] Audit report written to {report_file} and {latest_file}"))

    # Overall summary if multiple targets
    if len(targets_data) > 1 and print_output:
        total_discovered = sum(r["summary"]["discovered_routes"] for r in target_reports.values())
        total_probed = sum(r["summary"]["probed_routes"] for r in target_reports.values())
        total_pass = sum(r["summary"]["pass"] for r in target_reports.values())
        total_vuln = sum(r["summary"]["vulnerable"] for r in target_reports.values())
        total_nf = sum(r["summary"]["not_found"] for r in target_reports.values())
        total_err = sum(r["summary"]["error"] for r in target_reports.values())

        if total_vuln > 0 and total_pass > 0:
            overall_verdict = "MIXED"
            overall_v_str = yellow(overall_verdict)
        elif total_vuln > 0:
            overall_verdict = "VULNERABLE"
            overall_v_str = red(overall_verdict)
        elif any_error_or_inconclusive:
            overall_verdict = "INCONCLUSIVE"
            overall_v_str = yellow(overall_verdict)
        else:
            overall_verdict = "SECURE"
            overall_v_str = green(overall_verdict)

        print(bold("=" * 60))
        print(bold("OVERALL MULTI-TARGET SUMMARY"))
        print(bold("-" * 60))
        print(f"Overall Verdict           : {overall_v_str}")
        print(f"Total Targets Audited     : {len(target_reports)}")
        print(f"Total Discovered Routes   : {total_discovered}")
        print(f"Total Probed Routes       : {total_probed}")
        print(f"Total PASS Routes         : {total_pass}")
        print(f"Total VULNERABLE Routes   : {total_vuln}")
        print(f"Total NOT_FOUND Routes    : {total_nf}")
        print(f"Total ERROR Routes        : {total_err}")
        print(bold("=" * 60) + "\n")

    # Exit codes: 0 = all SECURE, 1 = any VULNERABLE, 2 = compile/launch/ERROR/INCONCLUSIVE
    if any_error_or_inconclusive:
        exit_code = 2
    elif any_vulnerable:
        exit_code = 1
    else:
        exit_code = 0

    return target_reports, exit_code


def main():
    parser = argparse.ArgumentParser(description="Standalone security audit analyzer for HTTP DAST evidence.")
    parser.add_argument("reports", nargs="+", help="Path to raw JSON evidence file(s)")
    parser.add_argument("--show-404", action="store_true", help="Show 404 NOT_FOUND routes in table")
    parser.add_argument("--no-details", action="store_true", help="Suppress findings explanation section")
    parser.add_argument("--ml-triage", action="store_true", help="Enable ML false-positive triage for active findings")
    args = parser.parse_args()

    show_details = not args.no_details

    exit_code = 0
    for arg in args.reports:
        raw_path = Path(arg)
        if not raw_path.is_file():
            print(red(f"[-] File not found: {raw_path}"), file=sys.stderr)
            exit_code = 2
            continue

        try:
            with open(raw_path, "r", encoding="utf-8") as f:
                raw_data = json.load(f)
        except Exception as e:
            print(red(f"[-] Failed to parse JSON in {raw_path}: {e}"), file=sys.stderr)
            exit_code = 2
            continue

        print(cyan(f"\n[*] Auditing raw evidence: {raw_path.name}"))
        _, code = audit_results(
            raw_data,
            print_output=True,
            write_reports=True,
            show_404=args.show_404,
            show_details=show_details,
            enable_ml_triage=args.ml_triage
        )
        if code > exit_code:
            exit_code = code

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
