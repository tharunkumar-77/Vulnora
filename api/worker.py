"""
api/worker.py - Background scan execution engine.
Decoupled background runner that invokes pipeline URL evidence collection,
runs ML-annotated audit analysis, and persists scan results to the database.
"""

import sys
from pathlib import Path

# Ensure project root is in sys.path
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import os
import json
import types
from datetime import datetime, timezone

from api.database import SessionLocal
from api.models import ScanJob
from pipeline import collect_url_evidence, safe_stem
from audit import audit_results


def run_scan_job(scan_id: str, scan_params: dict) -> None:
    """
    Background worker task to execute a DAST scan job.
    Decoupled from FastAPI request lifecycle; safe to run via BackgroundTasks or Celery.
    """
    db = SessionLocal()
    try:
        job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
        if not job:
            return

        job.status = "RUNNING"
        db.commit()

        target_url = job.target_url
        mode = job.mode
        ml_triage = job.ml_triage_enabled

        # Prepare scan arguments SimpleNamespace
        auth_header = scan_params.get("auth_header")
        custom_headers = list(scan_params.get("header") or [])
        if auth_header and auth_header.strip():
            custom_headers.append(f"Authorization: {auth_header.strip()}")

        scan_args = types.SimpleNamespace(
            mode=mode,
            concurrency=int(scan_params.get("concurrency", 15)),
            rate_limit=float(scan_params.get("rate_limit", 0.0)),
            timeout=float(scan_params.get("timeout", 10.0)),
            routes=scan_params.get("routes", []),
            routes_file=scan_params.get("routes_file", None),
            wordlist=bool(scan_params.get("wordlist", False)),
            no_discover=bool(scan_params.get("no_discover", False)),
            fuzz_params=bool(scan_params.get("fuzz_params", False)),
            openapi=scan_params.get("openapi", None),
            header=custom_headers,
            cookie=scan_params.get("cookie", None),
            max_routes=int(scan_params.get("max_routes", 1000)),
        )

        timestamp_compact = datetime.now().strftime("%Y%m%d_%H%M%S")
        target_name = target_url
        file_stem = safe_stem(target_url)

        reports_dir = Path("reports")
        reports_dir.mkdir(parents=True, exist_ok=True)
        raw_file = reports_dir / f"raw_{file_stem}_{timestamp_compact}.json"
        report_file = reports_dir / f"report_{file_stem}_{timestamp_compact}.json"

        # 1. Collect live HTTP evidence
        target_evidence = collect_url_evidence(target_url, scan_args, timestamp_compact)

        raw_data = {
            "metadata": {
                "timestamp_iso": datetime.now(timezone.utc).isoformat(),
                "timestamp_compact": timestamp_compact,
                "options": vars(scan_args),
            },
            "targets": [target_evidence]
        }

        with open(raw_file, "w", encoding="utf-8") as f:
            json.dump(raw_data, f, indent=2)

        # 2. Audit evidence with ML triage
        target_reports, _ = audit_results(
            raw_data,
            print_output=False,
            write_reports=True,
            show_404=False,
            show_details=True,
            enable_ml_triage=ml_triage
        )

        target_rep = target_reports.get(target_evidence.get("target_name", target_name))
        if not target_rep and target_reports:
            target_rep = next(iter(target_reports.values()))

        summary = target_rep.get("summary", {}) if target_rep else {}
        sev_counts = summary.get("severity_counts", {})

        job.status = "COMPLETED"
        job.verdict = summary.get("verdict", "INCONCLUSIVE")
        job.probed_routes = summary.get("probed_routes", 0)
        job.vulnerable_routes = summary.get("vulnerable", 0)
        job.high_count = sev_counts.get("HIGH", 0)
        job.medium_count = sev_counts.get("MEDIUM", 0)
        job.low_count = sev_counts.get("LOW", 0)
        job.fp_filtered_count = summary.get("likely_fp_filtered", 0)
        job.raw_report_path = str(raw_file)
        job.audit_report_path = str(report_file)
        job.completed_at = datetime.now(timezone.utc)
        db.commit()

    except Exception as e:
        if job:
            job.status = "FAILED"
            job.error_message = str(e)
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()
