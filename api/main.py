"""
api/main.py - Live FastAPI web application and REST API for the DAST scanner.
Supports persistent scan history, background job execution, ML false-positive triage,
and active-scan domain verification gating.
"""

import sys
from pathlib import Path

# Ensure project root is in sys.path
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import os
import json
import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import httpx
from sqlalchemy.orm import Session

from api.database import init_db, get_db
from api.models import ScanJob, VerifiedDomain
from api.safety import validate_target_url, check_active_mode_gate, normalize_domain_key
from api.worker import run_scan_job


# Initialize DB on module load
init_db()

app = FastAPI(
    title="DAST Security Scanner & ML Triage Dashboard",
    description="Automated HTTP dynamic application security scanner with ML false-positive triage",
    version="4.0.0"
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
INDEX_HTML = STATIC_DIR / "index.html"


# --- Pydantic Request / Response Schemas ---

class CreateScanRequest(BaseModel):
    target_url: str = Field(..., description="Target HTTP/HTTPS URL")
    mode: str = Field("passive", description="Scan mode: passive or active")
    wordlist: bool = Field(False, description="Enable route wordlist discovery")
    fuzz_params: bool = Field(False, description="Probe fallback parameters when none discovered")
    concurrency: int = Field(15, ge=1, le=50, description="Max simultaneous in-flight requests")
    auth_header: Optional[str] = Field(None, description="Optional Authorization header token")
    cookie: Optional[str] = Field(None, description="Optional Cookie header string")
    ml_triage: bool = Field(True, description="Enable ML false-positive triage")


class VerifyRequest(BaseModel):
    domain: str = Field(..., description="Target domain or hostname to verify")


# --- Routes ---

@app.get("/", include_in_schema=False)
async def serve_dashboard():
    """Serve the single-page dashboard UI."""
    if not INDEX_HTML.is_file():
        return JSONResponse({"message": "Dashboard UI not found"}, status_code=404)
    return FileResponse(str(INDEX_HTML), media_type="text/html")


@app.post("/api/scans", status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: CreateScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Initiate a new DAST scan job.
    Enforces SSRF validation and domain-verification safety gate.
    """
    mode = payload.mode.lower().strip()
    if mode not in ("passive", "active"):
        raise HTTPException(status_code=400, detail="Mode must be either 'passive' or 'active'.")

    # 1. Validate URL & SSRF
    parsed_url = validate_target_url(payload.target_url)

    # 2. Enforce active-mode authorization gate
    check_active_mode_gate(parsed_url, mode, db)

    # 3. Create persistent ScanJob record
    job_id = str(uuid.uuid4())
    job = ScanJob(
        id=job_id,
        target_url=payload.target_url.strip(),
        mode=mode,
        status="QUEUED",
        ml_triage_enabled=payload.ml_triage
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    # 4. Trigger decoupled background worker
    scan_params = payload.model_dump()
    background_tasks.add_task(run_scan_job, job_id, scan_params)

    return {
        "scan_id": job.id,
        "target_url": job.target_url,
        "mode": job.mode,
        "status": job.status,
        "ml_triage_enabled": job.ml_triage_enabled,
        "created_at": job.created_at.isoformat() if job.created_at else None
    }


@app.get("/api/scans")
async def list_scans(db: Session = Depends(get_db)):
    """List recent scan jobs ordered newest first."""
    jobs = db.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(100).all()
    results = []
    for j in jobs:
        results.append({
            "id": j.id,
            "target_url": j.target_url,
            "mode": j.mode,
            "status": j.status,
            "verdict": j.verdict,
            "probed_routes": j.probed_routes,
            "vulnerable_routes": j.vulnerable_routes,
            "high_count": j.high_count,
            "medium_count": j.medium_count,
            "low_count": j.low_count,
            "fp_filtered_count": j.fp_filtered_count,
            "ml_triage_enabled": j.ml_triage_enabled,
            "created_at": j.created_at.isoformat() if j.created_at else None,
            "completed_at": j.completed_at.isoformat() if j.completed_at else None,
            "error_message": j.error_message
        })
    return results


@app.get("/api/scans/{scan_id}")
async def get_scan_details(scan_id: str, db: Session = Depends(get_db)):
    """Get full scan job metadata and parsed report JSON."""
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail=f"Scan job '{scan_id}' not found.")

    res = {
        "id": job.id,
        "target_url": job.target_url,
        "mode": job.mode,
        "status": job.status,
        "verdict": job.verdict,
        "probed_routes": job.probed_routes,
        "vulnerable_routes": job.vulnerable_routes,
        "high_count": job.high_count,
        "medium_count": job.medium_count,
        "low_count": job.low_count,
        "fp_filtered_count": job.fp_filtered_count,
        "ml_triage_enabled": job.ml_triage_enabled,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "error_message": job.error_message,
        "report": None
    }

    if job.audit_report_path and Path(job.audit_report_path).is_file():
        try:
            with open(job.audit_report_path, "r", encoding="utf-8") as f:
                res["report"] = json.load(f)
        except Exception as e:
            res["report_error"] = str(e)

    return res


@app.get("/api/scans/{scan_id}/download")
async def download_scan_report(scan_id: str, db: Session = Depends(get_db)):
    """Download the completed audit report JSON file."""
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")

    if not job.audit_report_path or not Path(job.audit_report_path).is_file():
        raise HTTPException(status_code=404, detail="Audit report file not available yet.")

    filename = Path(job.audit_report_path).name
    return FileResponse(
        path=job.audit_report_path,
        media_type="application/json",
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    """Delete a scan record and remove associated report files."""
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found.")

    if job.audit_report_path and Path(job.audit_report_path).is_file():
        try:
            Path(job.audit_report_path).unlink()
        except Exception:
            pass
    if job.raw_report_path and Path(job.raw_report_path).is_file():
        try:
            Path(job.raw_report_path).unlink()
        except Exception:
            pass

    db.delete(job)
    db.commit()
    return {"message": f"Scan job '{scan_id}' deleted successfully."}


@app.post("/api/verify/request")
async def request_domain_verification(payload: VerifyRequest, db: Session = Depends(get_db)):
    """
    Generate domain verification token required before running active scans against external hosts.
    """
    domain = normalize_domain_key(payload.domain)
    if not domain:
        raise HTTPException(status_code=400, detail="Domain must be a non-empty string.")

    token = f"dast-verify-{uuid.uuid4().hex[:16]}"
    record = db.query(VerifiedDomain).filter(VerifiedDomain.domain == domain).first()
    if record:
        record.token = token
        record.verified = False
        record.verified_at = None
    else:
        record = VerifiedDomain(
            domain=domain,
            token=token,
            verified=False
        )
        db.add(record)

    db.commit()

    return {
        "domain": domain,
        "token": token,
        "verification_url": f"https://{domain}/.well-known/dast-verify.txt",
        "instructions": (
            f"Host the verification token as plain text at https://{domain}/.well-known/dast-verify.txt "
            f"(or http://) and call POST /api/verify/check to verify ownership."
        )
    }


@app.post("/api/verify/check")
async def check_domain_verification(payload: VerifyRequest, db: Session = Depends(get_db)):
    """
    Verify ownership of an external domain by checking /.well-known/dast-verify.txt.
    """
    domain = normalize_domain_key(payload.domain)
    record = db.query(VerifiedDomain).filter(VerifiedDomain.domain == domain).first()
    if not record:
        raise HTTPException(
            status_code=404,
            detail=f"No verification request found for domain '{domain}'. Call POST /api/verify/request first."
        )

    expected_token = record.token.strip()
    urls_to_try = [
        f"https://{domain}/.well-known/dast-verify.txt",
        f"http://{domain}/.well-known/dast-verify.txt"
    ]

    verified = False
    last_err = ""

    async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, verify=False) as client:
        for url in urls_to_try:
            try:
                resp = await client.get(url)
                if resp.status_code == 200 and expected_token in resp.text:
                    verified = True
                    break
                else:
                    last_err = f"HTTP {resp.status_code} at {url}"
            except Exception as e:
                last_err = str(e)

    if verified:
        record.verified = True
        record.verified_at = datetime.now(timezone.utc)
        db.commit()
        return {
            "domain": domain,
            "verified": True,
            "message": f"Domain '{domain}' successfully verified for active scanning."
        }
    else:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Domain verification failed for '{domain}'. Expected token '{expected_token}' "
                f"was not found at /.well-known/dast-verify.txt. Last error: {last_err}"
            )
        )
