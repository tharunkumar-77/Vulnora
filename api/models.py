"""
api/models.py - SQLAlchemy ORM models for scan jobs and verified domains.
"""

from datetime import datetime, timezone
import uuid
from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text
from api.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_url = Column(String(512), nullable=False)
    mode = Column(String(16), nullable=False, default="passive")
    status = Column(String(20), nullable=False, default="QUEUED")  # QUEUED, RUNNING, COMPLETED, FAILED
    verdict = Column(String(32), nullable=True)
    probed_routes = Column(Integer, default=0)
    vulnerable_routes = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    fp_filtered_count = Column(Integer, default=0)
    ml_triage_enabled = Column(Boolean, default=True)
    raw_report_path = Column(String(512), nullable=True)
    audit_report_path = Column(String(512), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    completed_at = Column(DateTime, nullable=True)


class VerifiedDomain(Base):
    __tablename__ = "verified_domains"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(256), unique=True, index=True, nullable=False)
    token = Column(String(128), nullable=False)
    verified = Column(Boolean, default=False)
    verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow)
