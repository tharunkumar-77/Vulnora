"""
api/safety.py - SSRF validation and active-scan domain-ownership gating.
"""

import os
import socket
import ipaddress
import urllib.parse
from typing import Optional
from fastapi import HTTPException
from sqlalchemy.orm import Session

from api.models import VerifiedDomain

CLOUD_METADATA_NETWORK = ipaddress.ip_network("169.254.0.0/16")
RFC1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def normalize_domain_key(url_or_domain: str) -> str:
    """Normalize a domain string or URL into hostname[:port]."""
    s = url_or_domain.strip().lower()
    if "://" in s:
        parsed = urllib.parse.urlsplit(s)
        return parsed.netloc
    return s.split("/")[0]


def is_local_target(hostname: str) -> bool:
    """Check if hostname refers to localhost loopback."""
    h = hostname.lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def validate_target_url(target_url: str) -> urllib.parse.SplitResult:
    """
    Validate target URL structure and enforce SSRF protections.
    Raises HTTPException(400) if invalid or prohibited by SSRF policy.
    """
    if not target_url or not isinstance(target_url, str):
        raise HTTPException(status_code=400, detail="Target URL must be a non-empty string.")

    target_url = target_url.strip()
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = "http://" + target_url

    try:
        parsed = urllib.parse.urlsplit(target_url)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse target URL: {e}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail=f"Unsupported scheme '{scheme}'. Only HTTP and HTTPS are allowed.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise HTTPException(status_code=400, detail="Target URL must specify a valid hostname.")

    # 1. Local loopback is explicitly allowed for local testing
    if is_local_target(hostname):
        return parsed

    # 2. Resolve hostname or parse IP to enforce SSRF policies
    allow_private = os.environ.get("ALLOW_PRIVATE_TARGETS") == "1"
    resolved_ips = []
    try:
        ip = ipaddress.ip_address(hostname)
        resolved_ips.append(ip)
    except ValueError:
        # Not a raw IP literal; resolve via DNS
        try:
            addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
            for item in addr_info:
                sockaddr = item[4]
                resolved_ips.append(ipaddress.ip_address(sockaddr[0]))
        except socket.gaierror:
            # DNS resolution failed or host not reachable via DNS;
            # Allow through for live HTTP request handling or return 400
            resolved_ips = []

    for ip in resolved_ips:
        # Link-local / AWS / GCP / Azure metadata endpoint: ALWAYS BLOCKED
        if ip in CLOUD_METADATA_NETWORK or ip.is_link_local:
            raise HTTPException(
                status_code=400,
                detail=f"SSRF Protection: Target IP '{ip}' is in forbidden cloud-metadata range 169.254.0.0/16."
            )

        # RFC1918 Private range check
        if any(ip in net for net in RFC1918_NETWORKS) or ip.is_private:
            if not allow_private and not ip.is_loopback:
                raise HTTPException(
                    status_code=400,
                    detail=f"SSRF Protection: Target IP '{ip}' is in private RFC1918 network. Set ALLOW_PRIVATE_TARGETS=1 to permit private scanning."
                )

    return parsed


def check_active_mode_gate(parsed_url: urllib.parse.SplitResult, mode: str, db: Session) -> None:
    """
    Enforce active-mode authorization gate.
    - Passive mode is permitted on any valid URL.
    - Active mode on localhost/127.0.0.1 is permitted automatically.
    - Active mode on external domains requires verified domain ownership in VerifiedDomain.
    """
    if mode != "active":
        return

    hostname = (parsed_url.hostname or "").lower()
    if is_local_target(hostname):
        return

    # Check VerifiedDomain for hostname or netloc
    netloc = (parsed_url.netloc or "").lower()
    verified_record = (
        db.query(VerifiedDomain)
        .filter(
            VerifiedDomain.domain.in_([hostname, netloc]),
            VerifiedDomain.verified.is_(True)
        )
        .first()
    )

    if not verified_record:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Active scanning against external target '{hostname}' is not permitted without domain verification. "
                f"Please request a verification token via POST /api/verify/request, host it at "
                f"https://{hostname}/.well-known/dast-verify.txt, and verify ownership via POST /api/verify/check, "
                f"or switch to passive mode."
            )
        )
