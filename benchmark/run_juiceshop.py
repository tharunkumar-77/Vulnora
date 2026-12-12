#!/usr/bin/env python3
"""
benchmark/run_juiceshop.py - Automated OWASP Juice Shop benchmark runner.
Handles container lifecycle, JWT authentication, active scanning, evaluation, and dataset export.
"""

import sys
import os
import time
import shutil
import subprocess
import argparse
from pathlib import Path

import httpx

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def is_server_reachable(base_url, timeout=2.0):
    """Check if base_url is accepting HTTP requests."""
    try:
        with httpx.Client(timeout=timeout, verify=False) as client:
            resp = client.get(base_url)
            return resp.status_code in (200, 301, 302, 304)
    except Exception:
        return False


def is_docker_available():
    """Check if docker CLI is installed and the Docker daemon is responding."""
    if not shutil.which("docker"):
        return False
    try:
        res = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
        return res.returncode == 0
    except Exception:
        return False


def start_docker_container(container_name="dast-juice-shop", port=3000):
    """Start OWASP Juice Shop container via Docker."""
    print(f"[+] Starting Docker container '{container_name}' on port {port}...")
    cmd = [
        "docker", "run", "-d", "--rm",
        "--name", container_name,
        "-p", f"{port}:3000",
        "bkimminich/juice-shop"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[-] Failed to start Docker container: {res.stderr.strip()}", file=sys.stderr)
        return False
    return True


def stop_docker_container(container_name="dast-juice-shop"):
    """Stop the Docker container."""
    print(f"[+] Stopping Docker container '{container_name}'...")
    subprocess.run(["docker", "stop", container_name], capture_output=True, text=True)


def wait_for_server(base_url, timeout=60.0):
    """Wait for Juice Shop server to become ready (status 200)."""
    print(f"[*] Waiting for {base_url} to become ready (timeout {timeout}s)...")
    start = time.time()
    while time.time() - start < timeout:
        if is_server_reachable(base_url, timeout=2.0):
            print(f"[+] {base_url} is ready!")
            return True
        time.sleep(2)
    return False


def get_jwt_token(base_url):
    """Authenticate or register a test user on Juice Shop to acquire a JWT token."""
    login_url = f"{base_url.rstrip('/')}/rest/user/login"
    register_url = f"{base_url.rstrip('/')}/api/Users"

    # Attempt 1: Default admin credentials
    try:
        with httpx.Client(timeout=5.0, verify=False) as client:
            resp = client.post(login_url, json={"email": "admin@juice-sh.op", "password": "admin123"})
            if resp.status_code == 200:
                data = resp.json()
                token = data.get("authentication", {}).get("token") or data.get("token")
                if token:
                    return token
    except Exception:
        pass

    # Attempt 2: Register a fresh test user and log in
    test_email = f"dast_tester_{int(time.time())}@dast.local"
    test_password = "Password123!"

    try:
        with httpx.Client(timeout=5.0, verify=False) as client:
            reg_resp = client.post(register_url, json={
                "email": test_email,
                "password": test_password,
                "passwordRepeat": test_password,
                "securityQuestion": {
                    "id": 1,
                    "question": "Your eldest sibling's middle name?",
                    "createdAt": "2021-01-01T00:00:00.000Z",
                    "updatedAt": "2021-01-01T00:00:00.000Z"
                },
                "securityAnswer": "dast"
            })
            if reg_resp.status_code in (200, 201):
                login_resp = client.post(login_url, json={"email": test_email, "password": test_password})
                if login_resp.status_code == 200:
                    data = login_resp.json()
                    token = data.get("authentication", {}).get("token") or data.get("token")
                    if token:
                        return token
    except Exception as e:
        print(f"[-] Registration/Login attempt error: {e}", file=sys.stderr)

    return ""


def main():
    parser = argparse.ArgumentParser(description="End-to-end benchmark runner for OWASP Juice Shop.")
    parser.add_argument("--url", default="http://localhost:3000", help="Base URL of Juice Shop (default: http://localhost:3000)")
    parser.add_argument("--keep-container", action="store_true", help="Do not stop the docker container on exit")
    parser.add_argument("--routes-file", default="benchmark/juiceshop_routes.txt", help="Path to seed routes file")
    parser.add_argument("--ground-truth", default="benchmark/juiceshop_ground_truth.json", help="Path to ground truth JSON manifest")
    parser.add_argument("--out-csv", default="datasets/triage_dataset.csv", help="Output path for exported dataset CSV")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    started_container = False
    container_name = "dast-juice-shop"

    try:
        # 1. Check availability
        if not is_server_reachable(base_url):
            print(f"[-] Juice Shop is not reachable at {base_url}.")
            if is_docker_available():
                if start_docker_container(container_name=container_name, port=3000):
                    started_container = True
                    if not wait_for_server(base_url, timeout=60.0):
                        print(f"[-] Timed out waiting for Juice Shop container at {base_url}", file=sys.stderr)
                        return 2
                else:
                    return 2
            else:
                print("\n" + "=" * 75)
                print("[!] OWASP Juice Shop is not running and Docker is not available in PATH.")
                print("[!] To run the live benchmark suite, please start OWASP Juice Shop manually using:")
                print("    Option 1 (Docker):  docker run -d -p 3000:3000 bkimminich/juice-shop")
                print("    Option 2 (Node.js): git clone https://github.com/juice-shop/juice-shop.git && cd juice-shop && npm start")
                print("=" * 75 + "\n")
                return 2

        # 2. Acquire JWT Token
        print(f"[*] Authenticating against {base_url}...")
        jwt_token = get_jwt_token(base_url)
        if jwt_token:
            print(f"[+] JWT token acquired: {jwt_token[:20]}...{jwt_token[-10:]}")
        else:
            print("[-] Warning: Failed to acquire JWT token, proceeding unauthenticated.")

        # 3. Invoke pipeline.py
        print(f"\n[*] Launching DAST active scan against {base_url}...")
        pipeline_cmd = [
            sys.executable, str(PROJECT_ROOT / "pipeline.py"),
            "--url", base_url,
            "--mode", "active",
            "--routes-file", str(PROJECT_ROOT / args.routes_file),
            "--concurrency", "15"
        ]

        if jwt_token:
            pipeline_cmd.extend([
                "--header", f"Authorization: Bearer {jwt_token}",
                "--cookie", f"token={jwt_token}"
            ])

        scan_res = subprocess.run(pipeline_cmd, cwd=str(PROJECT_ROOT))
        print(f"[+] Scan completed with exit code: {scan_res.returncode}")

        # 4. Run evaluate.py on reports/latest.json
        latest_report = PROJECT_ROOT / "reports" / "latest.json"
        if latest_report.is_file():
            print(f"\n[*] Evaluating scan results against {args.ground_truth}...")
            eval_cmd = [
                sys.executable, str(PROJECT_ROOT / "benchmark" / "evaluate.py"),
                str(latest_report),
                "--ground-truth", str(PROJECT_ROOT / args.ground_truth)
            ]
            subprocess.run(eval_cmd, cwd=str(PROJECT_ROOT))

        # 5. Export dataset CSV
        reports_dir = PROJECT_ROOT / "reports"
        raw_files = list(reports_dir.glob("raw_*3000*.json"))
        if not raw_files:
            raw_files = sorted(reports_dir.glob("raw_*.json"), key=os.path.getmtime, reverse=True)[:1]

        if raw_files:
            target_raw = raw_files[0]
            print(f"\n[*] Exporting ML dataset from {target_raw.name}...")
            export_cmd = [
                sys.executable, str(PROJECT_ROOT / "benchmark" / "export_dataset.py"),
                str(target_raw),
                "--out", str(PROJECT_ROOT / args.out_csv),
                "--ground-truth", str(PROJECT_ROOT / args.ground_truth)
            ]
            subprocess.run(export_cmd, cwd=str(PROJECT_ROOT))

        return scan_res.returncode

    finally:
        if started_container and not args.keep_container:
            stop_docker_container(container_name=container_name)


if __name__ == "__main__":
    sys.exit(main())
