#!/usr/bin/env python3
"""
pipeline.py - Dynamic DAST collection engine for C++ HTTP servers and live HTTP/HTTPS targets.
Discovers targets, compiles/launches C++ test servers or probes live URLs, discovers routes
(static extraction, robots.txt, wordlist, BFS crawler), performs HTTP probing via httpx,
optionally conducts active security probes (e.g. CORS), generates raw evidence, and delegates
analysis to audit.py.
"""

import sys
import os
import re
import shlex
import shutil
import socket
import subprocess
import json
import time
import tempfile
import argparse
import urllib.parse
import asyncio
from pathlib import Path
from datetime import datetime, timezone

import httpx
from bs4 import BeautifulSoup

from audit import audit_results

WORDLIST = [
    "/login", "/logout", "/admin", "/api", "/health", "/status",
    "/profile", "/dashboard", "/session", "/checkout", "/register",
    "/account", "/settings", "/robots.txt"
]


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


def find_compiler():
    """Detect clang++ or g++ in PATH or standard installation locations."""
    for name in ["clang++", "g++"]:
        found = shutil.which(name)
        if found:
            return found

    if sys.platform == "win32":
        candidates = [
            r"C:\Program Files\LLVM\bin\clang++.exe",
            r"C:\Program Files (x86)\LLVM\bin\clang++.exe",
            r"C:\msys64\ucrt64\bin\g++.exe",
            r"C:\msys64\mingw64\bin\g++.exe",
            r"C:\MinGW\bin\g++.exe",
        ]
        for path in candidates:
            if os.path.isfile(path):
                return path

    return None


def compile_target(compiler_path, src_path, output_path, std_flag="c++17", cxxflags="", libs=""):
    """Compile a C++ source file into an executable."""
    cmd = [compiler_path, f"-std={std_flag}", str(src_path), "-o", str(output_path)]
    if cxxflags:
        cmd.extend(shlex.split(cxxflags))
    if libs:
        cmd.extend(shlex.split(libs))

    if sys.platform == "win32":
        cmd.append("-lws2_32")

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        err_msg = res.stderr.strip() if res.stderr else res.stdout.strip()
        return False, err_msg
    return True, ""


def get_free_port():
    """Find a free port on 127.0.0.1 by ephemeral binding."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port, proc, timeout=10.0):
    """Wait for server to begin accepting TCP connections, checking for premature exit."""
    start = time.time()
    while time.time() - start < timeout:
        ret = proc.poll()
        if ret is not None:
            stdout_txt = ""
            stderr_txt = ""
            try:
                out, err = proc.communicate(timeout=0.5)
                stdout_txt = out.decode("utf-8", errors="replace") if out else ""
                stderr_txt = err.decode("utf-8", errors="replace") if err else ""
            except Exception:
                pass
            return False, f"Process exited prematurely with code {ret}. stdout: {stdout_txt} stderr: {stderr_txt}"

        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True, ""
        except (socket.error, OSError):
            time.sleep(0.05)

    return False, f"Timed out after {timeout}s waiting for 127.0.0.1:{port}"


def shutdown_server(proc, port):
    """Gracefully shutdown server via HTTP GET /shutdown, fallback to terminate/kill."""
    if proc is None:
        return
    try:
        with httpx.Client(timeout=1.5) as client:
            client.get(f"http://127.0.0.1:{port}/shutdown")
    except Exception:
        pass

    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def static_extract_routes(src_path):
    """Extract string literals matching route paths from C++ source code in source order."""
    try:
        content = Path(src_path).read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        print(f"[-] Warning: Failed to read {src_path} for static extraction: {e}", file=sys.stderr)
        return []

    clean_code = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
    clean_code = re.sub(r"//.*", "", clean_code)

    extracted = []
    seen = set()
    for match in re.finditer(r'"([^"\\]*(?:\\.[^"\\]*)*)"', clean_code):
        literal = match.group(1)

        get_m = re.match(r"GET\s+(/[^\s\?\#\%]*)", literal)
        if get_m:
            path = get_m.group(1)
            if path != "/shutdown" and path not in seen:
                seen.add(path)
                extracted.append(path)
            continue

        if literal.startswith("/") and not literal.startswith("//"):
            if " " in literal or "%" in literal or "\\" in literal:
                continue
            path = literal.split("?")[0].split("#")[0]
            if path != "/shutdown" and path not in seen:
                seen.add(path)
                extracted.append(path)

    return extracted


REDIRECT_PARAM_NAMES = {
    "next", "redirect", "redirect_url", "url", "return", "returnto",
    "return_url", "dest", "destination", "continue", "goto", "redir",
    "target", "callback", "to"
}


class RateLimiter:
    """Async rate limiter enforcing a maximum number of requests per second."""
    def __init__(self, rate: float):
        self.rate = rate
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.lock = asyncio.Lock()
        self.last_time = 0.0

    async def wait(self):
        if self.interval <= 0:
            return
        async with self.lock:
            now = asyncio.get_running_loop().time()
            elapsed = now - self.last_time
            if elapsed < self.interval:
                await asyncio.sleep(self.interval - elapsed)
                self.last_time = asyncio.get_running_loop().time()
            else:
                self.last_time = now


def load_openapi_routes(spec_source, timeout=10.0):
    """
    Parse an OpenAPI 3.x or Swagger 2.0 JSON spec from a file path or URL.
    Returns (routes_dict, route_params_dict).
    routes_dict: {resolved_path: {"openapi"}}
    route_params_dict: {resolved_path: set(query_param_names)}
    """
    spec = None
    source_str = str(spec_source).strip()
    if source_str.startswith("http://") or source_str.startswith("https://"):
        try:
            with httpx.Client(verify=False, timeout=timeout) as client:
                resp = client.get(source_str)
                if resp.status_code == 200:
                    spec = resp.json()
        except Exception as e:
            print(f"[-] Warning: Failed to fetch OpenAPI spec from {source_str}: {e}", file=sys.stderr)
            return {}, {}
    else:
        p = Path(source_str)
        if p.is_file():
            try:
                spec = json.loads(p.read_text(encoding="utf-8"))
            except Exception as e:
                print(f"[-] Warning: Failed to read OpenAPI file {source_str}: {e}", file=sys.stderr)
                return {}, {}
        else:
            print(f"[-] Warning: OpenAPI file not found: {source_str}", file=sys.stderr)
            return {}, {}

    if not isinstance(spec, dict):
        return {}, {}

    routes = {}
    route_params = {}

    base_path = ""
    if "basePath" in spec and isinstance(spec["basePath"], str):
        base_path = spec["basePath"].strip()
        if base_path == "/":
            base_path = ""

    paths_obj = spec.get("paths", {})
    if isinstance(paths_obj, dict):
        for raw_path, path_item in paths_obj.items():
            if not isinstance(raw_path, str) or not isinstance(path_item, dict):
                continue

            full_path = f"{base_path.rstrip('/')}/{raw_path.lstrip('/')}" if base_path else raw_path
            if not full_path.startswith("/"):
                full_path = "/" + full_path

            resolved_path = re.sub(r"\{[^\}]+\}", "1", full_path)
            resolved_path = resolved_path.split("?")[0].split("#")[0]
            if not resolved_path:
                resolved_path = "/"

            routes.setdefault(resolved_path, set()).add("openapi")
            params_set = route_params.setdefault(resolved_path, set())

            # Path-level parameters
            for p in path_item.get("parameters", []):
                if isinstance(p, dict) and p.get("in") == "query" and p.get("name"):
                    params_set.add(str(p["name"]))

            # Operation-level parameters
            for method in ("get", "post", "put", "delete", "patch", "options", "head"):
                op = path_item.get(method)
                if isinstance(op, dict):
                    for p in op.get("parameters", []):
                        if isinstance(p, dict) and p.get("in") == "query" and p.get("name"):
                            params_set.add(str(p["name"]))

    return routes, route_params


def fetch_robots_routes(base_url, timeout=5.0):
    """Fetch /robots.txt from base_url and extract Disallow/Allow paths."""
    routes = []
    try:
        with httpx.Client(verify=False, follow_redirects=True, timeout=timeout) as client:
            resp = client.get(base_url.rstrip("/") + "/robots.txt")
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    line = line.strip()
                    m = re.match(r"^(?:disallow|allow):\s*(/\S*)", line, re.IGNORECASE)
                    if m:
                        path = m.group(1).split("?")[0].split("#")[0]
                        path = re.sub(r"\*.*", "", path)
                        if path and path != "/shutdown" and path.startswith("/"):
                            routes.append(path)
    except Exception:
        pass
    return routes


def fetch_sitemap_routes(base_url, timeout=5.0):
    """Fetch /sitemap.xml from base_url and extract same-origin <loc> paths."""
    routes = []
    parsed_base = urllib.parse.urlsplit(base_url)
    try:
        with httpx.Client(verify=False, follow_redirects=True, timeout=timeout) as client:
            resp = client.get(base_url.rstrip("/") + "/sitemap.xml")
            if resp.status_code == 200:
                for m in re.finditer(r"<loc>\s*(https?://[^<\s]+)\s*</loc>", resp.text, re.IGNORECASE):
                    loc_url = m.group(1).strip()
                    parsed_loc = urllib.parse.urlsplit(loc_url)
                    if parsed_loc.netloc.lower() == parsed_base.netloc.lower():
                        path = parsed_loc.path or "/"
                        if not path.startswith("/"):
                            path = "/" + path
                        if path != "/shutdown":
                            routes.append(path)
    except Exception:
        pass
    return routes


def parse_html_discovery(html_body, current_route, origin, route_params):
    """
    Extract same-origin links, form actions, and input/select/textarea parameter names using BeautifulSoup.
    Preserves query parameters in route_params.
    Returns set of discovered same-origin route paths.
    """
    discovered_routes = set()
    if not html_body:
        return discovered_routes

    try:
        soup = BeautifulSoup(html_body, "html.parser")
    except Exception:
        return discovered_routes

    current_full_url = f"{origin}{current_route}" if current_route.startswith("/") else f"{origin}/{current_route}"
    parsed_origin = urllib.parse.urlsplit(origin)

    # 1. <a> links
    for a in soup.find_all("a", href=True):
        raw_href = a["href"].strip()
        if not raw_href or raw_href.startswith("#") or raw_href.startswith("javascript:") or raw_href.startswith("mailto:"):
            continue

        resolved = urllib.parse.urljoin(current_full_url, raw_href)
        parsed = urllib.parse.urlsplit(resolved)

        if parsed.netloc.lower() == parsed_origin.netloc.lower():
            path = parsed.path or "/"
            if not path.startswith("/"):
                path = "/" + path
            if path != "/shutdown":
                discovered_routes.add(path)
                if parsed.query:
                    for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                        if k:
                            route_params.setdefault(path, set()).add(k)

    # 2. <form> actions and inputs
    for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        if action:
            resolved = urllib.parse.urljoin(current_full_url, action)
            parsed = urllib.parse.urlsplit(resolved)
            if parsed.netloc.lower() == parsed_origin.netloc.lower():
                path = parsed.path or "/"
                if not path.startswith("/"):
                    path = "/" + path
            else:
                path = None
        else:
            path = current_route

        if path and path != "/shutdown":
            discovered_routes.add(path)
            for inp in form.find_all(["input", "select", "textarea"]):
                name = inp.get("name", "").strip()
                if name:
                    route_params.setdefault(path, set()).add(name)

    return discovered_routes


def extract_unescaped_metachars(window: str) -> list[str]:
    """
    Check for unescaped HTML metacharacters (<, ", ') originating from
    the canary payload within the window immediately following the canary token.
    Properly escaped reflections (&lt;, &quot;, &#x27;, &gt;) are ignored.
    """
    if not window:
        return []

    # If the payload was closed with &gt; or &#62; or &#x3e;, only inspect up to that payload boundary
    for gt_entity in ("&gt;", "&#62;", "&#x3e;", "&#x3E;"):
        gt_pos = window.find(gt_entity)
        if gt_pos != -1:
            window = window[:gt_pos]
            break

    unescaped = []

    # Check for unescaped '<'
    lt_escaped = any(ent in window for ent in ("&lt;", "&#60;", "&#x3c;", "&#x3C;"))
    if "<" in window and not lt_escaped:
        unescaped.append("<")

    # Check for unescaped '"'
    quot_escaped = any(ent in window for ent in ("&quot;", "&#34;", "&#x22;"))
    if '"' in window and not quot_escaped:
        unescaped.append('"')

    # Check for unescaped "'"
    apos_escaped = any(ent in window for ent in ("&#x27;", "&#39;", "&apos;"))
    if "'" in window and not apos_escaped:
        unescaped.append("'")

    return unescaped


async def scan_base_url_async(base_url, target_name, source_file, initial_routes, args, route_params=None):
    """
    Async HTTP probing and BFS crawling loop for both C++ test servers and live URLs.
    Supports concurrency, rate-limiting, OpenAPI/Swagger discovery, HTML parameter discovery,
    and active security probes (CORS, Open Redirect, Reflected XSS).
    """
    if route_params is None:
        route_params = {}

    start_time = time.time()
    parsed_base = urllib.parse.urlsplit(base_url)
    scheme = parsed_base.scheme.lower() or "http"
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"

    # Load OpenAPI if provided
    if getattr(args, "openapi", None):
        o_routes, o_params = load_openapi_routes(args.openapi, timeout=args.timeout)
        for r, srcs in o_routes.items():
            initial_routes.setdefault(r, set()).update(srcs)
        for r, p_set in o_params.items():
            route_params.setdefault(r, set()).update(p_set)

    # Normalize initial_routes and extract any query params in them
    normalized_initial = {}
    for r, srcs in initial_routes.items():
        parsed_r = urllib.parse.urlsplit(r)
        path = parsed_r.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        normalized_initial.setdefault(path, set()).update(srcs)
        if parsed_r.query:
            for k, _ in urllib.parse.parse_qsl(parsed_r.query, keep_blank_values=True):
                if k:
                    route_params.setdefault(path, set()).add(k)
    initial_routes = normalized_initial

    client_headers = {}
    if getattr(args, "header", None):
        for h in args.header:
            if ":" in h:
                hk, hv = h.split(":", 1)
                client_headers[hk.strip()] = hv.strip()
    if getattr(args, "cookie", None):
        client_headers["Cookie"] = args.cookie
    if "User-Agent" not in client_headers and "user-agent" not in client_headers:
        client_headers["User-Agent"] = "DAST-Scanner/1.0"

    queue = [(r, 0) for r in initial_routes.keys()]
    seen_routes = set(initial_routes.keys())
    probed_routes = {}

    concurrency = max(1, getattr(args, "concurrency", 15))
    sem = asyncio.Semaphore(concurrency)
    rate_limiter = RateLimiter(getattr(args, "rate_limit", 0.0))
    req_timeout = httpx.Timeout(args.timeout, connect=max(10.0, args.timeout))

    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=req_timeout, headers=client_headers) as client:
        # Phase 1: Probing & Crawling
        while queue and len(probed_routes) < args.max_routes:
            batch = []
            while queue and len(batch) < concurrency and (len(probed_routes) + len(batch)) < args.max_routes:
                batch.append(queue.pop(0))

            async def probe_one(curr_route, depth):
                req_url = f"{origin}{curr_route}" if curr_route.startswith("/") else f"{origin}/{curr_route}"
                try:
                    async with sem:
                        await rate_limiter.wait()
                        resp = await client.get(req_url)
                    status_code = resp.status_code
                    raw_headers = [
                        (k.decode("latin1", errors="replace"), v.decode("latin1", errors="replace"))
                        for k, v in resp.headers.raw
                    ]
                    content_type = resp.headers.get("content-type", "")
                    body_bytes = resp.content
                    body_len = len(body_bytes)
                    try:
                        body_str = resp.text
                    except Exception:
                        body_str = ""
                    err = ""
                except Exception as e:
                    status_code = 0
                    raw_headers = []
                    content_type = ""
                    body_len = 0
                    body_str = ""
                    err = str(e)

                return curr_route, depth, req_url, status_code, raw_headers, content_type, body_len, body_str, err

            batch_results = await asyncio.gather(*(probe_one(r, d) for r, d in batch))

            for curr_route, depth, req_url, status_code, raw_headers, content_type, body_len, body_str, err in batch_results:
                sources = list(initial_routes.get(curr_route, {"crawler"}))
                route_data = {
                    "endpoint": curr_route,
                    "discovered_via": sources,
                    "status_code": status_code,
                    "headers": raw_headers,
                    "content_type": content_type,
                    "body_length": body_len,
                    "error": err,
                    "scheme": scheme,
                    "active_probes": {}
                }
                probed_routes[curr_route] = route_data

                # Discover links & forms
                if not args.no_discover and depth < 3 and (len(probed_routes) + len(queue)) < args.max_routes:
                    discovered_links = set()

                    # Check Location header in 3xx
                    for hk, hv in raw_headers:
                        if hk.lower() == "location":
                            loc = hv.strip()
                            resolved_loc = urllib.parse.urljoin(req_url, loc)
                            parsed_loc = urllib.parse.urlsplit(resolved_loc)
                            if parsed_loc.netloc.lower() == parsed_base.netloc.lower():
                                loc_path = parsed_loc.path or "/"
                                if not loc_path.startswith("/"):
                                    loc_path = "/" + loc_path
                                if loc_path != "/shutdown":
                                    discovered_links.add(loc_path)
                                    if parsed_loc.query:
                                        for k, _ in urllib.parse.parse_qsl(parsed_loc.query, keep_blank_values=True):
                                            if k:
                                                route_params.setdefault(loc_path, set()).add(k)

                    # HTML parsing: only run BeautifulSoup if content_type contains html or xml
                    ct_low = content_type.lower()
                    if body_str and ("html" in ct_low or "xml" in ct_low):
                        html_links = parse_html_discovery(body_str, curr_route, origin, route_params)
                        discovered_links.update(html_links)

                    for link in sorted(discovered_links):
                        if link not in probed_routes and link not in seen_routes:
                            seen_routes.add(link)
                            initial_routes.setdefault(link, set()).add("crawler")
                            queue.append((link, depth + 1))

        # Phase 2: Active probes (--mode active)
        if getattr(args, "mode", "passive") == "active":
            eligible = [
                (r, data) for r, data in probed_routes.items()
                if not data.get("error") and data.get("status_code", 0) not in (0, 404)
            ]

            async def do_cors(curr_route):
                req_url = f"{origin}{curr_route}" if curr_route.startswith("/") else f"{origin}/{curr_route}"
                try:
                    async with sem:
                        await rate_limiter.wait()
                        cors_resp = await client.get(req_url, headers={"Origin": "https://evil-dast-test.invalid"})
                    cors_headers = [
                        (k.decode("latin1", errors="replace"), v.decode("latin1", errors="replace"))
                        for k, v in cors_resp.headers.raw
                    ]
                    return {
                        "status_code": cors_resp.status_code,
                        "headers": cors_headers,
                        "error": ""
                    }
                except Exception as ce:
                    return {
                        "status_code": 0,
                        "headers": [],
                        "error": str(ce)
                    }

            async def do_open_redirect(curr_route):
                results = []
                known_p = route_params.get(curr_route, set())
                matched_p = [p for p in known_p if p.lower() in REDIRECT_PARAM_NAMES]
                if not matched_p and args.fuzz_params:
                    matched_p = ["next", "redirect"]

                payload = "https://evil-dast-redirect.invalid/check"
                base_target = f"{origin}{curr_route}" if curr_route.startswith("/") else f"{origin}/{curr_route}"

                for p in matched_p:
                    probe_url = f"{base_target}?{urllib.parse.urlencode({p: payload})}"
                    try:
                        async with sem:
                            await rate_limiter.wait()
                            r_resp = await client.get(probe_url)
                        loc_header = r_resp.headers.get("location", "")
                        results.append({
                            "param": p,
                            "payload": payload,
                            "status_code": r_resp.status_code,
                            "location": loc_header,
                            "error": ""
                        })
                    except Exception as re_err:
                        results.append({
                            "param": p,
                            "payload": payload,
                            "status_code": 0,
                            "location": "",
                            "error": str(re_err)
                        })
                return results

            async def do_reflected_xss(curr_route):
                results = []
                known_p = sorted(route_params.get(curr_route, set()))[:10]
                if not known_p and args.fuzz_params:
                    xss_candidates = ["q", "search"]
                else:
                    xss_candidates = known_p

                payload = 'dastxss7f3a<"\'>'
                token = "dastxss7f3a"
                base_target = f"{origin}{curr_route}" if curr_route.startswith("/") else f"{origin}/{curr_route}"

                for p in xss_candidates:
                    probe_url = f"{base_target}?{urllib.parse.urlencode({p: payload})}"
                    try:
                        async with sem:
                            await rate_limiter.wait()
                            x_resp = await client.get(probe_url)
                        body_str = x_resp.text
                        ct = x_resp.headers.get("content-type", "")
                        token_reflected = token in body_str
                        unescaped_chars = []
                        snippet = ""
                        if token_reflected:
                            for m in re.finditer(re.escape(token), body_str):
                                pos = m.start()
                                window = body_str[pos + len(token): pos + len(token) + 40]
                                chars = extract_unescaped_metachars(window)
                                if chars:
                                    unescaped_chars = chars
                                    s_start = max(0, pos - 40)
                                    s_end = min(len(body_str), pos + len(token) + 60)
                                    snippet = body_str[s_start:s_end]
                                    break
                            if not snippet:
                                pos = body_str.find(token)
                                s_start = max(0, pos - 40)
                                s_end = min(len(body_str), pos + len(token) + 60)
                                snippet = body_str[s_start:s_end]

                        results.append({
                            "param": p,
                            "payload": payload,
                            "status_code": x_resp.status_code,
                            "content_type": ct,
                            "token_reflected": token_reflected,
                            "unescaped_chars": unescaped_chars,
                            "snippet": snippet,
                            "error": ""
                        })
                    except Exception as xe:
                        results.append({
                            "param": p,
                            "payload": payload,
                            "status_code": 0,
                            "content_type": "",
                            "token_reflected": False,
                            "unescaped_chars": [],
                            "snippet": "",
                            "error": str(xe)
                        })
                return results

            async def run_active_probes(curr_route, data):
                cors_res, redir_res, xss_res = await asyncio.gather(
                    do_cors(curr_route),
                    do_open_redirect(curr_route),
                    do_reflected_xss(curr_route)
                )
                data["active_probes"]["cors"] = cors_res
                data["active_probes"]["open_redirect"] = redir_res
                data["active_probes"]["reflected_xss"] = xss_res

            await asyncio.gather(*(run_active_probes(r, d) for r, d in eligible))

    # Attach params to every route
    for curr_route, data in probed_routes.items():
        data["params"] = sorted(route_params.get(curr_route, set()))

    duration = round(time.time() - start_time, 3)
    return {
        "target_name": target_name,
        "source_file": str(source_file),
        "duration": duration,
        "discovered_routes_count": len(initial_routes),
        "routes": list(probed_routes.values())
    }


def scan_base_url(base_url, target_name, source_file, initial_routes, args, route_params=None):
    """Synchronous wrapper for scan_base_url_async driven by asyncio.run."""
    return asyncio.run(scan_base_url_async(base_url, target_name, source_file, initial_routes, args, route_params))


def collect_target_evidence(target_path, compiler, args, timestamp_compact):
    """
    Compile, launch local C++ server, discover routes, probe, crawl, and return raw evidence dictionary.
    """
    src_file = Path(target_path).resolve()
    target_name = src_file.name
    print(f"\n[*] Processing target: {target_name} ({src_file})")

    start_time = time.time()
    temp_dir = tempfile.gettempdir()
    suffix = ".exe" if sys.platform == "win32" else ""
    bin_path = Path(temp_dir) / f"dast_dyn_{os.getpid()}_{int(time.time()*1000)%1000000}{suffix}"

    proc = None
    target_port = None

    try:
        # 1. Compile
        print(f"[+] Compiling with {compiler} ({args.std})...")
        success, compile_err = compile_target(
            compiler, src_file, bin_path,
            std_flag=args.std, cxxflags=args.cxxflags, libs=args.libs
        )
        if not success:
            print(f"[-] Compilation failed for {src_file}:", file=sys.stderr)
            print(compile_err, file=sys.stderr)
            return {
                "target_name": target_name,
                "source_file": str(src_file),
                "compile_error": compile_err,
                "duration": round(time.time() - start_time, 3),
                "routes": []
            }

        # 2. Select Port & Mode
        if args.port_mode == "none":
            if not args.port:
                raise ValueError("--port N is required when --port-mode none is specified")
            target_port = args.port
        else:
            target_port = args.port if args.port else get_free_port()

        # 3. Launch Process
        launch_cmd = [str(bin_path)]
        launch_env = os.environ.copy()

        if args.port_mode == "arg":
            launch_cmd.append(str(target_port))
        elif args.port_mode == "env":
            launch_env["PORT"] = str(target_port)

        print(f"[+] Launching server process on port {target_port} (mode: {args.port_mode})...")
        proc = subprocess.Popen(
            launch_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=launch_env
        )

        ready, launch_err = wait_for_port(target_port, proc, timeout=args.startup_timeout)
        if not ready:
            print(f"[-] Server failed to accept connections on port {target_port}: {launch_err}", file=sys.stderr)
            return {
                "target_name": target_name,
                "source_file": str(src_file),
                "launch_error": launch_err,
                "duration": round(time.time() - start_time, 3),
                "routes": []
            }

        # 4. Route Discovery (Static in source order + User + Root + Wordlist)
        initial_routes = {}
        route_params = {}

        if not args.no_discover:
            static_routes = static_extract_routes(src_file)
            for r in static_routes:
                initial_routes.setdefault(r, set()).add("static")

        initial_routes.setdefault("/", set()).add("root")

        if args.routes:
            for r in args.routes:
                parsed_r = urllib.parse.urlsplit(r)
                norm_r = parsed_r.path if parsed_r.path.startswith("/") else f"/{parsed_r.path}"
                initial_routes.setdefault(norm_r, set()).add("user")
                if parsed_r.query:
                    for k, _ in urllib.parse.parse_qsl(parsed_r.query, keep_blank_values=True):
                        if k:
                            route_params.setdefault(norm_r, set()).add(k)

        if args.routes_file:
            rf_path = Path(args.routes_file)
            if rf_path.is_file():
                for line in rf_path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        parsed_r = urllib.parse.urlsplit(line)
                        norm_r = parsed_r.path if parsed_r.path.startswith("/") else f"/{parsed_r.path}"
                        initial_routes.setdefault(norm_r, set()).add("user")
                        if parsed_r.query:
                            for k, _ in urllib.parse.parse_qsl(parsed_r.query, keep_blank_values=True):
                                if k:
                                    route_params.setdefault(norm_r, set()).add(k)

        if not args.no_discover and args.wordlist:
            for w in WORDLIST:
                initial_routes.setdefault(w, set()).add("wordlist")

        if getattr(args, "openapi", None):
            op_routes, op_params = load_openapi_routes(args.openapi, timeout=args.timeout)
            for opr, srcs in op_routes.items():
                initial_routes.setdefault(opr, set()).update(srcs)
            for opr, p_set in op_params.items():
                route_params.setdefault(opr, set()).update(p_set)

        total_discovered_count = len(initial_routes)
        print(f"[+] Initial route discovery: {total_discovered_count} route(s)")

        base_url = f"http://127.0.0.1:{target_port}"
        return scan_base_url(base_url, target_name, str(src_file), initial_routes, args, route_params=route_params)

    finally:
        # Shutdown server
        if proc is not None and target_port is not None:
            shutdown_server(proc, target_port)

        # Cleanup binary
        if bin_path.is_file():
            try:
                bin_path.unlink()
            except Exception as e:
                print(f"[!] Warning: failed to unlink temp binary {bin_path}: {e}", file=sys.stderr)


def collect_url_evidence(url_str, args, timestamp_compact):
    """
    Collect live URL evidence by running scan_base_url over HTTP/HTTPS target.
    """
    parsed = urllib.parse.urlsplit(url_str)
    if not parsed.scheme or not parsed.netloc:
        url_str = "https://" + url_str
        parsed = urllib.parse.urlsplit(url_str)

    base_url = f"{parsed.scheme}://{parsed.netloc}"
    target_name = url_str

    initial_routes = {}
    route_params = {}
    initial_routes.setdefault("/", set()).add("root")

    if parsed.path and parsed.path != "/":
        norm_p = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
        initial_routes.setdefault(norm_p, set()).add("url_path")
        if parsed.query:
            for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                if k:
                    route_params.setdefault(norm_p, set()).add(k)

    if args.routes:
        for r in args.routes:
            parsed_r = urllib.parse.urlsplit(r)
            norm_r = parsed_r.path if parsed_r.path.startswith("/") else f"/{parsed_r.path}"
            initial_routes.setdefault(norm_r, set()).add("user")
            if parsed_r.query:
                for k, _ in urllib.parse.parse_qsl(parsed_r.query, keep_blank_values=True):
                    if k:
                        route_params.setdefault(norm_r, set()).add(k)

    if args.routes_file:
        rf_path = Path(args.routes_file)
        if rf_path.is_file():
            for line in rf_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parsed_r = urllib.parse.urlsplit(line)
                    norm_r = parsed_r.path if parsed_r.path.startswith("/") else f"/{parsed_r.path}"
                    initial_routes.setdefault(norm_r, set()).add("user")
                    if parsed_r.query:
                        for k, _ in urllib.parse.parse_qsl(parsed_r.query, keep_blank_values=True):
                            if k:
                                route_params.setdefault(norm_r, set()).add(k)

    if not args.no_discover and args.wordlist:
        for w in WORDLIST:
            initial_routes.setdefault(w, set()).add("wordlist")

    if not args.no_discover:
        robots_routes = fetch_robots_routes(base_url, timeout=args.timeout)
        for rr in robots_routes:
            initial_routes.setdefault(rr, set()).add("robots")

        sitemap_routes = fetch_sitemap_routes(base_url, timeout=args.timeout)
        for sr in sitemap_routes:
            initial_routes.setdefault(sr, set()).add("sitemap")

    if getattr(args, "openapi", None):
        op_routes, op_params = load_openapi_routes(args.openapi, timeout=args.timeout)
        for opr, srcs in op_routes.items():
            initial_routes.setdefault(opr, set()).update(srcs)
        for opr, p_set in op_params.items():
            route_params.setdefault(opr, set()).update(p_set)

    print(f"\n[*] Processing target: {target_name} ({base_url})")
    print(f"[+] Initial route discovery: {len(initial_routes)} route(s)")
    return scan_base_url(base_url, target_name, url_str, initial_routes, args, route_params=route_params)


def collect_targets_from_args(targets):
    """Resolve file paths and directories into a list of .cpp file paths."""
    resolved = []
    for t in targets:
        p = Path(t)
        if p.is_dir():
            for cpp_file in sorted(p.glob("*.cpp")):
                resolved.append(cpp_file)
        elif p.is_file():
            resolved.append(p)
        else:
            print(f"[-] Warning: Target '{t}' does not exist as file or directory.", file=sys.stderr)
    return resolved


def main():
    parser = argparse.ArgumentParser(
        description="Modular Python DAST scanner for C++ test servers and live HTTP/HTTPS targets."
    )
    parser.add_argument("targets", nargs="*", default=[], help="C++ source file(s) or directories to scan (optional if --url is used)")
    parser.add_argument("--url", action="append", default=[], help="Live HTTP/HTTPS base URL to scan. Repeatable.")
    parser.add_argument(
        "--mode", choices=["passive", "active"], default="passive",
        help="Scan mode: 'passive' (header/cookie audit only) or 'active' (includes active probes like CORS, Open Redirect, Reflected XSS)"
    )
    parser.add_argument("--concurrency", type=int, default=15, help="Max simultaneous in-flight requests (default 15)")
    parser.add_argument("--rate-limit", type=float, default=0.0, help="Max requests per second (0 = unlimited)")
    parser.add_argument("--openapi", type=str, default=None, help="Path to local OpenAPI/Swagger JSON or URL")
    parser.add_argument("--fuzz-params", action="store_true", help="Probe fallback parameters when none discovered")
    parser.add_argument("--header", action="append", default=[], help="Custom HTTP header to send with requests ('Key: Value'). Repeatable.")
    parser.add_argument("--cookie", type=str, default=None, help="Custom Cookie header value to send with requests")
    parser.add_argument("--routes", nargs="*", help="Extra routes to probe")
    parser.add_argument("--routes-file", help="Path to file containing one route per line")
    parser.add_argument(
        "--port-mode", choices=["arg", "env", "none"], default="arg",
        help="Port binding mode: 'arg' (argv[1]), 'env' (PORT env var), 'none' (hardcoded)"
    )
    parser.add_argument("--port", type=int, help="Fixed port (required if port-mode is none)")
    parser.add_argument("--wordlist", action="store_true", help="Enable built-in route wordlist discovery")
    parser.add_argument("--show-404", action="store_true", help="Show 404 NOT_FOUND rows in the terminal table")
    parser.add_argument("--no-details", action="store_true", help="Suppress findings explanation section")
    parser.add_argument("--ml-triage", action="store_true", help="Enable ML false-positive triage for active findings")
    parser.add_argument("--no-discover", action="store_true", help="Probe only specified routes and /")
    parser.add_argument("--max-routes", type=int, default=1000, help="Maximum number of routes to probe per target (default 1000)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default 10)")
    parser.add_argument("--startup-timeout", type=float, default=10.0, help="Server startup timeout in seconds (default 10)")
    parser.add_argument("--std", default="c++17", help="C++ standard flag (default c++17)")
    parser.add_argument("--cxxflags", default="", help="Extra compiler flags")
    parser.add_argument("--libs", default="", help="Extra linker flags/libraries")

    args = parser.parse_args()

    # Validate that at least one C++ target or --url is provided
    if not args.targets and not args.url:
        parser.error("At least one C++ target or --url must be provided.")

    target_files = collect_targets_from_args(args.targets) if args.targets else []
    compiler = None
    if target_files:
        compiler = find_compiler()
        if not compiler:
            print("[-] Error: No C++ compiler (clang++ or g++) detected on PATH or standard locations.", file=sys.stderr)
            return 2
    elif args.targets and not target_files and not args.url:
        print("[-] Error: No valid .cpp files found to scan.", file=sys.stderr)
        return 2

    # Remove obsolete report.json from root if present
    root_old_report = Path("report.json")
    if root_old_report.is_file():
        try:
            root_old_report.unlink()
        except Exception:
            pass

    # Ensure reports directory exists
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    timestamp_compact = datetime.now().strftime("%Y%m%d_%H%M%S")
    timestamp_iso = datetime.now(timezone.utc).isoformat()

    all_raw_targets = []

    # 1. Process C++ targets
    for target_path in target_files:
        target_raw = collect_target_evidence(target_path, compiler, args, timestamp_compact)
        all_raw_targets.append(target_raw)

        raw_stem = safe_stem(target_path)
        raw_report_file = reports_dir / f"raw_{raw_stem}_{timestamp_compact}.json"
        raw_wrapper = {
            "metadata": {
                "timestamp_iso": timestamp_iso,
                "timestamp_compact": timestamp_compact,
                "compiler": compiler,
                "options": {
                    "port_mode": args.port_mode,
                    "mode": args.mode,
                    "concurrency": args.concurrency,
                    "rate_limit": args.rate_limit,
                    "openapi": args.openapi,
                    "fuzz_params": args.fuzz_params,
                    "no_discover": args.no_discover,
                    "wordlist": args.wordlist,
                    "show_404": args.show_404,
                    "max_routes": args.max_routes,
                    "timeout": args.timeout,
                    "startup_timeout": args.startup_timeout,
                    "std": args.std,
                    "cxxflags": args.cxxflags,
                    "libs": args.libs,
                    "header": args.header,
                    "cookie": args.cookie
                }
            },
            "targets": [target_raw]
        }
        with open(raw_report_file, "w", encoding="utf-8") as f:
            json.dump(raw_wrapper, f, indent=2)
        print(f"[+] Raw evidence saved to {raw_report_file}")

    # 2. Process Live URL targets
    for url_target in args.url:
        url_raw = collect_url_evidence(url_target, args, timestamp_compact)
        all_raw_targets.append(url_raw)

        raw_stem = safe_stem(url_target)
        raw_report_file = reports_dir / f"raw_{raw_stem}_{timestamp_compact}.json"
        raw_wrapper = {
            "metadata": {
                "timestamp_iso": timestamp_iso,
                "timestamp_compact": timestamp_compact,
                "compiler": compiler,
                "options": {
                    "mode": args.mode,
                    "concurrency": args.concurrency,
                    "rate_limit": args.rate_limit,
                    "openapi": args.openapi,
                    "fuzz_params": args.fuzz_params,
                    "no_discover": args.no_discover,
                    "wordlist": args.wordlist,
                    "show_404": args.show_404,
                    "max_routes": args.max_routes,
                    "timeout": args.timeout,
                    "header": args.header,
                    "cookie": args.cookie
                }
            },
            "targets": [url_raw]
        }
        with open(raw_report_file, "w", encoding="utf-8") as f:
            json.dump(raw_wrapper, f, indent=2)
        print(f"[+] Raw evidence saved to {raw_report_file}")

    # Combine into raw evidence dict to pass to audit_results
    combined_raw_data = {
        "metadata": {
            "timestamp_iso": timestamp_iso,
            "timestamp_compact": timestamp_compact,
            "compiler": compiler,
            "options": {
                "port_mode": args.port_mode,
                "mode": args.mode,
                "concurrency": args.concurrency,
                "rate_limit": args.rate_limit,
                "openapi": args.openapi,
                "fuzz_params": args.fuzz_params,
                "no_discover": args.no_discover,
                "wordlist": args.wordlist,
                "show_404": args.show_404,
                "max_routes": args.max_routes,
                "timeout": args.timeout,
                "startup_timeout": args.startup_timeout,
                "std": args.std,
                "cxxflags": args.cxxflags,
                "libs": args.libs,
                "urls": args.url,
                "header": args.header,
                "cookie": args.cookie
            }
        },
        "targets": all_raw_targets
    }

    # Run audit and reporting
    show_details = not args.no_details
    _, exit_code = audit_results(
        combined_raw_data,
        print_output=True,
        write_reports=True,
        show_404=args.show_404,
        show_details=show_details,
        enable_ml_triage=args.ml_triage
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
