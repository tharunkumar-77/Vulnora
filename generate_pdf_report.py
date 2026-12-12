#!/usr/bin/env python3
"""
generate_pdf_report.py - Publication-grade PDF generator documenting the
Python DAST Security Scanner & ML Triage Engine.
Produces: DAST_Security_Scanner_Technical_Report.pdf
"""

import sys
import os
from pathlib import Path
from datetime import datetime, timezone

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
    HRFlowable,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY


class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to dynamically compute and draw running headers and
    'Page X of Y' footers across all document pages.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_header_footer(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_header_footer(self, page_count):
        self.saveState()
        page_w, page_h = letter

        # Do not draw running header on cover/first page
        if self._pageNumber > 1:
            # Running Header
            self.setFont("Helvetica-Bold", 8)
            self.setFillColor(colors.HexColor("#0F172A"))
            self.drawString(45, page_h - 32, "PYTHON DAST SECURITY SCANNER & ML TRIAGE ENGINE")

            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64748B"))
            self.drawRightString(page_w - 45, page_h - 32, "TECHNICAL ARCHITECTURE & CODE MANUAL")

            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.75)
            self.line(45, page_h - 36, page_w - 45, page_h - 36)

        # Running Footer (on all pages)
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.75)
        self.line(45, 42, page_w - 45, 42)

        self.setFont("Helvetica", 7.5)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawString(45, 30, "CONFIDENTIAL & PROPRIETARY — SECURITY ARCHITECTURE REPORT")
        self.drawCentredString(page_w / 2.0, 30, "NOVEMBER 2026")
        self.drawRightString(page_w - 45, 30, f"Page {self._pageNumber} of {page_count}")

        self.restoreState()


def build_pdf(filename="DAST_Security_Scanner_Technical_Report.pdf"):
    pdf_path = Path(filename)
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        leftMargin=45,
        rightMargin=45,
        topMargin=48,
        bottomMargin=52,
    )

    styles = getSampleStyleSheet()

    # Define custom typography styles
    primary_color = colors.HexColor("#0F172A")    # Deep Slate
    accent_color = colors.HexColor("#0284C7")     # Cyan/Blue
    indigo_color = colors.HexColor("#4F46E5")     # Indigo
    body_color = colors.HexColor("#1E293B")       # Dark Charcoal
    muted_color = colors.HexColor("#64748B")      # Slate Muted
    code_bg = colors.HexColor("#F8FAFC")          # Light code background
    border_color = colors.HexColor("#CBD5E1")     # Border Slate

    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=28,
        textColor=primary_color,
        alignment=TA_LEFT,
        spaceAfter=8,
    )

    subtitle_style = ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=12,
        leading=16,
        textColor=accent_color,
        alignment=TA_LEFT,
        spaceAfter=15,
    )

    meta_style = ParagraphStyle(
        "CoverMeta",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=muted_color,
        spaceAfter=4,
    )

    h1_style = ParagraphStyle(
        "CustomH1",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=primary_color,
        spaceBefore=14,
        spaceAfter=8,
        keepWithNext=True,
    )

    h2_style = ParagraphStyle(
        "CustomH2",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=15,
        textColor=indigo_color,
        spaceBefore=10,
        spaceAfter=4,
        keepWithNext=True,
    )

    h3_style = ParagraphStyle(
        "CustomH3",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        leading=13,
        textColor=primary_color,
        spaceBefore=6,
        spaceAfter=3,
        keepWithNext=True,
    )

    body_style = ParagraphStyle(
        "CustomBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=body_color,
        alignment=TA_JUSTIFY,
        spaceAfter=6,
    )

    bullet_style = ParagraphStyle(
        "CustomBullet",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=body_color,
        leftIndent=15,
        spaceAfter=3,
    )

    code_style = ParagraphStyle(
        "CustomCode",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=2,
        spaceAfter=2,
    )

    th_style = ParagraphStyle(
        "THStyle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=colors.white,
        alignment=TA_LEFT,
    )

    td_style = ParagraphStyle(
        "TDStyle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=7.5,
        leading=10,
        textColor=body_color,
        alignment=TA_LEFT,
    )

    callout_style = ParagraphStyle(
        "CalloutText",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0C4A6E"),
    )

    story = []

    def make_callout(title_text, body_text):
        content = [
            Paragraph(f"<b>{title_text}</b>", ParagraphStyle("CT", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.HexColor("#0369A1"))),
            Spacer(1, 2),
            Paragraph(body_text, callout_style)
        ]
        t = Table([[content]], colWidths=[522])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F0F9FF")),
            ('BOX', (0, 0), (-1, -1), 0.75, colors.HexColor("#BAE6FD")),
            ('LINELEFT', (0, 0), (0, -1), 3.5, colors.HexColor("#0284C7")),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ]))
        return t

    def make_code_block(code_text):
        p = Paragraph(code_text.replace("\n", "<br/>").replace(" ", "&nbsp;"), code_style)
        t = Table([[p]], colWidths=[522])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), code_bg),
            ('BOX', (0, 0), (-1, -1), 0.5, border_color),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ]))
        return t

    # ==========================================
    # COVER / HEADER
    # ==========================================
    story.append(Paragraph("Python DAST Security Scanner &amp; ML Triage Engine", title_style))
    story.append(Paragraph("Technical Architecture, Vulnerability Detection Modules, Machine Learning Triage &amp; Code Walkthrough", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=accent_color, spaceBefore=0, spaceAfter=8))

    meta_info = [
        [Paragraph("<b>Author / Architecture:</b> Antigravity Security Core", meta_style),
         Paragraph("<b>Date:</b> November 2026", meta_style)],
        [Paragraph("<b>Component:</b> Dynamic Application Security Testing (DAST) Engine", meta_style),
         Paragraph("<b>Target Platform:</b> Windows 11 (PowerShell, CPU-Only)", meta_style)],
        [Paragraph("<b>Repository:</b> <code>d:\\Tharun\\Python\\New dast</code>", meta_style),
         Paragraph("<b>Status:</b> Production Ready (Stages 1–4 Complete)", meta_style)]
    ]
    meta_table = Table(meta_info, colWidths=[280, 242])
    meta_table.setStyle(TableStyle([
        ('TOPPADDING', (0, 0), (-1, -1), 1),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 1),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # ==========================================
    # SECTION 1: WHAT IS THIS TOOL?
    # ==========================================
    story.append(Paragraph("1. Executive Overview &amp; What This Tool Is", h1_style))
    story.append(Paragraph(
        "The <b>Python DAST (Dynamic Application Security Testing) Security Scanner</b> is a high-performance, "
        "modular application vulnerability scanner engineered to dynamically evaluate web applications, REST APIs, "
        "and compiled C++ micro-benchmarks without requiring code instrumentation. It conducts non-destructive black-box "
        "security testing across both offline binaries and live HTTP/HTTPS endpoints.",
        body_style
    ))
    story.append(Paragraph(
        "Unlike monolithic, legacy security scanners that suffer from sluggish response times, excessive false positives, "
        "and inflexible scan configurations, this tool combines a <b>modular plugin architecture</b> (<code>checks/</code>), "
        "an <b>asynchronous HTTP probing engine</b> (<code>httpx.AsyncClient</code> with semaphore concurrency controls), "
        "a <b>CPU-only Machine Learning false-positive triage layer</b> (<code>ml/</code> powered by <code>RandomForestClassifier</code>), "
        "and an <b>enterprise-grade FastAPI application</b> with strict Server-Side Request Forgery (SSRF) and active-scan "
        "domain-verification safety gates.",
        body_style
    ))

    story.append(make_callout(
        "Core Capabilities Summary",
        "• <b>Dual-Target Support:</b> Scans compiled C++ servers (sub-second launch &amp; audit) and live web applications.<br/>"
        "• <b>Automated Discovery:</b> Discovers endpoints via regex code extraction, BeautifulSoup4 HTML scraping, sitemaps, robots.txt, and OpenAPI 3.x / Swagger 2.0 specs.<br/>"
        "• <b>Active &amp; Passive Detection:</b> Flags Cookie Security (CWE-1004, CWE-614), Missing Headers, CORS Misconfigurations (CWE-942), Open Redirects (CWE-601), and Reflected XSS (CWE-79).<br/>"
        "• <b>ML False-Positive Reduction:</b> Predicts true-positive confidence on active findings; downgrades likely false alarms to INFO without altering deterministic passive findings.<br/>"
        "• <b>Safety Gating:</b> Blocks cloud-metadata SSRF (169.254.0.0/16) and enforces .well-known domain verification for external active scans.<br/>"
        "• <b>Modern Web Interface:</b> Single-page dark-mode dashboard with live 2s auto-polling, KPI cards, and downloadable JSON reports."
    ))
    story.append(Spacer(1, 10))

    # ==========================================
    # SECTION 2: END-TO-END SYSTEM ARCHITECTURE
    # ==========================================
    story.append(Paragraph("2. End-to-End System Architecture &amp; Workflow", h1_style))
    story.append(Paragraph(
        "The security pipeline executes in six structured phases, cleanly separating target lifecycle management, "
        "raw evidence collection, rule evaluation, machine learning scoring, reporting, and dashboard presentation:",
        body_style
    ))

    arch_steps = [
        ("Phase 1: Target Ingestion & Lifecycle", "pipeline.py", "Compiles C++ source files (via clang++/g++) and binds to an ephemeral OS port, or validates live HTTP/HTTPS URLs against SSRF rules."),
        ("Phase 2: Route & Parameter Discovery", "pipeline.py", "Extracts seed routes via static regex, parses robots.txt, sitemap.xml, HTML links/forms via BeautifulSoup4, and OpenAPI JSON schemas."),
        ("Phase 3: Async Concurrent Probing", "pipeline.py", "Dispatches baseline HTTP GETs and active injection payloads via httpx.AsyncClient using asyncio.Semaphore to enforce concurrency and rate limits."),
        ("Phase 4: Vulnerability Checks Execution", "checks/", "Evaluates raw evidence through modular plugins (BaseCheck). Passive checks inspect baseline headers/cookies; active checks inspect probe reflections."),
        ("Phase 5: ML False-Positive Triage", "ml/", "Annotates active findings with Random Forest confidence scores. Confirmed findings (>= 0.55) retain severity; false positives (< 0.55) downgrade to INFO."),
        ("Phase 6: Audit Verdict & Persistence", "audit.py & api/", "Computes target verdicts (PASS, VULNERABLE, MIXED), renders colorized terminal tables, persists JSON reports, and updates SQLite scan jobs.")
    ]

    arch_table_data = [[
        Paragraph("<b>Pipeline Phase</b>", th_style),
        Paragraph("<b>Primary Module</b>", th_style),
        Paragraph("<b>Operational Responsibilities</b>", th_style)
    ]]
    for p_name, p_mod, p_desc in arch_steps:
        arch_table_data.append([
            Paragraph(f"<b>{p_name}</b>", td_style),
            Paragraph(f"<code>{p_mod}</code>", td_style),
            Paragraph(p_desc, td_style)
        ])

    arch_table = Table(arch_table_data, colWidths=[140, 90, 292])
    arch_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), primary_color),
        ('GRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 6),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(arch_table)
    story.append(Spacer(1, 10))

    # ==========================================
    # SECTION 3: IN-DEPTH FEATURE BREAKDOWN & CODE
    # ==========================================
    story.append(Paragraph("3. Detailed Feature Breakdown &amp; Code Walkthrough", h1_style))
    story.append(Paragraph(
        "Each scanner capability is decoupled into specialized Python modules. Below is a detailed technical analysis "
        "of each feature, detailing what it accomplishes, the exact functions powering it, and realistic code examples.",
        body_style
    ))

    # --- FEATURE 1 ---
    story.append(Paragraph("Feature 1: Hybrid Target Scanning (C++ Offline &amp; Live URLs)", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> The tool functions as both a micro-benchmark harness for compiled C++ web servers "
        "and a remote DAST scanner for live URLs. When provided a C++ source file (e.g., <code>test/mixed_500.cpp</code>), "
        "the scanner compiles the code on the fly, launches the executable on an ephemeral random TCP port, runs "
        "the audit, and guarantees graceful process shutdown and binary cleanup upon completion.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Key Functions &amp; Implementation:</b><br/>"
        "• <code>find_compiler()</code> (<code>pipeline.py</code>): Discovers system C++ compilers (<code>clang++</code>, <code>g++</code>) across Windows PATH.<br/>"
        "• <code>compile_target(src_file, bin_file, compiler, args)</code> (<code>pipeline.py</code>): Executes compilation with <code>-std=c++17 -O2</code>.<br/>"
        "• <code>launch_server(bin_path, port_mode, fixed_port, timeout)</code> (<code>pipeline.py</code>): Spawns server subprocess via <code>subprocess.Popen</code> and polls socket connectivity until alive.<br/>"
        "• <code>shutdown_server(proc, port)</code> (<code>pipeline.py</code>): Delivers HTTP GET to <code>/shutdown</code> or issues <code>SIGTERM/SIGKILL</code>.<br/>"
        "• <code>collect_url_evidence(url_str, args, timestamp)</code> (<code>pipeline.py</code>): Direct scanning path for remote HTTP/HTTPS targets.",
        bullet_style
    ))
    story.append(make_code_block(
        "# Example CLI invocations:\n"
        "# 1. Scan a compiled C++ target with 500 routes\n"
        "python pipeline.py test/mixed_500.cpp --ml-triage\n\n"
        "# 2. Scan a remote live web application\n"
        "python pipeline.py --url https://example.com --mode passive --concurrency 10"
    ))
    story.append(Spacer(1, 8))

    # --- FEATURE 2 ---
    story.append(Paragraph("Feature 2: Advanced Route &amp; Parameter Discovery Engine", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> Vulnerabilities can only be tested on known routes and input vectors. "
        "The discovery engine aggregates route seeds from static code analysis, extracts HTML links and forms "
        "via <code>BeautifulSoup4</code>, crawls <code>/robots.txt</code> and <code>/sitemap.xml</code>, and parses OpenAPI / Swagger specs.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Key Functions &amp; Implementation:</b><br/>"
        "• <code>extract_html_links(html_content, base_url)</code> (<code>pipeline.py</code>): Uses <code>bs4.BeautifulSoup</code> to parse "
        "same-origin <code>&lt;a href&gt;</code>, <code>&lt;form action&gt;</code>, and input elements (<code>&lt;input name&gt;</code>, <code>&lt;select&gt;</code>, <code>&lt;textarea&gt;</code>), preserving discovered parameter names in <code>route_params[path]</code>.<br/>"
        "• <code>fetch_robots_routes()</code> &amp; <code>fetch_sitemap_routes()</code> (<code>pipeline.py</code>): Extracts <code>Disallow:</code> and <code>&lt;loc&gt;</code> tags.<br/>"
        "• <code>load_openapi_routes(spec_source, timeout)</code> (<code>pipeline.py</code>): Parses OpenAPI 3.x / Swagger 2.0 JSON, converts path templates (e.g., <code>/users/{id}</code> &rarr; <code>/users/1</code>), and aggregates all <code>in: 'query'</code> parameter names.",
        bullet_style
    ))
    story.append(make_code_block(
        "# Example: Loading OpenAPI Specification\n"
        "python pipeline.py --url http://127.0.0.1:8000 --openapi http://127.0.0.1:8000/openapi.json --mode active"
    ))
    story.append(Spacer(1, 8))

    # --- FEATURE 3 ---
    story.append(Paragraph("Feature 3: Asynchronous Probing Engine with Concurrency &amp; Rate Controls", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> High-throughput network scanning without overloading target servers or exhausting client file descriptors. "
        "Driven by <code>httpx.AsyncClient</code> and controlled by an <code>asyncio.Semaphore</code> and a token-bucket rate limiter.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Key Functions &amp; Implementation:</b><br/>"
        "• <code>async_scanner(base_url, target_name, initial_routes, args, route_params)</code> (<code>pipeline.py</code>): Coordinates async execution.<br/>"
        "• <code>asyncio.Semaphore(args.concurrency)</code>: Restricts maximum concurrent in-flight HTTP requests (default 15).<br/>"
        "• <code>RateLimiter.acquire()</code>: Enforces maximum requests per second via dynamic sleep calculations (<code>1.0 / rate_limit</code>).<br/>"
        "• <code>probe_route()</code> &amp; <code>probe_active_route()</code> (<code>pipeline.py</code>): Performs baseline GETs and active probe injection.",
        bullet_style
    ))
    story.append(Spacer(1, 8))

    # --- FEATURE 4 ---
    story.append(Paragraph("Feature 4: Modular Vulnerability Check Plugins (checks/)", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> Decouples vulnerability detection logic from the network scanner. "
        "All checks inherit from abstract class <code>BaseCheck(ABC)</code> and implement <code>analyze(route_evidence) -&gt; list[dict]</code>. "
        "Includes both passive compliance audits and active exploit probes.",
        body_style
    ))

    checks_summary = [
        ("CookieSecurityCheck", "passive", "CWE-1004, CWE-614", "Validates HttpOnly, Secure, and SameSite=Strict on Set-Cookie headers. Safely ignores expired session deletion cookies (Max-Age &lt;= 0)."),
        ("SecurityHeadersCheck", "passive", "CWE-693, CWE-319", "Validates Content-Security-Policy (missing/empty), X-Content-Type-Options ('nosniff'), X-Frame-Options ('DENY'/'SAMEORIGIN'), and HSTS on HTTPS."),
        ("CorsMisconfigCheck", "active", "CWE-942", "Injects Origin: https://evil-dast-test.invalid. Flags arbitrary origin reflection with credentials (HIGH), without credentials (MEDIUM), or wildcard with credentials (HIGH)."),
        ("OpenRedirectCheck", "active", "CWE-601", "Probes redirect parameters (next, redirect, url, to) with https://evil-dast-redirect.invalid. Flags HTTP 301/302/303/307/308 responses redirecting to untrusted host."),
        ("ReflectedXssCheck", "active", "CWE-79", "Injects canary xss&quot;&apos;&gt;;&lt;test. Verifies HTML Content-Type, token reflection, and checks for unescaped metacharacters (&apos;&lt;&apos; or &apos;&quot;&apos; + &apos;&apos;&apos;). Ignores JSON/plain text reflections.")
    ]

    checks_table_data = [[
        Paragraph("<b>Check Name</b>", th_style),
        Paragraph("<b>Mode</b>", th_style),
        Paragraph("<b>CWE IDs</b>", th_style),
        Paragraph("<b>Vulnerability Detection Logic</b>", th_style)
    ]]
    for c_name, c_mode, c_cwe, c_logic in checks_summary:
        checks_table_data.append([
            Paragraph(f"<b>{c_name}</b>", td_style),
            Paragraph(f"<code>{c_mode}</code>", td_style),
            Paragraph(c_cwe, td_style),
            Paragraph(c_logic, td_style)
        ])

    checks_table = Table(checks_table_data, colWidths=[120, 50, 90, 262])
    checks_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), primary_color),
        ('GRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(checks_table)
    story.append(Spacer(1, 8))

    # --- FEATURE 5 ---
    story.append(Paragraph("Feature 5: Machine Learning False-Positive Triage Layer (ml/)", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> Active vulnerability scanners frequently trigger false alarms when server responses "
        "echo input in non-executable contexts (e.g., inside JSON REST APIs or plain-text logs). The ML Triage Layer "
        "evaluates 16 contextual features using a trained <code>RandomForestClassifier</code>, assigning a confidence score "
        "between 0.0 and 1.0 to distinguish True Positives from False Positives.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Key Rules &amp; Functions:</b><br/>"
        "• <b>Deterministic Bypass Rule:</b> Passive findings (<code>cookie_*</code>, <code>csp_*</code>, <code>xcto_*</code>, <code>xfo_*</code>, <code>hsts_*</code>) "
        "NEVER go through ML; they always receive <code>confidence: 1.0, triage_status: 'CONFIRMED', triage_source: 'deterministic'</code>.<br/>"
        "• <code>extract_finding_features(finding, route_evidence)</code> (<code>ml/features.py</code>): Transforms route evidence into 16 standardized numeric features.<br/>"
        "• <code>TriageEngine.score_finding()</code> (<code>ml/triage.py</code>): For active findings (CORS, Open Redirect, XSS): "
        "If <code>confidence &gt;= 0.55</code> &rarr; <code>CONFIRMED</code>. If <code>confidence &lt; 0.55</code> &rarr; <code>LIKELY_FP</code> (downgrades display severity to <code>INFO</code> while preserving <code>original_severity</code>).<br/>"
        "• <code>train_triage.py</code> (<code>ml/train_triage.py</code>): Trains balanced Random Forest model with automatic synthetic edge-case augmentation.",
        bullet_style
    ))
    story.append(make_callout(
        "ML Triage Performance Metrics (Stage 4 Model Artifact)",
        "• <b>Precision:</b> 70.00% &nbsp;&nbsp;|&nbsp;&nbsp; <b>Recall:</b> 77.78% &nbsp;&nbsp;|&nbsp;&nbsp; <b>F1-Score:</b> 73.68%<br/>"
        "• <b>Saved Artifact:</b> <code>ml/triage_model.joblib</code> (Model weights, 16 feature columns, 0.55 threshold, metadata)."
    ))
    story.append(Spacer(1, 8))

    # --- FEATURE 6 ---
    story.append(Paragraph("Feature 6: Automated Benchmarking Suite (benchmark/)", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> Provides continuous verification against industry-standard ground truth. "
        "The benchmark evaluates scanner precision, recall, and F1 against a stock instance of the <b>OWASP Juice Shop</b> "
        "using structured ground-truth manifests (<code>juiceshop_ground_truth.json</code>).",
        body_style
    ))
    story.append(Paragraph(
        "<b>Key Functions:</b><br/>"
        "• <code>evaluate_reports(report_files, ground_truth)</code> (<code>benchmark/evaluate.py</code>): Matches findings against expected vulnerabilities and negative traps.<br/>"
        "• <code>export_dataset.py</code> (<code>benchmark/export_dataset.py</code>): Exports raw probe transactions to <code>datasets/triage_dataset.csv</code> for ML training.<br/>"
        "• <code>run_juiceshop.py</code> (<code>benchmark/run_juiceshop.py</code>): Automates Juice Shop execution, JWT authentication, and full-suite benchmarking.",
        bullet_style
    ))
    story.append(Spacer(1, 8))

    # --- FEATURE 7 & 8 ---
    story.append(Paragraph("Feature 7 &amp; 8: FastAPI Web Service, Safety Gates &amp; Dashboard UI", h2_style))
    story.append(Paragraph(
        "<b>Purpose &amp; Mechanism:</b> Wraps the scanning engine into an enterprise-ready web service. Features background job execution, "
        "persistent SQLite scan history, strict SSRF blocking, active-scan domain-ownership verification, and a dark-mode dashboard UI.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Safety &amp; Verification Gates (api/safety.py):</b><br/>"
        "• <b>SSRF Guard:</b> Resolves hostnames via DNS and unconditionally blocks cloud metadata IP <code>169.254.0.0/16</code>. "
        "Blocks private RFC1918 ranges (<code>10.0.0.0/8</code>, <code>172.16.0.0/12</code>, <code>192.168.0.0/16</code>) unless <code>ALLOW_PRIVATE_TARGETS=1</code> is set.<br/>"
        "• <b>Active Scan Gate:</b> Active scans against external domains require domain verification. Unverified domains return <b>HTTP 403 Forbidden</b>. "
        "Ownership is verified by hosting a generated token at <code>https://&lt;domain&gt;/.well-known/dast-verify.txt</code>.",
        bullet_style
    ))
    story.append(Paragraph(
        "<b>Live Dashboard (api/static/index.html):</b><br/>"
        "• Self-contained single-page application built with vanilla HTML5, CSS3, and JavaScript (zero npm build step).<br/>"
        "• Automatically polls active scans every 2 seconds until completion.<br/>"
        "• Displays Verdict badges, KPI cards (Probed, Vulnerable, High, Medium, Low, ML Filtered FPs), filterable findings table, and JSON report downloads.",
        bullet_style
    ))
    story.append(make_code_block(
        "# Launching the Live Web Dashboard:\n"
        "uvicorn api.main:app --reload --port 8000\n"
        "# Open in browser: http://localhost:8000"
    ))
    story.append(Spacer(1, 10))

    # ==========================================
    # SECTION 4: CLI & REST API SPECIFICATION
    # ==========================================
    story.append(Paragraph("4. Technical Reference: CLI Flags &amp; REST API Endpoints", h1_style))
    story.append(Paragraph("<b>CLI Flags Reference (pipeline.py):</b>", h3_style))

    cli_flags = [
        ("targets", "Positional", "One or more C++ source files or directories containing .cpp benchmark targets."),
        ("--url", "Optional, Repeatable", "Target live HTTP/HTTPS base URL to scan."),
        ("--mode", "passive | active", "Scan mode: passive (headers/cookies) or active (CORS, Redirect, XSS probes)."),
        ("--ml-triage", "Flag", "Enables ML false-positive triage layer for active findings."),
        ("--concurrency", "Integer (Default: 15)", "Maximum simultaneous in-flight HTTP probe connections."),
        ("--rate-limit", "Float (Default: 0.0)", "Maximum requests per second (0 = unlimited)."),
        ("--openapi", "File path or URL", "Loads OpenAPI 3.x / Swagger 2.0 specification for endpoint & parameter discovery."),
        ("--fuzz-params", "Flag", "Probes common fallback parameter names when none are discovered on a route."),
        ("--header", "Repeatable", "Custom HTTP request header ('Header: Value') passed with all requests."),
        ("--cookie", "String", "Custom Cookie header string passed with all requests.")
    ]

    cli_table_data = [[
        Paragraph("<b>CLI Flag</b>", th_style),
        Paragraph("<b>Type / Default</b>", th_style),
        Paragraph("<b>Description &amp; Behavior</b>", th_style)
    ]]
    for flag, f_type, f_desc in cli_flags:
        cli_table_data.append([
            Paragraph(f"<code>{flag}</code>", td_style),
            Paragraph(f_type, td_style),
            Paragraph(f_desc, td_style)
        ])

    cli_table = Table(cli_table_data, colWidths=[110, 110, 302])
    cli_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), primary_color),
        ('GRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(cli_table)
    story.append(Spacer(1, 8))

    story.append(Paragraph("<b>FastAPI REST API Specification:</b>", h3_style))
    api_routes = [
        ("GET", "/", "None", "Serves the dark-mode dashboard SPA (index.html)."),
        ("POST", "/api/scans", "CreateScanRequest (JSON)", "Validates SSRF & safety gate, creates scan job, runs background worker (HTTP 201)."),
        ("GET", "/api/scans", "None", "Returns list of recent scan jobs with verdict and severity counts."),
        ("GET", "/api/scans/{id}", "Path param: scan_id", "Returns full scan job metadata and parsed report JSON."),
        ("GET", "/api/scans/{id}/download", "Path param: scan_id", "Downloads report_*.json as an attachment file."),
        ("DELETE", "/api/scans/{id}", "Path param: scan_id", "Deletes scan record from database and cleans up disk reports."),
        ("POST", "/api/verify/request", "{ 'domain': str }", "Generates verification token and instructions for external domain."),
        ("POST", "/api/verify/check", "{ 'domain': str }", "Fetches /.well-known/dast-verify.txt via HTTP/HTTPS and verifies ownership.")
    ]

    api_table_data = [[
        Paragraph("<b>Method</b>", th_style),
        Paragraph("<b>Endpoint Path</b>", th_style),
        Paragraph("<b>Request Payload</b>", th_style),
        Paragraph("<b>Response &amp; Functionality</b>", th_style)
    ]]
    for m, p, pl, desc in api_routes:
        m_color = "#0284C7" if m == "GET" else ("#16A34A" if m == "POST" else "#DC2626")
        api_table_data.append([
            Paragraph(f"<font color='{m_color}'><b>{m}</b></font>", td_style),
            Paragraph(f"<code>{p}</code>", td_style),
            Paragraph(f"<code>{pl}</code>", td_style),
            Paragraph(desc, td_style)
        ])

    api_table = Table(api_table_data, colWidths=[55, 130, 120, 217])
    api_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), primary_color),
        ('GRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(api_table)
    story.append(Spacer(1, 10))

    # ==========================================
    # SECTION 5: EXIT CODES & CI/CD BEST PRACTICES
    # ==========================================
    story.append(Paragraph("5. Operational Best Practices &amp; CI/CD Integration", h1_style))
    story.append(Paragraph(
        "<b>Exit Code Specification:</b> Both <code>pipeline.py</code> and <code>audit.py</code> adhere to deterministic POSIX exit codes, "
        "making the tool an ideal automated gate for CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins):",
        body_style
    ))

    exit_codes = [
        ("0", "SECURE", "All discovered routes passed security audits. Zero high, medium, or low findings."),
        ("1", "VULNERABLE / MIXED", "One or more actionable security vulnerabilities (HIGH, MEDIUM, LOW) were detected."),
        ("2", "ERROR / INCONCLUSIVE", "Target compilation failed, process launch aborted, SSRF blocked, or connection timed out.")
    ]

    exit_table_data = [[
        Paragraph("<b>Code</b>", th_style),
        Paragraph("<b>Verdict</b>", th_style),
        Paragraph("<b>Pipeline Impact</b>", th_style)
    ]]
    for c, v, impact in exit_codes:
        exit_table_data.append([
            Paragraph(f"<b>{c}</b>", td_style),
            Paragraph(f"<b>{v}</b>", td_style),
            Paragraph(impact, td_style)
        ])

    exit_table = Table(exit_table_data, colWidths=[50, 120, 352])
    exit_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), primary_color),
        ('GRID', (0, 0), (-1, -1), 0.5, border_color),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 5),
        ('RIGHTPADDING', (0, 0), (-1, -1), 5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.append(exit_table)
    story.append(Spacer(1, 10))

    story.append(Paragraph(
        "<b>Recommended CI/CD Pipeline Command:</b><br/>"
        "Run the scanner in active mode with ML triage enabled against staging environments to block PR merges on confirmed vulnerabilities:",
        body_style
    ))
    story.append(make_code_block(
        "# Sample CI Pipeline Step (Exit 1 fails the build on verified flaws)\n"
        "python pipeline.py --url https://staging.internal.net --mode active --ml-triage --concurrency 20\n"
        "if ($LASTEXITCODE -ne 0) { Write-Error \"DAST security scan failed!\"; exit 1 }"
    ))

    # Build the document using NumberedCanvas
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[+] Successfully generated PDF report: {pdf_path.resolve()}")


if __name__ == "__main__":
    out_file = sys.argv[1] if len(sys.argv) > 1 else "DAST_Security_Scanner_Technical_Report.pdf"
    build_pdf(out_file)
