# Vulnora

**Machine Learning-Assisted Dynamic Application Security Testing (DAST) Engine**

![Status](https://img.shields.io/badge/status-active%20development-2563eb) ![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white) ![ML](https://img.shields.io/badge/ML-Random%20Forest-7c3aed)

Vulnora is a research-oriented security testing prototype for web applications, HTTP APIs and local C++ HTTP test servers. It combines rule-based vulnerability detection with machine learning-assisted triage to investigate false positives in active scans.

The project received faculty feedback during my IIITDM internship and remains under active development.

## Capabilities

- Hybrid target support: live HTTP/HTTPS endpoints and locally compiled C++ test servers.
- Endpoint discovery from HTML, robots.txt, sitemaps and OpenAPI/Swagger specifications.
- Asynchronous HTTP probing with configurable concurrency and rate limits.
- Modular active and passive security checks.
- Random Forest confidence scoring for active findings; deterministic passive checks bypass ML.
- FastAPI dashboard, background scan jobs, SQLite history and JSON reports.
- Web-service SSRF safeguards and external active-scan domain verification.
- C++ test fixtures and OWASP Juice Shop benchmarking utilities.

## Architecture

```mermaid
flowchart LR
    A[Authorized target] --> B[Route discovery]
    B --> C[Async HTTP probing]
    C --> D[Modular security checks]
    D --> E[ML triage for active findings]
    E --> F[Audit and JSON report]
    F --> G[FastAPI dashboard]
```

| Check | Mode |
| --- | --- |
| Cookie attributes and security headers | Passive |
| CORS misconfiguration | Active |
| Open redirects | Active |
| Reflected XSS indicators | Active |

## Getting started

Use Python 3.10+ and a virtual environment. A C++17 compiler (clang++ or g++) is needed only for local C++ targets.

```bash
git clone https://github.com/tharunkumar-77/Vulnora.git
cd Vulnora
python -m venv .venv
```

Activate the environment (PowerShell: `.venv\Scripts\Activate.ps1`; Linux/macOS: `source .venv/bin/activate`), then:

```bash
python -m pip install -r requirements.txt
python pipeline.py --help
```

### Local testing

```bash
python pipeline.py test/orders.cpp
python pipeline.py --url http://127.0.0.1:8000 --mode passive --rate-limit 5
```

### Dashboard

```bash
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Use a separate authorized test application as the scan target.

## Machine learning and evaluation

The current Random Forest triage model uses 16 contextual features. Its documented threshold is 0.55; low-confidence active findings are marked as likely false positives, not proven safe.

The November 2026 technical report records precision of 70.00%, recall of 77.78% and F1 of 73.68% for the Stage 4 model. These are reported experimental results, not independently reproduced here or guarantees of real-world performance.

## Repository layout

```text
pipeline.py     # Target lifecycle, discovery and probing
audit.py        # Audit and reporting
checks/         # Vulnerability detection plugins
ml/             # Feature extraction, training and triage
api/            # FastAPI service and dashboard
benchmark/      # Evaluation and dataset export
datasets/       # Training/evaluation data
test/           # C++ test fixtures
reports/        # Scan output
```

## Development roadmap

- Expand vulnerability coverage and authenticated testing.
- Improve training data diversity and independent evaluation.
- Validate safety controls, error handling and deployment readiness.
- Refine dashboard, documentation and automated regression tests.

## Responsible use

Scan only systems you own or have explicit authorization to test. Treat findings as indicators requiring validation. A passing scan does not establish that an application is secure. Keep scan evidence, credentials and local databases out of public repositories.

**Status:** Research prototype; not a production security guarantee.
