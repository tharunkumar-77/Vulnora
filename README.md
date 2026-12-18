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
- Optional Random Forest scores with explicit model status and unchanged rule severity.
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

### Triage data quality

Run the offline check from the repository root. It prints JSON and leaves the CSV and model untouched.

```bash
python -m ml.train_triage --check-only
```

The original CSV has 34 unlabeled rows from two target identifiers. They represent 25 distinct records and 12 different input vectors. A record combines target, endpoint, the 16 existing features and the rule flag. Repeated observations count once. Conflicting labels block training. A successful check means the audit ran. Read the `blockers` array to see whether training can proceed.

| Label | Meaning | Used for triage |
| --- | --- | --- |
| TP / FP | A reported finding was independently judged correct / incorrect | Yes |
| TN / FN | No finding was reported | No |
| UNLABELED | Missing or ambiguous reference evidence | No |

The exporter keeps unmatched and ambiguous rows unlabeled. Supply reference annotations only for their corresponding application. Validate them before using them as ground truth. The rule flag and model score cannot establish a label.

### Evaluation and model trust

Training requires at least 40 distinct labeled findings, both classes and a separate `--validation` CSV containing both classes. The old 40-row bootstrap boundary now stops training instead of adding synthetic examples. This minimum cannot establish statistical reliability. The overlap check compares target strings ignoring case and trailing slashes. Check for aliases and related deployments separately.

The trainer reports precision, recall, F1 and a confusion matrix on the held-out data at the existing 0.55 threshold. Matrix rows are actual classes and columns are predicted classes, ordered negative then positive. The historical technical report predates these checks. No performance measurement can be reproduced from the unlabeled CSV alone.

New reports preserve every finding and its original severity. Passive checks show `RULE_ONLY`. Missing or incompatible models produce `UNSCORED`. A score below the threshold remains visible and cannot turn a failed route into a pass. The legacy filtered count stays zero in new reports.

The bundled legacy joblib file is ignored. The optional local model path is `ml/triage_local.joblib`. Only configure `VULNORA_MODEL_SHA256` with the digest from a trusted local training run. Loading a joblib file can execute code. A matching hash confirms file identity, not safety or model quality.

### Offline regression checks

```bash
python -m unittest discover -s tests -v
node tests/dashboard_triage.js
```

The Python suite uses temporary fixtures. The optional Node.js check exercises dashboard rendering logic with a mock DOM.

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
