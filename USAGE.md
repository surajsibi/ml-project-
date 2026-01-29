# Data Science Tools – Detailed Usage Guide

**Author:** Himali Sanjay Patil | **Inter ID:** 2048

This document describes all three security ML tools, their inputs/outputs, and step-by-step usage.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Quick Demo](#quick-demo)
3. [Tool 1: Phishing URL Detector](#tool-1-phishing-url-detector-mini-soc-tool)
4. [Tool 2: Fake Login Page Detector](#tool-2-fake-login-page-detector-web-security--ml)
5. [Tool 3: Ransomware Early Behavior Detector](#tool-3-ransomware-early-behavior-detector)
6. [Data Sources](#data-sources)

---

## Prerequisites

- **Python:** 3.8 or higher
- **Location:** Run all commands from the project root (the folder containing `src/`, `data/`, `requirements.txt`).

### Install dependencies

```bash
pip install -r requirements.txt
```

Optional: use a virtual environment.

```bash
python -m venv venv
# Windows Git Bash:
source venv/Scripts/activate
# Windows CMD:
venv\Scripts\activate.bat
# Then:
pip install -r requirements.txt
```

---

## Quick Demo

To train all three tools on the included sample data and run a short prediction:

```bash
python run_demo.py
```

This will:

- Train the **Phishing URL Detector** on `data/urls/sample_urls.csv`, print metrics, and run a sample prediction.
- Train the **Fake Login Page Detector** on `data/login_pages/sample_login_data.csv` and save the model.
- Train the **Ransomware Detector** on `data/ransomware/behavior_logs_sample.csv` and run the monitor on `data/ransomware/sample_events.json`.

Models are saved under `models/`. For full control and production use, use the commands below.

---

## Tool 1: Phishing URL Detector (Mini SOC Tool)

### What it does

Identifies **phishing URLs** from structural (syntax) features instead of a blacklist. Intended for SOC triage: high volume of links from email, SMS, or chat, with a target of high accuracy (~92–97%), low false positive rate (<2%), and fast checks (<100 ms per URL).

### Features used

- **Address bar:** URL length, long URL (>54 chars), `@` symbol, redirection `//`, hyphen in domain, multiple subdomains, IP as hostname, HTTPS, non-standard port, dots in host, host length, number of query parameters, suspicious TLD (e.g. .xyz, .tk), URL shorteners.

### Data format for training

CSV with two columns:

| Column | Description |
|--------|-------------|
| `url`  | Full URL string (e.g. `https://paypal.secure-login.xyz.com/login`) |
| `label` | `0` = benign, `1` = phishing |

Example:

```csv
url,label
https://www.google.com/search?q=test,0
https://paypal.secure-login.xyz.com/verify,1
```

Sample data: `data/urls/sample_urls.csv`.

### Training

```bash
python -m src.phishing_url_detector.train --data <path-to-csv> [options]
```

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--data` | Yes | — | Path to CSV with `url` and `label`. |
| `--output` | No | `models/phishing_url_model.pkl` | Path where the trained model is saved. |
| `--test-size` | No | `0.2` | Fraction of data used for testing (e.g. `0.2` = 20%). |
| `--cv` | No | `5` | Number of cross-validation folds for CV accuracy. |

Example:

```bash
python -m src.phishing_url_detector.train --data data/urls/sample_urls.csv --output models/phishing_url_model.pkl
```

Output: CV accuracy, test accuracy, classification report, confusion matrix, and False Positive Rate. Model is written to `--output`.

### Prediction (command line)

Check a single URL:

```bash
python -m src.phishing_url_detector.predict "<URL>" [--model <path-to-model>]
```

- **Score < 0.5:** Likely Safe  
- **Score ≥ 0.5:** Phishing (alert)

Example:

```bash
python -m src.phishing_url_detector.predict "https://paypal.secure-login.xyz.com/verify"
python -m src.phishing_url_detector.predict "https://www.github.com" --model models/phishing_url_model.pkl
```

Output: URL (truncated), score, label (Likely Safe / Phishing), and processing time in ms.

### REST API

Start the Flask server:

```bash
python -m src.phishing_url_detector.app
```

- Server: `http://0.0.0.0:5000` (or `http://127.0.0.1:5000`).

**Endpoints:**

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check. |
| POST | `/check` | Check a URL for phishing. |

**POST /check**

- **Request body (JSON):** `{ "url": "https://example.com/path" }`
- **Response (JSON):**
  - `url`: Echo of the URL.
  - `score`: Phishing probability (0–1).
  - `label`: `"Likely Safe"` or `"Phishing Detected"`.

Example (curl):

```bash
curl -X POST http://127.0.0.1:5000/check -H "Content-Type: application/json" -d "{\"url\": \"https://suspicious.xyz/login\"}"
```

---

## Tool 2: Fake Login Page Detector (Web Security + ML)

### What it does

Detects **fake login pages** (credential-harvesting clones) by analyzing DOM/HTML: where forms submit, external resources, hidden elements, favicon source, etc. Goal: catch zero-day phishing pages that are not yet blacklisted; prioritize high recall (flag suspicious pages for review).

### Features used

- Form count; form action (external domain vs same domain, null `#`).
- Link ratios: null links (`href="#"`), external links.
- Script/image sources: ratio of external scripts and images.
- Hidden inputs, iframes (including zero-size/invisible).
- Password inputs; favicon loaded from different domain; `oncontextmenu` (right-click disabled).

### Data format for training

**Option A – CSV**

Columns:

| Column | Description |
|--------|-------------|
| `html` | Full HTML source of the page. |
| `url`  | (Optional) Page URL, used for resolving relative links. |
| `label` | `0` = legitimate, `1` = fake/phishing. |

Alternatively, use a `file` column with paths to HTML files (one per row) instead of `html`; `url` can be omitted.

**Option B – Directory layout**

- Folder with subfolders: `legitimate/`, `phishing/` (or `benign/`, `fake/`).
- Put HTML files inside these folders. Label is inferred from folder name.

Sample data: `data/login_pages/sample_login_data.csv`.

### Training

```bash
python -m src.fake_login_detector.train --data <path> [options]
```

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--data` | Yes | — | Path to CSV file or to directory with `legitimate/` and `phishing/` (or `benign/`, `fake/`). |
| `--output` | No | `models/fake_login_model.pkl` | Path to save the model. |
| `--test-size` | No | `0.2` | Test set fraction. For very small datasets this may be adjusted automatically. |
| `--cv` | No | `5` | Cross-validation folds (only used when there are enough samples per class). |

Examples:

```bash
# From CSV
python -m src.fake_login_detector.train --data data/login_pages/sample_login_data.csv --output models/fake_login_model.pkl

# From directory
python -m src.fake_login_detector.train --data data/login_pages/ --output models/fake_login_model.pkl
```

Output: CV accuracy (if applicable), test accuracy, recall for malicious class, classification report, confusion matrix. Model saved to `--output`.

### Prediction (command line)

Analyze one page by HTML file or by URL (tool fetches the page):

```bash
python -m src.fake_login_detector.predict --html <path-to-html> [--model <path-to-model>]
python -m src.fake_login_detector.predict --url "<URL>" [--model <path-to-model>]
```

You must provide either `--html` or `--url`.

- **Score < 0.4:** Safe  
- **0.4 ≤ Score < 0.7:** Suspicious  
- **Score ≥ 0.7:** Malicious  

Examples:

```bash
python -m src.fake_login_detector.predict --url "https://example.com/login"
python -m src.fake_login_detector.predict --html data/login_pages/legitimate/sample.html --model models/fake_login_model.pkl
```

### REST API

Start the server:

```bash
python -m src.fake_login_detector.app
```

- Server: `http://0.0.0.0:5001` (port 5001 to avoid conflict with the phishing URL tool).

**Endpoints:**

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check. |
| POST | `/analyze` | Analyze a page (by URL or raw HTML). |

**POST /analyze**

- **Request body (JSON):**  
  - `"url": "https://example.com/login"` — fetch and analyze this URL, or  
  - `"html": "<html>...</html>"` — analyze this HTML string.
- **Response (JSON):**
  - `score`: Malicious probability (0–1).
  - `label`: `"Safe"`, `"Suspicious"`, or `"Malicious"`.

Example (curl):

```bash
curl -X POST http://127.0.0.1:5001/analyze -H "Content-Type: application/json" -d "{\"url\": \"https://example.com/login\"}"
```

---

## Tool 3: Ransomware Early Behavior Detector

### What it does

Detects **ransomware** by behavior in the pre-encryption or early-encryption phase: file creation/renaming/modification, high entropy (encryption), canary files, directory traversal. Goal: trigger a response (e.g. kill process) before most data is encrypted; target ~94% detection and minimal data loss.

### Features used

- File events: creates, deletes, renames, modifies.
- Extension changes (e.g. `.docx` → `.locked`).
- Max entropy and count of high-entropy files (~7.5+).
- Canary (bait) file hit.
- Directories touched; event rate; number of distinct extensions; total event count.

### Data format for training

CSV with behavioral features and a label. Column names should match (or map to):

| Column | Description |
|--------|-------------|
| `creates` | Number of file create events. |
| `deletes` | Number of file delete events. |
| `renames` | Number of rename events. |
| `modifies` | Number of modify events. |
| `ext_changes` | Number of renames that changed file extension. |
| `same_ext_renames` | Renames where extension stayed the same. |
| `max_entropy` | Maximum entropy among affected files (encrypted ≈ 8.0). |
| `high_entropy_count` | Count of files with entropy ≥ ~7.5. |
| `canary_hit` | 1 if a canary file was touched, else 0. |
| `dirs_touched` | Number of distinct directories involved. |
| `event_rate` | Events per second (or per time window). |
| `num_extensions` | Number of distinct file extensions touched. |
| `total_events` | Total number of events. |
| `label` | `0` = benign, `1` = ransomware. |

Sample data: `data/ransomware/behavior_logs_sample.csv`.

### Training

```bash
python -m src.ransomware_detector.train --data <path-to-csv> [options]
```

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--data` | Yes | — | Path to behavioral CSV (with feature columns and `label` or `malicious`). |
| `--output` | No | `models/ransomware_model.pkl` | Path to save the model. |
| `--test-size` | No | `0.2` | Test set fraction. |
| `--cv` | No | `5` | Cross-validation folds. |

Example:

```bash
python -m src.ransomware_detector.train --data data/ransomware/behavior_logs_sample.csv --output models/ransomware_model.pkl
```

Output: CV accuracy, test accuracy, classification report, confusion matrix. Model saved to `--output`.

### Monitor (demo / batch)

The monitor reads a **JSON log of events**, computes the same behavioral features, and runs the model. In production this would be fed by OS/sandbox telemetry.

**Event log JSON format**

A JSON array of objects (or an object with an `"events"` key containing such an array). Each event can have:

| Field | Description |
|-------|-------------|
| `type` | `"create"`, `"delete"`, `"rename"`, `"modify"`. |
| `path` | File path. |
| `extension` | File extension (e.g. `"locked"`). |
| `extension_changed` | `true` if rename changed extension. |
| `entropy` | Entropy of file content (optional). |
| `is_canary` | `true` if this file is a canary (bait). |
| `timestamp` | Numeric timestamp (optional, for rate). |

Sample log: `data/ransomware/sample_events.json`.

**Run the monitor**

```bash
python -m src.ransomware_detector.monitor --log <path-to-json> [options]
```

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `--log` | Yes | — | Path to JSON file with events (array or `events` key). |
| `--model` | No | `models/ransomware_model.pkl` | Path to trained model. |
| `--threshold` | No | `0.5` | Alert if malicious score ≥ this value. |

Example:

```bash
python -m src.ransomware_detector.monitor --log data/ransomware/sample_events.json --model models/ransomware_model.pkl
```

Output: either **ALERT: Ransomware behavior detected** with score, or **Benign** with score. The demo does not execute real process kill; in production you would trigger something like `taskkill /F /PID [MaliciousPID]`.

---

## Data Sources

For production-quality models, use larger datasets as suggested in the project document:

| Tool | Benign / legitimate | Malicious / phishing / ransomware |
|------|---------------------|-----------------------------------|
| Phishing URL | Legitimate site URLs (e.g. Alexa, curated list) | PhishTank, OpenPhish |
| Fake Login Page | Legitimate login HTML (e.g. Alexa Top 10k, known brands) | PhishTank, OpenPhish (confirmed phishing pages) |
| Ransomware | Normal file activity (archiving, backups, dev builds) | UGRansom dataset, sandbox ransomware runs |

---

## Summary

| Tool | Train command | Predict / run | API (port) |
|------|----------------|---------------|------------|
| Phishing URL | `python -m src.phishing_url_detector.train --data <csv>` | `python -m src.phishing_url_detector.predict "<url>"` | `python -m src.phishing_url_detector.app` → 5000 |
| Fake Login | `python -m src.fake_login_detector.train --data <csv or dir>` | `python -m src.fake_login_detector.predict --url "<url>"` or `--html <file>` | `python -m src.fake_login_detector.app` → 5001 |
| Ransomware | `python -m src.ransomware_detector.train --data <csv>` | `python -m src.ransomware_detector.monitor --log <json>` | — |

All tools save models under `models/` by default. Ensure you have trained the corresponding model before running predict or monitor, and that the app can find the model file (e.g. `models/phishing_url_model.pkl`, `models/fake_login_model.pkl`, `models/ransomware_model.pkl`).
