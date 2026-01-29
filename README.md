# Data Science Tools – Security & ML

**Author:** Himali Sanjay Patil | **Inter ID:** 2048

This project implements three security-focused ML tools for a Mini SOC (Security Operations Center):

1. **Phishing URL Detector** – ML-based detection of phishing URLs using structural features  
2. **Fake Login Page Detector** – DOM/HTML analysis to detect credential-harvesting pages  
3. **Ransomware Early Behavior Detector** – Behavioral ML to detect ransomware before mass encryption  

---

## Project Structure

```
ml project/
├── README.md
├── requirements.txt
├── data/                          # Datasets (add your own)
│   ├── urls/                      # Phishing URL dataset
│   ├── login_pages/               # Login page HTML samples
│   └── ransomware/                # Behavioral logs (e.g. UGRansom)
├── src/
│   ├── phishing_url_detector/     # Tool 1
│   ├── fake_login_detector/       # Tool 2
│   └── ransomware_detector/       # Tool 3
└── notebooks/                     # Optional EDA / experiments
```

---

## 1. Phishing URL Detector (Mini SOC Tool)

- **Goal:** Proactively identify phishing URLs from structural (syntax) features.
- **Features:** URL length, IP vs domain, `@`, redirection `//`, subdomains, etc.
- **Model:** Random Forest (target accuracy ~92–97%, FPR < 2%, <100 ms/URL).

**Usage:**

```bash
# Train (requires labeled URL CSV: url, label where label = 0 benign, 1 phishing)
python -m src.phishing_url_detector.train --data data/urls/urls.csv --output models/phishing_url_model.pkl

# Predict single URL
python -m src.phishing_url_detector.predict "https://paypal.secure-login.xyz.com/login"

# Or use the API
python -m src.phishing_url_detector.app
# POST /check with {"url": "https://..."}
```

---

## 2. Fake Login Page Detector (Web Security + ML)

- **Goal:** Detect fake login pages using DOM features (external resources, form action, hidden elements).
- **Features:** External links, form action domain, null links, favicon source.
- **Model:** XGBoost / Random Forest (target accuracy ~95%+, high recall).

**Usage:**

```bash
# Train (HTML files or CSV with features + label)
python -m src.fake_login_detector.train --data data/login_pages/ --output models/fake_login_model.pkl

# Analyze a single HTML file or URL
python -m src.fake_login_detector.predict --html path/to/page.html
python -m src.fake_login_detector.predict --url "https://example.com/login"

# Flask API
python -m src.fake_login_detector.app
# POST /analyze with {"url": "..."} or HTML content
```

---

## 3. Ransomware Early Behavior Detector (Behavioral ML)

- **Goal:** Detect ransomware by behavior (file ops, entropy, directory traversal) in pre/early encryption phase.
- **Features:** File events, entropy score, canary files, directory traversal rate.
- **Model:** Random Forest (snapshot) or LSTM (sequence); target ~94% detection, minimal data loss.

**Usage:**

```bash
# Train on behavioral dataset (e.g. UGRansom-style CSV)
python -m src.ransomware_detector.train --data data/ransomware/behavior_logs.csv --output models/ransomware_model.pkl

# Simulate monitoring (demo: pass a log file)
python -m src.ransomware_detector.monitor --log data/ransomware/sample_events.json
```

---

## Data Sources (as per document)

- **Phishing URLs:** PhishTank, OpenPhish  
- **Legitimate URLs / Login pages:** Alexa Top 10k, legitimate login pages  
- **Ransomware behavior:** UGRansom dataset, sandbox logs  

---

## Install

```bash
cd "C:\Users\Suraj\Desktop\ml project"
pip install -r requirements.txt
```

---

## License & Disclaimer

For educational and SOC research use. Not a replacement for commercial EDR or threat intelligence.
