"""
Fake Login Page Detector - Predict Safe / Suspicious / Malicious.
"""
import argparse
import sys
from pathlib import Path

import requests
import joblib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.fake_login_detector.features import extract_html_features

DEFAULT_MODEL = ROOT / "models" / "fake_login_model.pkl"


def load_model(path: Path):
    data = joblib.load(path)
    return data["model"]


def predict_page(model, html: str, page_url: str = ""):
    features = extract_html_features(html, page_url).reshape(1, -1)
    proba = model.predict_proba(features)[0]
    phish_prob = proba[1] if len(proba) > 1 else proba[0]
    if phish_prob >= 0.7:
        label = "Malicious"
    elif phish_prob >= 0.4:
        label = "Suspicious"
    else:
        label = "Safe"
    return phish_prob, label


def main():
    parser = argparse.ArgumentParser(description="Fake Login Page Detector - Predict")
    parser.add_argument("--html", help="Path to HTML file")
    parser.add_argument("--url", help="URL to fetch and analyze")
    parser.add_argument("--model", default=str(DEFAULT_MODEL), help="Path to saved model")
    args = parser.parse_args()

    if not args.html and not args.url:
        parser.error("Provide --html path/to/file.html or --url https://...")
        sys.exit(1)

    model_path = Path(args.model)
    if not model_path.exists():
        print(f"Model not found: {model_path}. Train first.")
        sys.exit(1)
    model = load_model(model_path)

    if args.html:
        path = Path(args.html)
        html = path.read_text(encoding="utf-8", errors="ignore")
        page_url = ""
    else:
        try:
            r = requests.get(args.url, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            html = r.text
            page_url = args.url
        except Exception as e:
            print(f"Failed to fetch URL: {e}")
            sys.exit(1)

    score, label = predict_page(model, html, page_url)
    print(f"Score: {score:.4f}  =>  {label}")


if __name__ == "__main__":
    main()
