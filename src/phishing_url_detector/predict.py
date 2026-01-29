"""
Phishing URL Detector - Prediction.
Score < 0.5: Likely Safe. Score >= 0.5: Phishing Detected.
"""
import argparse
import sys
import time
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.phishing_url_detector.features import extract_url_features

DEFAULT_MODEL = ROOT / "models" / "phishing_url_model.pkl"


def load_model(path: Path):
    data = joblib.load(path)
    return data["model"], data.get("feature_names", [])


def predict_url(model_path: Path, url: str):
    model, _ = load_model(model_path)
    features = extract_url_features(url).reshape(1, -1)
    t0 = time.perf_counter()
    proba = model.predict_proba(features)[0]
    elapsed_ms = (time.perf_counter() - t0) * 1000
    # Class 1 = phishing
    phish_prob = proba[1] if len(proba) > 1 else proba[0]
    label = "Phishing" if phish_prob >= 0.5 else "Likely Safe"
    return phish_prob, label, elapsed_ms


def main():
    parser = argparse.ArgumentParser(description="Phishing URL Detector - Predict")
    parser.add_argument("url", nargs="?", help="URL to check")
    parser.add_argument("--model", default=str(DEFAULT_MODEL), help="Path to saved model")
    args = parser.parse_args()

    url = args.url
    if not url:
        parser.error("Provide a URL to check, e.g. python -m src.phishing_url_detector.predict \"https://...\"")
        return

    model_path = Path(args.model)
    if not model_path.exists():
        print(f"Model not found: {model_path}. Train first with --data and --output.")
        sys.exit(1)

    score, label, elapsed_ms = predict_url(model_path, url)
    print(f"URL: {url[:80]}{'...' if len(url) > 80 else ''}")
    print(f"Score: {score:.4f}  =>  {label}")
    print(f"Time: {elapsed_ms:.2f} ms")


if __name__ == "__main__":
    main()
