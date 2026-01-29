"""
Fake Login Page Detector - Flask API.
POST /analyze with {"url": "..."} or {"html": "..."}
Returns Safe / Suspicious / Malicious.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import Flask, request, jsonify
import requests
import joblib

from src.fake_login_detector.features import extract_html_features

app = Flask(__name__)
MODEL_PATH = ROOT / "models" / "fake_login_model.pkl"
_model = None


def get_model():
    global _model
    if _model is None and MODEL_PATH.exists():
        _model = joblib.load(MODEL_PATH)["model"]
    return _model


def predict_page(model, html: str, page_url: str = ""):
    features = extract_html_features(html, page_url).reshape(1, -1)
    proba = model.predict_proba(features)[0]
    phish_prob = float(proba[1] if len(proba) > 1 else proba[0])
    if phish_prob >= 0.7:
        label = "Malicious"
    elif phish_prob >= 0.4:
        label = "Suspicious"
    else:
        label = "Safe"
    return phish_prob, label


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json() or {}
    url = (data.get("url") or "").strip()
    html = (data.get("html") or "").strip()
    if url and not html:
        try:
            r = requests.get(url, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
            r.raise_for_status()
            html = r.text
        except Exception as e:
            return jsonify({"error": f"Failed to fetch URL: {e}"}), 400
    if not html:
        return jsonify({"error": "Provide 'url' or 'html' in JSON body"}), 400
    model = get_model()
    if model is None:
        return jsonify({"error": "Model not loaded. Train and save to models/fake_login_model.pkl"}), 503
    score, label = predict_page(model, html, url)
    return jsonify({"score": round(score, 4), "label": label})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)
