"""
Phishing URL Detector - Flask API.
POST /check with JSON: {"url": "https://..."}
Returns probability and label (Likely Safe / Phishing Detected).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import Flask, request, jsonify
import joblib

from src.phishing_url_detector.features import extract_url_features

app = Flask(__name__)
MODEL_PATH = ROOT / "models" / "phishing_url_model.pkl"
_model = None


def get_model():
    global _model
    if _model is None and MODEL_PATH.exists():
        _model = joblib.load(MODEL_PATH)["model"]
    return _model


@app.route("/check", methods=["POST"])
def check_url():
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "Missing 'url' in JSON body"}), 400
    model = get_model()
    if model is None:
        return jsonify({"error": "Model not loaded. Train and save model to models/phishing_url_model.pkl"}), 503
    features = extract_url_features(url).reshape(1, -1)
    proba = model.predict_proba(features)[0]
    phish_prob = float(proba[1] if len(proba) > 1 else proba[0])
    label = "Phishing Detected" if phish_prob >= 0.5 else "Likely Safe"
    return jsonify({
        "url": url,
        "score": round(phish_prob, 4),
        "label": label,
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
