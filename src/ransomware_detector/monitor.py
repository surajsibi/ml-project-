"""
Ransomware Early Behavior Detector - Monitor (demo).
Reads a JSON log of events, computes behavioral features, scores with ML.
In production this would hook into OS/sandbox telemetry.
"""
import argparse
import json
import sys
from pathlib import Path

import joblib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.ransomware_detector.features import extract_behavior_features_from_events

DEFAULT_MODEL = ROOT / "models" / "ransomware_model.pkl"
THRESHOLD = 0.5


def load_model(path: Path):
    data = joblib.load(path)
    return data["model"]


def main():
    parser = argparse.ArgumentParser(description="Ransomware Behavior Monitor (demo)")
    parser.add_argument("--log", required=True, help="Path to JSON file with events list")
    parser.add_argument("--model", default=str(DEFAULT_MODEL), help="Path to saved model")
    parser.add_argument("--threshold", type=float, default=THRESHOLD, help="Alert if score >= threshold")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"Log file not found: {log_path}")
        sys.exit(1)
    with open(log_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    events = data if isinstance(data, list) else data.get("events", data.get("events", []))

    model_path = Path(args.model)
    if not model_path.exists():
        print(f"Model not found: {model_path}. Train first with --data and --output.")
        sys.exit(1)
    model = load_model(model_path)

    features = extract_behavior_features_from_events(events).reshape(1, -1)
    score = model.predict_proba(features)[0][1] if hasattr(model, "predict_proba") else float(model.predict(features)[0])

    if score >= args.threshold:
        print(f"ALERT: Ransomware behavior detected. Score: {score:.4f}")
        print("(Demo: In production, run: taskkill /F /PID [MaliciousPID])")
    else:
        print(f"Benign. Score: {score:.4f}")


if __name__ == "__main__":
    main()
