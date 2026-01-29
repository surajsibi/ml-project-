"""
Ransomware Early Behavior Detector - Training.
Expects CSV with behavioral features or columns that map to:
creates, deletes, renames, modifies, ext_changes, max_entropy, high_entropy_count,
canary_hit, dirs_touched, event_rate, num_extensions, total_events, label (0=benign, 1=ransomware).
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.ransomware_detector.features import extract_behavior_features, get_feature_names

FEATURE_COLS = [
    "creates", "deletes", "renames", "modifies",
    "ext_changes", "same_ext_renames",
    "max_entropy", "high_entropy_count", "canary_hit",
    "dirs_touched", "event_rate", "num_extensions", "total_events",
]


def load_data(csv_path: str):
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Not found: {csv_path}")
    df = pd.read_csv(path)
    label_col = "label" if "label" in df.columns else "malicious"
    if label_col not in df.columns:
        raise ValueError("CSV must have 'label' or 'malicious' (0=benign, 1=ransomware)")

    # Build feature matrix from columns or from raw events
    if all(c in df.columns for c in FEATURE_COLS):
        X = df[FEATURE_COLS].values.astype(np.float64)
    else:
        # Map common names
        col_map = {
            "create": "creates", "delete": "deletes", "rename": "renames", "modify": "modifies",
            "ext_change": "ext_changes", "entropy": "max_entropy", "canary": "canary_hit",
            "dirs": "dirs_touched", "rate": "event_rate", "extensions": "num_extensions",
            "total": "total_events",
        }
        rows = []
        for _, row in df.iterrows():
            kwargs = {}
            for k in FEATURE_COLS:
                val = row.get(k) or row.get(col_map.get(k, k))
                kwargs[k] = float(val) if val is not None else 0
            rows.append(extract_behavior_features(**kwargs))
        X = np.array(rows)
    y = df[label_col].values
    return X, y


def main():
    parser = argparse.ArgumentParser(description="Train Ransomware Behavior Detector")
    parser.add_argument("--data", required=True, help="Path to behavioral CSV")
    parser.add_argument("--output", default="models/ransomware_model.pkl", help="Output model path")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--cv", type=int, default=5)
    args = parser.parse_args()

    print("Loading data...")
    X, y = load_data(args.data)
    feature_names = get_feature_names()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y if len(np.unique(y)) > 1 else None
    )

    print("Training Random Forest (behavioral)...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    cv_scores = cross_val_score(clf, X_train, y_train, cv=min(args.cv, len(y_train)), scoring="accuracy")
    print(f"CV Accuracy: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    y_pred = clf.predict(X_test)
    print(f"Test Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Benign", "Ransomware"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": clf, "feature_names": feature_names}, out_path)
    print(f"\nModel saved to {out_path}")


if __name__ == "__main__":
    main()
