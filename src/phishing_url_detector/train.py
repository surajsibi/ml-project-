"""
Phishing URL Detector - Training script.
Expects CSV with columns: url, label (0 = benign, 1 = phishing).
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

# Add project root
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.phishing_url_detector.features import extract_url_features, get_feature_names


def load_data(csv_path: str):
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {csv_path}")
    df = pd.read_csv(path)
    if "url" not in df.columns:
        raise ValueError("CSV must have 'url' column")
    label_col = "label" if "label" in df.columns else "phishing"
    if label_col not in df.columns:
        raise ValueError("CSV must have 'label' or 'phishing' column (0=benign, 1=phishing)")
    return df["url"].astype(str), df[label_col].values


def main():
    parser = argparse.ArgumentParser(description="Train Phishing URL Detector (Random Forest)")
    parser.add_argument("--data", required=True, help="Path to CSV: url, label (0/1)")
    parser.add_argument("--output", default="models/phishing_url_model.pkl", help="Output model path")
    parser.add_argument("--test-size", type=float, default=0.2, help="Test set fraction")
    parser.add_argument("--cv", type=int, default=5, help="Cross-validation folds")
    args = parser.parse_args()

    print("Loading data...")
    urls, y = load_data(args.data)
    X = np.array([extract_url_features(u) for u in urls])
    feature_names = get_feature_names()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )

    print("Training Random Forest...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    # Cross-validation
    cv_scores = cross_val_score(clf, X_train, y_train, cv=args.cv, scoring="accuracy")
    print(f"CV Accuracy (mean ± std): {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"Test Accuracy: {acc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Benign", "Phishing"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    # False positive rate (critical for SOC)
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    print(f"\nFalse Positive Rate: {fpr:.4f} (target < 2%)")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"model": clf, "feature_names": feature_names},
        out_path,
    )
    print(f"\nModel saved to {out_path}")


if __name__ == "__main__":
    main()
