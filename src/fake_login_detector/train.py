"""
Fake Login Page Detector - Training.
Expects CSV with columns: html (or file path), label (0=legit, 1=fake).
Or a directory with subdirs: legitimate/, phishing/ and HTML files.
"""
import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, recall_score
import joblib

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.fake_login_detector.features import extract_html_features, get_feature_names


def load_from_csv(csv_path: str):
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Not found: {csv_path}")
    df = pd.read_csv(path)
    if "label" not in df.columns and "phishing" not in df.columns:
        raise ValueError("CSV must have 'label' or 'phishing' (0=legit, 1=fake)")
    label_col = "label" if "label" in df.columns else "phishing"
    if "html" in df.columns:
        htmls = df["html"].astype(str)
        urls = df.get("url", [""] * len(df))
    elif "file" in df.columns:
        htmls = []
        urls = []
        for f in df["file"]:
            p = Path(f)
            if not p.is_absolute():
                p = path.parent / p
            htmls.append(p.read_text(encoding="utf-8", errors="ignore") if p.exists() else "")
            urls.append("")
        htmls = pd.Series(htmls)
        urls = pd.Series(urls)
    else:
        raise ValueError("CSV must have 'html' or 'file' column")
    return htmls, urls, df[label_col].values


def load_from_dirs(data_dir: str):
    data_path = Path(data_dir)
    X_list, y_list = [], []
    for subdir, label in [("legitimate", 0), ("phishing", 1), ("benign", 0), ("fake", 1)]:
        d = data_path / subdir
        if not d.is_dir():
            continue
        for f in d.glob("**/*.html"):
            try:
                html = f.read_text(encoding="utf-8", errors="ignore")
                feat = extract_html_features(html, "")
                X_list.append(feat)
                y_list.append(label)
            except Exception:
                pass
    if not X_list:
        raise ValueError(f"No HTML files found under {data_dir}/legitimate or phishing")
    return np.array(X_list), np.array(y_list)


def main():
    parser = argparse.ArgumentParser(description="Train Fake Login Page Detector")
    parser.add_argument("--data", required=True, help="Path to CSV (html/file, label) or directory with legitimate/ and phishing/")
    parser.add_argument("--output", default="models/fake_login_model.pkl", help="Output model path")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--cv", type=int, default=5)
    args = parser.parse_args()

    data_path = Path(args.data)
    if data_path.is_dir():
        X, y = load_from_dirs(args.data)
        feature_names = get_feature_names()
    else:
        htmls, urls, y = load_from_csv(args.data)
        X = np.array([extract_html_features(h, u) for h, u in zip(htmls, urls)])
        feature_names = get_feature_names()

    n_classes = len(np.unique(y))
    # Stratified split needs test set size >= n_classes; for tiny datasets use larger test fraction
    test_size = args.test_size
    if len(X) > 0 and n_classes > 1:
        min_test_ratio = n_classes / len(X)
        if test_size < min_test_ratio:
            test_size = min_test_ratio
        # Keep at least one sample for training
        max_test_ratio = (len(X) - 1) / len(X) if len(X) > 1 else 0
        if test_size > max_test_ratio:
            test_size = max_test_ratio
    stratify_arg = y if n_classes > 1 and len(X) >= 2 * n_classes else None

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=42, stratify=stratify_arg
    )

    print("Training Random Forest (high recall for security)...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    # Cross-validation: need at least cv_folds samples in each class for stratified split
    cv_folds = min(args.cv, len(y_train))
    min_class_count = int(np.bincount(y_train.astype(int)).min()) if len(y_train) > 0 else 0
    if cv_folds >= 2 and min_class_count >= cv_folds:
        cv_scores = cross_val_score(clf, X_train, y_train, cv=cv_folds, scoring="accuracy")
        print(f"CV Accuracy: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    y_pred = clf.predict(X_test)
    if len(X_test) > 0:
        print(f"Test Accuracy: {accuracy_score(y_test, y_pred):.4f}")
        if 1 in y_test:
            print(f"Test Recall (malicious): {recall_score(y_test, y_pred, pos_label=1, zero_division=0):.4f} (prioritized)")
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=["Legitimate", "Fake"], zero_division=0))
        print("Confusion Matrix:")
        print(confusion_matrix(y_test, y_pred))

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": clf, "feature_names": feature_names}, out_path)
    print(f"\nModel saved to {out_path}")


if __name__ == "__main__":
    main()
