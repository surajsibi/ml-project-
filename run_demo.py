"""
Demo: Train all three tools with sample data and run a quick prediction.
Run from project root: python run_demo.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

def main():
    print("=== Data Science Tools - Demo (Himali Patil, 2048) ===\n")

    # 1) Phishing URL Detector
    print("1) Phishing URL Detector")
    from src.phishing_url_detector.train import main as train_url
    from src.phishing_url_detector.predict import predict_url
    csv_url = ROOT / "data" / "urls" / "sample_urls.csv"
    model_url = ROOT / "models" / "phishing_url_model.pkl"
    if csv_url.exists():
        sys.argv = ["train", "--data", str(csv_url), "--output", str(model_url)]
        train_url()
        if model_url.exists():
            import joblib
            m = joblib.load(model_url)["model"]
            from src.phishing_url_detector.features import extract_url_features
            x = extract_url_features("https://paypal.secure-login.xyz.com/verify").reshape(1, -1)
            score = m.predict_proba(x)[0][1]
            print(f"   Quick predict: https://paypal.secure-login.xyz.com/verify => {score:.2f} (Phishing)\n")
    else:
        print("   Skip: data/urls/sample_urls.csv not found\n")

    # 2) Fake Login Page Detector
    print("2) Fake Login Page Detector")
    from src.fake_login_detector.train import main as train_login
    csv_login = ROOT / "data" / "login_pages" / "sample_login_data.csv"
    model_login = ROOT / "models" / "fake_login_model.pkl"
    if csv_login.exists():
        sys.argv = ["train", "--data", str(csv_login), "--output", str(model_login)]
        train_login()
    else:
        print("   Skip: data/login_pages/sample_login_data.csv not found\n")

    # 3) Ransomware Behavior Detector
    print("3) Ransomware Early Behavior Detector")
    from src.ransomware_detector.train import main as train_ransom
    csv_ransom = ROOT / "data" / "ransomware" / "behavior_logs_sample.csv"
    model_ransom = ROOT / "models" / "ransomware_model.pkl"
    if csv_ransom.exists():
        sys.argv = ["train", "--data", str(csv_ransom), "--output", str(model_ransom)]
        train_ransom()
        if model_ransom.exists():
            sys.argv = ["monitor", "--log", str(ROOT / "data" / "ransomware" / "sample_events.json"), "--model", str(model_ransom)]
            from src.ransomware_detector.monitor import main as monitor_main
            print("   Demo monitor on sample_events.json:")
            monitor_main()
    else:
        print("   Skip: data/ransomware/behavior_logs_sample.csv not found\n")

    print("\nDone. Use README.md for full usage (predict, APIs).")


if __name__ == "__main__":
    main()
