"""Standalone Deep Learning predictor for PHISHRADAR X.

Loads the trained URL MLP neural network (dl_url_mlp.pkl), builds the 20
URL features for one URL with backend/ml/features.py, and prints the
phishing probability + label. No server needed.

Usage (from the project root or from backend/):
    python backend/ml/dl/predict_dl.py "http://paypal-secure-login.xyz/verify"
    python backend/ml/dl/predict_dl.py "https://www.google.com"

Expected input to the model: one raw feature vector of shape (1, 20) in the
order documented in MODEL_CARD.md (the StandardScaler is inside the saved
pipeline, so features are passed unscaled).
"""
import os, sys, pickle

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))  # backend/
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from ml.features import extract_url_features, URL_FEATURE_NAMES  # noqa: E402

MODEL_PATH = os.path.join(HERE, "dl_url_mlp.pkl")


def load_model():
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)


def predict_url_dl(url: str):
    """Return (phishing_probability, label) for one URL using the DL MLP."""
    model = load_model()
    feats = extract_url_features(url)
    assert len(feats) == len(URL_FEATURE_NAMES) == 20, "feature vector must have 20 values"
    prob = float(model.predict_proba([feats])[0][1])
    return prob, ("Phishing" if prob >= 0.5 else "Legitimate")


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "https://www.google.com"
    prob, label = predict_url_dl(url)
    print(f"URL: {url}")
    print(f"Deep Learning (MLP) phishing probability: {prob:.4f}")
    print(f"Label: {label}")
