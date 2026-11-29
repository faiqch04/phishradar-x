"""Train the Deep Learning models for PHISHRADAR X.

Framework note (honest): Keras/TensorFlow was attempted first in the build
environment, but the tensorflow-cpu wheel (~274 MB) could not be downloaded
through the sandbox network (transfer truncated on repeated attempts). The
models here are therefore genuine multi-layer perceptron (MLP) neural
networks trained with scikit-learn's MLPClassifier - a feed-forward neural
network with backpropagation, Adam solver and ReLU activations. The
architecture is documented exactly as trained in dl/dl_metrics.json and
dl/MODEL_CARD.md.

Data: the EXACT same generation pipeline and held-out split as the
GradientBoosting models in train_model.py (random.seed(42) generation,
train_test_split test_size=0.2, random_state=42), including the 300 real
OpenPhish phishing URLs from ml/real_phish_urls.txt. The raw rows are
exported by train_model.py to <project-root>/dataset/.
"""
import os, sys, json, pickle, random
random.seed(42)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml.features import extract_url_features, extract_email_features
from ml.train_model import legit_url, phish_url, LEGIT_URLS_EXACT, LEGIT_EMAILS, PHISH_EMAILS
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

HERE = os.path.dirname(os.path.abspath(__file__))
DL_DIR = os.path.join(HERE, "dl")
os.makedirs(DL_DIR, exist_ok=True)

HIDDEN = (128, 64)

def build_url_data():
    X, y = [], []
    for _ in range(600):
        X.append(extract_url_features(legit_url())); y.append(0)
        X.append(extract_url_features(phish_url())); y.append(1)
    for _ in range(200):
        X.append(extract_url_features(legit_url().replace("https://", "http://"))); y.append(0)
    for _ in range(12):
        for u in LEGIT_URLS_EXACT:
            X.append(extract_url_features(u)); y.append(0)
    real_file = os.path.join(HERE, "real_phish_urls.txt")
    real_count = 0
    if os.path.exists(real_file):
        with open(real_file) as f:
            for line in f:
                u = line.strip()
                if u.startswith("http"):
                    X.append(extract_url_features(u)); y.append(1); real_count += 1
    return X, y, real_count

def build_email_data():
    X, y = [], []
    for _ in range(500):
        s, sub, b = random.choice(LEGIT_EMAILS)
        b2 = b + random.choice(["", " Best regards.", " Thank you for reading.", " See you soon."])
        X.append(extract_email_features(s, sub, b2)); y.append(0)
        s, sub, b = random.choice(PHISH_EMAILS)
        b2 = b + random.choice(["", " Act immediately!!!", " Do not ignore this final warning!", " $$$"])
        X.append(extract_email_features(s, sub, b2)); y.append(1)
    return X, y

def train_one(X, y, name):
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42)
    net = Pipeline([
        ("scaler", StandardScaler()),
        ("mlp", MLPClassifier(hidden_layer_sizes=HIDDEN, activation="relu",
                              solver="adam", alpha=0.0001, batch_size="auto",
                              learning_rate_init=0.001, max_iter=1000,
                              early_stopping=True, validation_fraction=0.1,
                              n_iter_no_change=25, random_state=42)),
    ])
    net.fit(Xtr, ytr)
    pred = net.predict(Xte)
    mlp = net.named_steps["mlp"]
    metrics = {
        "accuracy": round(float(accuracy_score(yte, pred)), 4),
        "f1": round(float(f1_score(yte, pred)), 4),
        "precision": round(float(precision_score(yte, pred)), 4),
        "recall": round(float(recall_score(yte, pred)), 4),
        "train_samples": len(Xtr), "test_samples": len(Xte),
        "epochs_trained": int(mlp.n_iter_),
    }
    with open(os.path.join(DL_DIR, name), "wb") as f:
        pickle.dump(net, f)
    return metrics

def main():
    X_url, y_url, real_count = build_url_data()
    url_m = train_one(X_url, y_url, "dl_url_mlp.pkl")
    X_em, y_em = build_email_data()
    em_m = train_one(X_em, y_em, "dl_email_mlp.pkl")
    arch = {
        "type": "Multi-Layer Perceptron (feed-forward neural network, backpropagation)",
        "framework": "scikit-learn MLPClassifier (TensorFlow/Keras attempted first; wheel download failed in build sandbox - see MODEL_CARD.md)",
        "input_features": 20,
        "hidden_layers": list(HIDDEN),
        "activation": "ReLU (hidden), logistic (output)",
        "solver": "Adam", "learning_rate_init": 0.001, "alpha_l2": 0.0001,
        "preprocessing": "StandardScaler (fitted on training split, saved inside the pipeline)",
        "max_iter": 1000, "early_stopping": "validation_fraction=0.1, n_iter_no_change=25",
    }
    out = {
        "architecture": arch,
        "url_model": url_m, "email_model": em_m,
        "dataset": ("same pipeline and held-out split as the GradientBoosting models "
                    f"(train_model.py); URL data includes {real_count} real phishing URLs "
                    "from the OpenPhish community feed; raw rows in <repo>/dataset/"),
        "weights": {"url": "dl_url_mlp.pkl", "email": "dl_email_mlp.pkl"},
    }
    with open(os.path.join(DL_DIR, "dl_metrics.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))

if __name__ == "__main__":
    main()
