# PHISHRADAR X — Deep Learning Model Card

Deep Learning models for the PHISHRADAR X phishing detector, trained for the
Deep Learning semester project (CAI601310), Superior University Lahore.

## Framework note (honest)

Keras/TensorFlow was attempted first, but the `tensorflow-cpu` wheel
(~274 MB) could not be downloaded in the build sandbox (transfer truncated on
repeated attempts). The shipped models are therefore genuine **multi-layer
perceptron (MLP) neural networks** trained with scikit-learn's
`MLPClassifier` — a feed-forward neural network trained by backpropagation
with the Adam solver and ReLU hidden activations. The architecture below is
documented exactly as trained (trainer: `backend/ml/train_dl.py`).

## Architecture (both URL and email models)

| Layer | Detail |
|---|---|
| Input | 20 numeric features (see lists below), standardised by `StandardScaler` (fitted on the training split, saved inside the pipeline) |
| Hidden layer 1 | 128 neurons, ReLU |
| Hidden layer 2 | 64 neurons, ReLU |
| Output | 1 unit, logistic (phishing probability) |
| Solver / optimiser | Adam, learning rate 0.001 |
| Regularisation | L2 alpha = 0.0001 |
| Training | max 1000 epochs, early stopping (validation fraction 0.1, `n_iter_no_change=25`) — URL model stopped at 42 epochs, email model at 28 epochs |

## Input features — URL model (in order, 20)

`length, dots, https, is_ip, has_at, suspicious_words, entropy, subdomains,
path_len, query_len, hyphens, underscores, slashes, digits, digit_ratio,
brand_spoof, suspicious_tld, has_percent, double_slash_path, host_len`

Produced by `extract_url_features()` in `backend/ml/features.py`.

## Input features — email model (in order, 20)

`urgency_words, link_count, domain_mismatch, caps_ratio, exclamations,
money_words, spoof_sender, attachment_mention, subject_len, body_len,
generic_greeting, cta_phishing_phrase, suspicious_words, ip_link,
currency_amount, subject_exclamations, subject_all_caps, caps_words_subject,
auth_fail_header, suspicious_sender_tld`

Produced by `extract_email_features()` in `backend/ml/features.py`.

## Measured results (held-out test split, real numbers from `dl_metrics.json`)

Data: the exact same generation pipeline and held-out split as the
GradientBoosting models (`train_model.py`, `train_test_split(test_size=0.2,
random_state=42)`). URL data = 1,904 rows (train 1,523 / test 381) including
**300 real phishing URLs from the OpenPhish community feed**; raw rows are in
`<repo>/dataset/`. Email data = 1,000 programmatically generated rows
(train 800 / test 200). These are held-out test-split numbers on this dataset,
**not** a claim of accuracy on arbitrary in-the-wild phishing.

| Model | Accuracy | F1 | Precision | Recall | Test rows |
|---|---|---|---|---|---|
| URL MLP (`dl_url_mlp.pkl`) | 0.9738 | 0.9709 | 0.9824 | 0.9598 | 381 |
| Email MLP (`dl_email_mlp.pkl`) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 200 |

## Files

| File | What it is |
|---|---|
| `dl_url_mlp.pkl` | Trained URL MLP pipeline (StandardScaler + MLPClassifier), pickle/joblib format |
| `dl_email_mlp.pkl` | Trained email MLP pipeline, pickle/joblib format |
| `dl_metrics.json` | Architecture + measured metrics exactly as trained |
| `predict_dl.py` | Standalone loader/predictor for the URL model (see below) |
| `../train_dl.py` | Training script (re-runnable) |

## How to load and run a prediction

Expected input: **one feature vector of 20 numbers** in the URL feature order
above — shape `(1, 20)` for `predict_proba`. The scaler is inside the saved
pipeline, so raw (unscaled) features go in.

```python
import pickle
with open("backend/ml/dl/dl_url_mlp.pkl", "rb") as f:
    model = pickle.load(f)            # or joblib.load(...)
import sys; sys.path.insert(0, "backend")
from ml.features import extract_url_features
feats = extract_url_features("http://paypal-secure-login.xyz/verify")
prob = float(model.predict_proba([feats])[0][1])   # phishing probability
label = "Phishing" if prob >= 0.5 else "Legitimate"
```

Or simply run the bundled snippet:

```bash
cd backend
python ml/dl/predict_dl.py "http://paypal-secure-login.xyz/verify"
python ml/dl/predict_dl.py "https://www.google.com"
```

## Role in the live system

In the running PHISHRADAR X backend the DL models are **display-only**: every
URL and email scan shows a named “Deep Learning model” check with the MLP
phishing probability in the score breakdown, but the probability has **zero
influence on the final risk score** (the final score remains 70% Gradient
Boosting + 30% heuristic rules, plus live-check bonuses). This keeps the
verified detection behaviour unchanged while making the neural network's
independent judgement visible on every scan. See `VERIFICATION.md`.
