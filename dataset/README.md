# PHISHRADAR X — Datasets

The exact raw training rows used to train every PHISHRADAR X model (the
GradientBoosting models in `backend/ml/` and the Deep Learning MLP models in
`backend/ml/dl/`). Both models are trained on the same rows and the same
held-out split (`train_test_split(test_size=0.2, random_state=42)`).

## Files

| File | Rows | Legitimate (label 0) | Phishing (label 1) |
|---|---|---|---|
| `url_dataset.csv` | 1,904 | 1,004 | 900 |
| `email_dataset.csv` | 1,000 | 500 | 500 |

## Label meaning

- `0` = legitimate / safe
- `1` = phishing

## Sources

**URL dataset (`url_dataset.csv`, columns: `url,label`)**

- **300 real phishing URLs** from the **OpenPhish community feed**
  (https://openphish.com/feed.txt) — a *secondary* dataset of live, reported
  phishing URLs, downloaded by `backend/ml/fetch_real_data.py` and stored in
  `backend/ml/real_phish_urls.txt`. These are real in-the-wild attacks.
- The remaining phishing rows (600) are programmatically generated
  brand-spoof / credential-lure patterns (fake brand domains, suspicious
  TLDs, IP-hosted logins, `@`-trick and typosquat styles) from
  `backend/ml/train_model.py`.
- Legitimate rows (1,004) are programmatically generated ordinary URLs plus
  repeated exact official pages (real brand home/login pages such as
  paypal.com/signin and accounts.google.com) so the models learn that
  official login pages are safe.

**Email dataset (`email_dataset.csv`, columns: `sender,subject,body,label`)**

- 1,000 programmatically generated emails (500 legitimate workplace-style
  messages, 500 phishing messages with urgency/money lures, spoofed brand
  senders, IP links and SPF/DMARC-fail style headers) from the templates in
  `backend/ml/train_model.py`. This dataset is synthetic; it is labelled as
  such in all reported metrics.

## Features derived from these rows

Models do not train on the raw text directly; each row is converted to a
20-number feature vector:

- URLs → `extract_url_features()` in `backend/ml/features.py`
  (length, dots, https, is_ip, has_at, suspicious_words, entropy, subdomains,
  path_len, query_len, hyphens, underscores, slashes, digits, digit_ratio,
  brand_spoof, suspicious_tld, has_percent, double_slash_path, host_len).
- Emails → `extract_email_features()` in the same file
  (urgency_words, link_count, domain_mismatch, caps_ratio, exclamations,
  money_words, spoof_sender, attachment_mention, subject_len, body_len,
  generic_greeting, cta_phishing_phrase, suspicious_words, ip_link,
  currency_amount, subject_exclamations, subject_all_caps,
  caps_words_subject, auth_fail_header, suspicious_sender_tld).

Full feature definitions are in `backend/ml/dl/MODEL_CARD.md`.

## How these CSVs were generated

`backend/ml/train_model.py` builds the training rows (generation seeded with
`random.seed(42)`), exports them to this folder as CSV, and then trains the
GradientBoosting models on them. `backend/ml/train_dl.py` re-uses the exact
same rows/split to train the Deep Learning MLP models. Re-running either
script reproduces the same datasets and the same measured metrics.

## Honesty note

Reported accuracies are measured on the held-out split of *this* dataset
(mixed programmatic + 300 real OpenPhish URLs for the URL models; fully
programmatic for the email models). They are not a claim of accuracy on
arbitrary in-the-wild phishing.
