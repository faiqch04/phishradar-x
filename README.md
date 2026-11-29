## Deep Learning Semester Project

PHISHRADAR X is also the **Deep Learning semester project** of Faiq Bin Tariq,
Superior University Lahore — Deep Learning (CAI601310).

**Problem.** Phishing pages and emails trick users into giving away passwords
and payment details. PHISHRADAR X scores any URL or email in real time
(0–100 risk, Safe / Suspicious / Phishing) and explains every score with a
check-by-check breakdown.

**Dataset** (in this repo, `dataset/` — see `dataset/README.md`):
- `dataset/url_dataset.csv` — 1,904 rows (1,004 legitimate / 900 phishing),
  including **300 real phishing URLs from the OpenPhish community feed**.
- `dataset/email_dataset.csv` — 1,000 rows (500 / 500, programmatic).
Each row becomes 20 numeric features (`backend/ml/features.py`); all models
use the same held-out split (test_size 0.2, seed 42).

**Models & weights** (all files are in this repo and downloadable):
- Gradient Boosting (primary scoring): `backend/ml/url_model.pkl`,
  `backend/ml/email_model.pkl` — URL accuracy 0.9869 / F1 0.9854 (test 381).
- **Deep Learning MLP neural network** (20 → 128 → 64 → output, ReLU, Adam):
  `backend/ml/dl/dl_url_mlp.pkl`, `backend/ml/dl/dl_email_mlp.pkl` —
  URL accuracy 0.9738 / F1 0.9709 (test 381); email 1.0 (test 200).
  Metrics: `backend/ml/dl/dl_metrics.json`.

**For evaluation — loading the Deep Learning weights:**
see `backend/ml/dl/MODEL_CARD.md` (architecture, the 20 input features in
order, measured metrics) and run the standalone predictor
`backend/ml/dl/predict_dl.py`:
```bash
cd backend
python ml/dl/predict_dl.py "http://paypal-secure-login.xyz/verify"
python ml/dl/predict_dl.py "https://www.google.com"
```
In the live app the DL model is display-only: it appears as a named
“Deep Learning model” check in every scan's score breakdown and does not
change the final score (decision documented in `VERIFICATION.md`).

**Demo & links:** the deployed site's **Project page** (`/project`) collects
the live demo, the project report (PDF), the presentation (PPTX), the GitHub
repository, and — once published — the YouTube video and LinkedIn post links
(those two are placeholders labelled “Coming soon” until they exist; no fake
links are used).

---

# PHISHRADAR X — Real-Time AI Phishing Detection (Full-Stack)

A complete, working full-stack web application — **not a prototype**.
Next.js + TypeScript frontend, FastAPI backend, trained scikit-learn ML models,
SQLite locally / PostgreSQL in production, bcrypt + JWT auth, WebSocket live radar,
and real PDF/CSV reports generated from database records.

## Features
- Register / login / logout / protected routes (bcrypt + JWT)
- Email scanner and URL scanner — real ML predictions (70% ML + 30% expert rules)
- Live dashboard: totals, phishing/suspicious/safe, average risk, today, 7-day trend, recent alerts
- Threat Radar: WebSocket (`/ws/radar`) broadcasts every new scan instantly; polling fallback
- Scan history with live search, type / classification / severity filters, sorting, delete
- Reports: downloadable PDF (reportlab) and CSV built from your actual scans
- Dark cyber theme (blue / cyan / purple)

### Advanced (2026-11-29)
- **Live URL checks** on every URL scan (fail-soft if offline): SSRF-guarded
  redirect resolver that scores the final destination, RDAP domain-age check,
  TLS certificate check, and optional Google Safe Browsing / VirusTotal
  lookups (only when `SAFE_BROWSING_API_KEY` / `VIRUSTOTAL_API_KEY` are set —
  see `backend/.env.example`)
- **Score breakdown** on every result: ML score, rule score, live-check bonus
  and a pass/warn/fail checklist explaining the verdict
- **QR code scan** (upload an image, the link inside is scanned), **bulk URL
  scan** (up to 100 URLs at once), **.eml email upload** (headers parsed
  automatically)
- **API keys** (Settings page) — scan via the `X-API-Key` header from scripts
  or the included **Chrome extension** (`extension/` folder: popup +
  right-click "Scan with PHISHRADAR X")
- **Critical-scan webhook alerts** via `ALERT_WEBHOOK_URL`
- **Real-data training**: `python ml/fetch_real_data.py` downloads real
  phishing URLs from the OpenPhish feed; `python ml/train_model.py` then
  mixes them into training (metrics in `backend/ml/metrics.json` state the
  dataset used)

## Demo account
| Email | Password |
|---|---|
| demo@phishradar.local | Demo@1234 |

Seed it with `python seed.py` (creates the demo user + 5 sample scans if the DB is empty).

## Run locally — Windows / VS Code (exact steps)

### 1. Backend (terminal 1)
```bat
cd phishradar-x\backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python ml\train_model.py
python seed.py
uvicorn main:app --reload --port 8000
```
API docs: http://localhost:8000/docs · Health: http://localhost:8000/api/health

On Linux/macOS use `source venv/bin/activate` and `/` instead of `\`.

### 2. Frontend (terminal 2)
```bat
cd phishradar-x\frontend
npm install
npm run dev
```
Open http://localhost:3000 — login page is pre-filled with the demo account.

### 3. Tests
```bat
cd phishradar-x\backend
venv\Scripts\activate
pytest tests\ -v
```

## ML engine
- `backend/ml/features.py` — 20 URL features + 20 email features, plus rule scorers with human-readable indicators
- `backend/ml/train_model.py` — generates programmatic training data (legit domains vs IP/typosquat/suspicious-TLD phishing patterns; legit vs phishing email templates), trains GradientBoosting for URL and email, saves `url_model.pkl`, `email_model.pkl`, `metrics.json`
- `backend/ml/predictor.py` — loads the .pkl files at startup; final score = 70% ML + 30% rules; <35 Safe, 35–65 Suspicious, >65 Phishing; severity Low/Medium/High/Critical
- Honest note: most training data is generated programmatically from known phishing/legit patterns; since 2026-11-29 the URL model also trains on real phishing URLs from the OpenPhish feed when `ml/fetch_real_data.py` has been run (`metrics.json` states the exact dataset and measured held-out metrics — URL accuracy 0.9869 / F1 0.9854 on the mixed split). Real-world accuracy on unseen in-the-wild phishing will still differ; re-run the fetch + retrain regularly to stay current.

## API table
| Method | Endpoint | Auth | What it does |
|---|---|---|---|
| POST | /api/auth/register | – | Create account, returns JWT |
| POST | /api/auth/login | – | Login, returns JWT |
| GET | /api/auth/me | ✔ | Current user |
| POST | /api/auth/logout | ✔ | Logout acknowledgement (client discards token) |
| POST | /api/scan/email | ✔ | Analyze email, save scan, broadcast to radar |
| POST | /api/scan/url | ✔ | Analyze URL (+ live checks), save scan, broadcast to radar |
| POST | /api/scan/bulk | ✔ | Scan up to 100 URLs (list or text/CSV), returns summary + items |
| POST | /api/scan/qr | ✔ | Upload a QR image; the decoded URL is scanned (type `qr`) |
| POST | /api/scan/email/eml | ✔ | Upload a .eml file; parsed and scanned as an email |
| POST | /api/settings/api-keys | ✔ | Create an API key (full key shown once) |
| GET | /api/settings/api-keys | ✔ | List your API keys (prefixes only) |
| DELETE | /api/settings/api-keys/{id} | ✔ | Revoke an API key |

All scan endpoints also accept an API key via the `X-API-Key` header instead of a JWT.
| GET | /api/scans?search=&type=&classification=&severity=&sort=&date_from=&date_to=&limit=&offset= | ✔ | History with filters |
| GET | /api/scans/{id} | ✔ | One scan |
| DELETE | /api/scans/{id} | ✔ | Delete a scan |
| GET | /api/dashboard/stats | ✔ | Dashboard statistics from DB |
| GET | /api/radar | ✔ | Last 50 scans for radar |
| GET | /api/reports/csv | ✔ | CSV report download |
| GET | /api/reports/pdf | ✔ | PDF report download |
| GET | /api/health | – | Service + DB + ML status |
| GET | /api/model/info | – | Model metrics |
| WS | /ws/radar?token=JWT | ✔ | `initial` event on connect, `new_scan` broadcast per scan |

## Deployment notes

**Free step-by-step guide:** `docs/FREE-DEPLOYMENT.md` — GitHub (private) → Render Blueprint (`render.yaml`: free backend + free Postgres) → Vercel frontend. Cost: Rs 0. Render free sleeps after 15 min idle; free Postgres lasts 90 days.
- **Database (PostgreSQL):** set `DATABASE_URL=postgresql://user:pass@host:5432/phishradar` — same SQLAlchemy models work unchanged (psycopg2-binary is in requirements).
- **Backend (Render):** build `pip install -r requirements.txt && python ml/train_model.py`, start `uvicorn main:app --host 0.0.0.0 --port $PORT`; set `SECRET_KEY`, `DATABASE_URL`, `CORS_ORIGINS=https://your-frontend.vercel.app`.
- **Frontend (Vercel):** import `frontend/`, set `NEXT_PUBLIC_API_URL=https://your-backend.onrender.com`, deploy. Run `npm run build` locally first — it passes.
- Change `SECRET_KEY` in production (see `backend/.env.example`).

## Project structure
```
phishradar-x/
  backend/  main.py auth.py models.py database.py schemas.py seed.py intel.py
            ml/ (features, train_model, fetch_real_data, predictor, *.pkl, metrics.json)
            tests/ (test_api.py, test_advanced.py)
  frontend/ app/ (landing, login, register, dashboard, scan/email, scan/url,
                  scan/qr, scan/bulk, history, radar, reports, settings)
            components/ lib/api.ts
  extension/  Chrome MV3 extension (popup + context-menu scanner) + README
  render.yaml, docs/FREE-DEPLOYMENT.md
  VERIFICATION.md  ← real run log: metrics, live checks, WebSocket test, pytest, build
```
