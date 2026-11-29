# PHISHRADAR X — Free Deployment (Render + Vercel)

Total cost: Rs 0. Three steps, one screen at a time.

## Honest limits first (free tier)

- **Render free backend sleeps after 15 minutes with no visits.** The first visit after sleep takes 30–60 seconds to wake up. After that it is fast.
- **Render free Postgres lasts 90 days**, then it is deleted. Your scans and accounts on the live site are lost after 90 days unless you upgrade or export them. Local data on your PC is not affected.
- **First Render build takes 10–20 minutes** — it installs scikit-learn/pandas and trains the models. That is normal. Do not cancel it.
- The demo account (`demo@phishradar.local` / `Demo@1234`) only exists on your PC, where `seed.py` was run. Render does **not** run `seed.py`, so on the live site you must **Register** a new account first.

## Step 0 — Put the code on GitHub (private repo)

1. Open the `phishradar-x` folder in VS Code.
2. Source Control (left bar) > **Publish to GitHub** > **Publish to GitHub private repository**.
3. If VS Code asks to install the GitHub extension, click Install, then try again.
4. Name it `phishradar-x`, choose **Private**, click Publish.
5. Done when you see the repo at `github.com/<your-name>/phishradar-x`.

`.gitignore` already keeps `venv/`, `node_modules/`, `.next/`, `*.db` and `.env` out of the repo.

## Step 1 — Backend + database on Render (free)

1. Go to [render.com](https://render.com) and sign up / log in (use **Sign up with GitHub**).
2. Dashboard > **New +** > **Blueprint** > connect your `phishradar-x` repo > **Apply**.
3. Render reads `render.yaml` and creates two things:
   - **Postgres database** `phishradar-x-db` (free)
   - **Web service** `phishradar-x-backend` (free, Python)
4. Wait for the build (10–20 min). When it says **Live**, open
   `https://phishradar-x-backend.onrender.com/api/health` — you should see
   `{"status":"ok", ...}`.
5. Copy your backend URL — you need it in Step 2.

## Step 2 — Frontend on Vercel (free)

1. Go to [vercel.com](https://vercel.com) and log in with GitHub.
2. **Add New… > Project** > Import `phishradar-x`.
3. **Root Directory:** click Edit and choose `frontend`.
4. **Environment Variables:** add one:
   - Name: `NEXT_PUBLIC_API_URL`
   - Value: your Render backend URL from Step 1, e.g. `https://phishradar-x-backend.onrender.com`
5. Click **Deploy**. When it finishes, you get a live link like
   `https://phishradar-x-frontend.vercel.app`.

## Step 3 — Connect them (CORS) and test

1. In Render, open the `phishradar-x-backend` service > **Environment**.
2. Change `CORS_ORIGINS` to your Vercel URL, e.g.
   `https://phishradar-x-frontend.vercel.app` — then **Save Changes**.
   Render restarts the backend (about 1 minute).
3. Open your Vercel link, click **Register**, make your account, and run one
   URL scan (try `https://google.com` — should be Safe, 0.0) and one
   phishing test (try `http://paypal-secure-login.xyz/verify?account=update` —
   should be Phishing).
4. Check the **Threat Radar** page — your scan should appear live.

## If something breaks

- **Build fails on Render:** open the deploy log, copy the last red error lines.
- **Frontend shows "Network error":** the backend is probably asleep — wait
  60 seconds and refresh; or `CORS_ORIGINS` does not have your Vercel URL yet.
- **Login fails after deploy:** the live database starts empty and the demo
  account does not exist there — click **Register** and make your own account.

## Files that make this work

- `render.yaml` — Render blueprint (backend + Postgres, free plan).
- `backend/database.py` — fixes Render's `postgres://` URL to
  `postgresql://` (SQLAlchemy 2 only accepts the second one; without this
  fix the deployed backend crashes on startup).
- `backend/.env.example` — every setting the backend reads.
