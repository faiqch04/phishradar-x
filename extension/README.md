# PHISHRADAR X — Chrome Extension

Scan any page or link with your PHISHRADAR X server, without opening the
web app.

## What it does

- **Popup:** click the extension icon → *Scan this page* — shows the
  classification, risk score, severity and top indicators inline.
- **Right-click menu:** right-click any link (or page) → **Scan with
  PHISHRADAR X** — the result arrives as a Chrome notification.
- Scans are real scans: they run through the same ML + rules + live-check
  pipeline and are saved to your PHISHRADAR X history.

## Install (developer mode)

1. Start PHISHRADAR X (backend + frontend) or use your deployed backend URL.
2. In the web app, go to **Settings → API Keys** and generate a key. Copy it
   (it is shown only once).
3. In Chrome, open `chrome://extensions`, enable **Developer mode**
   (top-right toggle).
4. Click **Load unpacked** and select this `extension/` folder.
5. Click the extension icon → **Settings (API URL + key)**, enter your
   backend URL (e.g. `http://localhost:8000` or your Render URL) and the
   API key, then **Save**.

## Honest status

This extension was code-reviewed and its API calls match the backend's
documented contract (`POST /api/scan/url` with an `X-API-Key` header,
verified against the live API in the backend test battery). It has **not**
been published to or tested through the Chrome Web Store.
