"""Download REAL phishing URLs from a public feed for training.

Source: OpenPhish community feed (https://openphish.com/feed.txt) - a plain
list of currently-active phishing URLs, no API key needed. PhishTank's
download feed requires registration/an app key, so it is not used here.

Usage:
    python ml/fetch_real_data.py            # download + save real_phish_urls.txt
    python ml/train_model.py                # retrain (uses the file if present)

The saved file is consumed by train_model.py, which mixes up to
MAX_REAL_URLS of these real phishing URLs (label=1) into the URL training
set alongside the programmatic data and the known-safe popular domains.
"""
import os, sys
import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "real_phish_urls.txt")
FEED_URL = "https://openphish.com/feed.txt"
MAX_REAL_URLS = 2000


def main():
    print(f"Downloading {FEED_URL} ...")
    try:
        client_ctx = httpx.Client(timeout=30.0, follow_redirects=True)
    except Exception:
        # Tolerate proxy env vars httpx cannot parse (seen in some sandboxes)
        client_ctx = httpx.Client(timeout=30.0, follow_redirects=True, trust_env=False)
    with client_ctx as client:
        r = client.get(FEED_URL, headers={"User-Agent": "PHISHRADAR-X training data fetcher"})
        r.raise_for_status()
    urls = []
    for line in r.text.splitlines():
        u = line.strip()
        if u.startswith("http://") or u.startswith("https://"):
            urls.append(u)
    urls = list(dict.fromkeys(urls))[:MAX_REAL_URLS]
    if not urls:
        print("Feed returned no URLs - not overwriting existing file.")
        return 1
    with open(OUT, "w") as f:
        f.write("\n".join(urls) + "\n")
    print(f"Saved {len(urls)} real phishing URLs to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
