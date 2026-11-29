"""Live enrichment checks for URL scans (PHISHRADAR X Advanced).

Every check in this module is FAIL-SOFT: any network error, timeout, DNS
failure or missing configuration results in NO score change. That keeps the
offline ML+rules verdict intact and means the test-suite never depends on
live internet.

Checks:
  1. Safe redirect resolver (SSRF-guarded) - follows redirects manually,
     re-validating every hop, and scores the FINAL destination.
  2. Domain age via RDAP - very new domains are a strong phishing signal.
  3. TLS certificate check - expired / brand-new certificates.
  4. Threat intel - Google Safe Browsing and/or VirusTotal, ONLY when the
     operator configured API keys (SAFE_BROWSING_API_KEY /
     VIRUSTOTAL_API_KEY). Silently off otherwise - never faked.
  5. Critical-scan webhook alerts (ALERT_WEBHOOK_URL), fire-and-forget.
"""
import os, re, ssl, socket, hashlib, base64, ipaddress, asyncio
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx

TIMEOUT = 3.0
MAX_HOPS = 5
RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local", "internal"}
SHORTENER_HOSTS = {"bit.ly","tinyurl.com","t.co","rb.gy","cutt.ly","shorturl.at","tiny.cc","is.gd","buff.ly","ow.ly","rebrand.ly","s.id","qr.ae"}

def _client(**kw):
    """httpx.Client that tolerates broken proxy env vars (some sandboxes set
    no_proxy entries httpx cannot parse) by retrying without env config."""
    try:
        return httpx.Client(**kw)
    except Exception:
        return httpx.Client(trust_env=False, **kw)

def _async_client(**kw):
    try:
        return httpx.AsyncClient(**kw)
    except Exception:
        return httpx.AsyncClient(trust_env=False, **kw)

_cache = {}  # key -> (expires_epoch, value)

def _cache_get(key):
    import time
    v = _cache.get(key)
    if v and v[0] > time.time():
        return v[1]
    return None

def _cache_set(key, value, ttl=3600):
    import time
    _cache[key] = (time.time() + ttl, value)

def _registrable(host):
    parts = (host or "").split(".")
    if len(parts) >= 3 and parts[-2] in ("co","com","org","net","ac","gov") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host or ""

def _host_of(url):
    u = (url or "").strip()
    try:
        p = urlparse(u if "://" in u else "http://" + u)
        return (p.hostname or "").lower(), p
    except Exception:
        return "", None

# ---------------------------------------------------------------- SSRF guard
def _host_ips(host):
    """All IPs a host resolves to (patched in tests)."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})

def is_public_host(host):
    """True only if host is a name/IP whose addresses are ALL public.
    Blocks private, loopback, link-local, reserved and multicast targets."""
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        pass
    try:
        ips = _host_ips(host)
    except Exception:
        return False
    if not ips:
        return False
    for raw in ips:
        try:
            if not ipaddress.ip_address(raw).is_global:
                return False
        except ValueError:
            return False
    return True

def url_allowed_by_ssrf_guard(url):
    host, p = _host_of(url)
    if p is None or p.scheme not in ("http", "https"):
        return False
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RESERVED_TLDS:
        return False
    return is_public_host(host)

# ---------------------------------------------------------------- resolver
def resolve_redirects(url):
    """Follow redirects manually, SSRF-checking every hop.
    Returns {"resolved": bool, "final_url": str, "hops": int, "reason": str}."""
    current = (url or "").strip()
    if "://" not in current:
        current = "http://" + current
    host, _ = _host_of(current)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RESERVED_TLDS or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host or ""):
        return {"resolved": False, "final_url": current, "hops": 0, "reason": "not applicable for this host"}
    hops = 0
    try:
        with _client(timeout=TIMEOUT, follow_redirects=False,
                          headers={"User-Agent": "PHISHRADAR-X/2.0 (+security scanner)"}) as client:
            while hops <= MAX_HOPS:
                if not url_allowed_by_ssrf_guard(current):
                    return {"resolved": False, "final_url": current, "hops": hops,
                            "reason": "redirect target blocked by SSRF guard (non-public address)"}
                try:
                    resp = client.get(current)
                except httpx.HTTPError as e:
                    return {"resolved": False, "final_url": current, "hops": hops, "reason": f"request failed: {type(e).__name__}"}
                if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
                    from urllib.parse import urljoin
                    current = urljoin(current, resp.headers["location"])
                    hops += 1
                    continue
                return {"resolved": True, "final_url": current, "hops": hops, "reason": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"resolved": False, "final_url": current, "hops": hops, "reason": f"resolver error: {type(e).__name__}"}
    return {"resolved": False, "final_url": current, "hops": hops, "reason": "too many redirects"}

# ---------------------------------------------------------------- RDAP age
def domain_age_days(host):
    """Age in days of the registrable domain via RDAP, or None if unknown."""
    reg = _registrable(host)
    if not reg or "." not in reg:
        return None
    if reg.rsplit(".", 1)[-1] in RESERVED_TLDS:
        return None
    cached = _cache_get(f"rdap:{reg}")
    if cached is not None:
        return cached if cached >= 0 else None
    age = None
    try:
        with _client(timeout=TIMEOUT, follow_redirects=True) as client:
            r = client.get(f"https://rdap.org/domain/{reg}", headers={"Accept": "application/rdap+json"})
            if r.status_code == 200:
                for ev in r.json().get("events", []):
                    if ev.get("eventAction") in ("registration", "registered"):
                        dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                        age = (datetime.now(timezone.utc) - dt).days
                        break
    except Exception:
        age = None
    _cache_set(f"rdap:{reg}", age if age is not None else -1, ttl=6 * 3600)
    return age

# ---------------------------------------------------------------- SSL check
def ssl_check(host, port=443):
    """{"status": "ok"|"expired"|"new"|"error", "detail": str, "age_days": int|None}"""
    cached = _cache_get(f"ssl:{host}")
    if cached is not None:
        return cached
    result = {"status": "error", "detail": "certificate could not be verified", "age_days": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = ssl.cert_time_to_seconds(cert["notAfter"])
        not_before = ssl.cert_time_to_seconds(cert["notBefore"])
        now = datetime.now(timezone.utc).timestamp()
        age_days = int((now - not_before) / 86400)
        if not_after < now:
            result = {"status": "expired", "detail": "TLS certificate is EXPIRED", "age_days": age_days}
        elif age_days < 7:
            result = {"status": "new", "detail": f"TLS certificate issued only {age_days} day(s) ago", "age_days": age_days}
        else:
            result = {"status": "ok", "detail": f"TLS certificate valid (issued {age_days} days ago)", "age_days": age_days}
    except ssl.SSLCertVerificationError as e:
        result = {"status": "error", "detail": f"certificate verification failed: {str(e)[:80]}", "age_days": None}
    except Exception:
        result = {"status": "error", "detail": "certificate could not be verified (connection failed)", "age_days": None}
    _cache_set(f"ssl:{host}", result, ttl=3600)
    return result

# ---------------------------------------------------------------- threat intel
def intel_check(url):
    """Returns {"configured": bool, "flagged": bool, "source": str|None, "detail": str}.
    Only runs when API keys are configured in the environment."""
    gsb_key = os.getenv("SAFE_BROWSING_API_KEY", "")
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not gsb_key and not vt_key:
        return {"configured": False, "flagged": False, "source": None,
                "detail": "No threat-intel API key configured (SAFE_BROWSING_API_KEY / VIRUSTOTAL_API_KEY)"}
    if gsb_key:
        try:
            body = {"client": {"clientId": "phishradar-x", "clientVersion": "2.0"},
                    "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                                   "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                   "threatEntries": [{"url": url}]}}
            with _client(timeout=TIMEOUT) as client:
                r = client.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb_key}", json=body)
                if r.status_code == 200 and r.json().get("matches"):
                    return {"configured": True, "flagged": True, "source": "Google Safe Browsing",
                            "detail": "Listed as a known threat by Google Safe Browsing"}
        except Exception:
            pass
    if vt_key:
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            with _client(timeout=TIMEOUT) as client:
                r = client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers={"x-apikey": vt_key})
                if r.status_code == 200:
                    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    bad = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                    if bad > 0:
                        return {"configured": True, "flagged": True, "source": "VirusTotal",
                                "detail": f"Flagged by {bad} VirusTotal engine(s)"}
        except Exception:
            pass
    return {"configured": True, "flagged": False, "source": None, "detail": "Not listed by configured threat-intel sources"}

# ---------------------------------------------------------------- combined enrichment
def enrich_url(url, predict_fn):
    """Run live checks for a URL scan.
    Returns {"bonus": int, "indicators": [...], "checks": [...],
             "resolved_url": str|None, "hops": int}.
    predict_fn(url) -> predictor result dict (used to score the final
    destination of a redirect chain). All failures are score-neutral."""
    bonus = 0
    indicators = []
    checks = []
    host, parsed = _host_of(url)
    scheme = parsed.scheme if parsed else ""

    # 1) Redirect resolution (+ score the final destination)
    res = resolve_redirects(url)
    resolved_url = res["final_url"] if res["resolved"] and res["hops"] > 0 else None
    if res["resolved"] and res["hops"] > 0:
        final_host, _ = _host_of(res["final_url"])
        indicators.append(f"Redirect chain: {res['hops']} hop(s) -> final destination {final_host}")
        if host in SHORTENER_HOSTS:
            indicators.append(f"Short link resolved to {final_host}")
        checks.append({"name": "Redirect resolution", "status": "warn",
                       "detail": f"{res['hops']} redirect(s), final host {final_host}"})
        try:
            dest = predict_fn(res["final_url"])
            dest_score = float(dest["risk_score"])
            if dest_score >= 65:
                bonus += 40
                indicators.append(f"Final destination of the redirect chain is itself Phishing (score {dest_score})")
                checks[-1] = {"name": "Redirect resolution", "status": "fail",
                              "detail": f"Final destination {final_host} scores {dest_score} (Phishing)"}
            elif dest_score >= 35:
                bonus += 20
                indicators.append(f"Final destination of the redirect chain looks Suspicious (score {dest_score})")
            else:
                # Destination verified Safe: neutralise the 'shortener hides
                # destination' penalty baked into the base rule score.
                if host in SHORTENER_HOSTS:
                    bonus -= 20
                    checks[-1] = {"name": "Redirect resolution", "status": "pass",
                                  "detail": f"Short link resolved to {final_host}, which scores Safe"}
        except Exception:
            pass
    elif res["resolved"]:
        checks.append({"name": "Redirect resolution", "status": "pass", "detail": "No redirects; URL is the final destination"})
    else:
        checks.append({"name": "Redirect resolution", "status": "warn",
                       "detail": f"Destination could not be resolved ({res['reason']}) - scored from the link text only"})

    # 2) Domain age (skip raw IPs)
    if host and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        age = domain_age_days(host)
        if age is None:
            checks.append({"name": "Domain age (RDAP)", "status": "warn", "detail": "Registration date unknown"})
        elif age < 30:
            bonus += 25
            indicators.append(f"Domain was registered only {age} day(s) ago - a classic phishing pattern")
            checks.append({"name": "Domain age (RDAP)", "status": "fail", "detail": f"Registered {age} day(s) ago"})
        elif age < 180:
            bonus += 5
            checks.append({"name": "Domain age (RDAP)", "status": "warn", "detail": f"Registered {age} days ago (relatively new)"})
        else:
            checks.append({"name": "Domain age (RDAP)", "status": "pass", "detail": f"Registered {age} days ago"})

    # 3) TLS certificate (https only)
    if scheme == "https" and host:
        cert = ssl_check(host)
        if cert["status"] == "expired":
            bonus += 25
            indicators.append("TLS certificate is EXPIRED")
            checks.append({"name": "TLS certificate", "status": "fail", "detail": cert["detail"]})
        elif cert["status"] == "new":
            bonus += 5
            indicators.append(cert["detail"])
            checks.append({"name": "TLS certificate", "status": "warn", "detail": cert["detail"]})
        elif cert["status"] == "ok":
            checks.append({"name": "TLS certificate", "status": "pass", "detail": cert["detail"]})
        else:
            checks.append({"name": "TLS certificate", "status": "warn", "detail": cert["detail"]})

    # 4) Threat intel (key-gated)
    intel = intel_check(url)
    if not intel["configured"]:
        checks.append({"name": "Threat intelligence", "status": "off", "detail": intel["detail"]})
    elif intel["flagged"]:
        bonus += 60
        indicators.append(f"Known threat: {intel['detail']}")
        checks.append({"name": "Threat intelligence", "status": "fail", "detail": intel["detail"]})
    else:
        checks.append({"name": "Threat intelligence", "status": "pass", "detail": intel["detail"]})

    return {"bonus": bonus, "indicators": indicators, "checks": checks,
            "resolved_url": resolved_url, "hops": res["hops"]}

# ---------------------------------------------------------------- webhook alerts
async def fire_alert(scan_dict):
    """POST a JSON alert for a Critical scan to ALERT_WEBHOOK_URL.
    Returns True if sent. No-op (False) when the env var is unset."""
    webhook = os.getenv("ALERT_WEBHOOK_URL", "")
    if not webhook:
        return False
    payload = {"service": "PHISHRADAR X", "event": "critical_scan",
               "text": f"CRITICAL scan detected: {scan_dict.get('type')} "
                       f"{scan_dict.get('url') or scan_dict.get('sender') or ''} "
                       f"score {scan_dict.get('risk_score')} ({scan_dict.get('classification')})",
               "scan": {k: scan_dict.get(k) for k in ("id", "type", "url", "sender", "subject",
                                                       "risk_score", "classification", "severity", "created_at")}}
    try:
        async with _async_client(timeout=5.0) as client:
            r = await client.post(webhook, json=payload)
            return r.status_code < 300
    except Exception as e:
        print(f"[ALERT] webhook failed: {e}")
        return False

def schedule_alert(scan_dict):
    if scan_dict.get("severity") != "Critical":
        return
    if not os.getenv("ALERT_WEBHOOK_URL", ""):
        return
    try:
        asyncio.get_running_loop().create_task(fire_alert(scan_dict))
    except RuntimeError:
        pass
