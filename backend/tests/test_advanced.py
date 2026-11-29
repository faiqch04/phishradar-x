"""Advanced-upgrade tests. None of these depend on live internet: every
network-touching intel function is monkeypatched."""
import os, sys, uuid
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_phishradar.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from fastapi.testclient import TestClient
import intel
from main import app

client = TestClient(app)
EMAIL = f"adv-{uuid.uuid4().hex[:8]}@example.com"
PW = "TestPass@1234"
_token = {}

def auth():
    if "t" not in _token:
        r = client.post("/api/auth/register", json={"email": EMAIL, "password": PW, "full_name": "Adv"})
        assert r.status_code == 200, r.text
        _token["t"] = r.json()["access_token"]
    return {"Authorization": f"Bearer {_token['t']}"}

@pytest.fixture(autouse=True)
def offline_intel(monkeypatch):
    """Default: live checks report 'unknown' so scores come from ML+rules."""
    monkeypatch.setattr(intel, "resolve_redirects",
                        lambda url: {"resolved": False, "final_url": url, "hops": 0, "reason": "patched-off"})
    monkeypatch.setattr(intel, "domain_age_days", lambda host: None)
    monkeypatch.setattr(intel, "ssl_check",
                        lambda host, port=443: {"status": "ok", "detail": "patched ok", "age_days": 90})
    monkeypatch.setattr(intel, "intel_check",
                        lambda url: {"configured": False, "flagged": False, "source": None, "detail": "patched off"})

# ------------------------------------------------------------- SSRF guard
def test_ssrf_guard_blocks_private_and_loopback_ips():
    assert intel.is_public_host("192.168.1.1") is False
    assert intel.is_public_host("127.0.0.1") is False
    assert intel.is_public_host("10.0.0.5") is False
    assert intel.is_public_host("169.254.1.1") is False
    assert intel.is_public_host("8.8.8.8") is True

def test_ssrf_guard_blocks_hostname_resolving_to_private(monkeypatch):
    monkeypatch.setattr(intel, "_host_ips", lambda host: ["10.1.2.3"])
    assert intel.is_public_host("sneaky.example.org") is False
    monkeypatch.setattr(intel, "_host_ips", lambda host: ["93.184.216.34"])
    assert intel.is_public_host("sneaky.example.org") is True

def test_resolver_skips_reserved_tld():
    r = intel.resolve_redirects("http://facebook-security-alert.example/confirm")
    assert r["resolved"] is False

def test_resolver_blocks_redirect_into_private_network(monkeypatch):
    monkeypatch.undo()  # use the REAL resolver + guard for this one
    monkeypatch.setattr(intel, "_host_ips", lambda host: ["93.184.216.34"])
    class FakeResp:
        status_code = 302
        headers = {"location": "http://192.168.1.1/admin"}
    class FakeClient:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url): return FakeResp()
    monkeypatch.setattr(intel.httpx, "Client", FakeClient)
    r = intel.resolve_redirects("http://public-site.example.org/start")
    assert r["resolved"] is False
    assert "SSRF" in r["reason"]

# ------------------------------------------------------------- breakdown
def test_scan_url_returns_breakdown():
    r = client.post("/api/scan/url", headers=auth(), json={"url": "https://google.com"})
    assert r.status_code == 200
    b = r.json()["breakdown"]
    assert "ml_score" in b and "rule_score" in b and "final_score" in b
    names = [c["name"] for c in b["checks"]]
    assert "ML model" in names and "Heuristic rules" in names
    assert "Redirect resolution" in names and "Domain age (RDAP)" in names

def test_young_domain_adds_risk(monkeypatch):
    monkeypatch.setattr(intel, "domain_age_days", lambda host: 3)
    r = client.post("/api/scan/url", headers=auth(), json={"url": "https://example.org/account"})
    assert r.status_code == 200
    b = r.json()["breakdown"]
    assert b["live_bonus"] >= 25
    age_check = [c for c in b["checks"] if c["name"] == "Domain age (RDAP)"][0]
    assert age_check["status"] == "fail"

def test_threat_intel_flag_boosts_score(monkeypatch):
    monkeypatch.setattr(intel, "intel_check",
                        lambda url: {"configured": True, "flagged": True, "source": "TestIntel",
                                     "detail": "Flagged by test intel"})
    r = client.post("/api/scan/url", headers=auth(), json={"url": "https://example.org/some-page"})
    assert r.status_code == 200
    assert r.json()["breakdown"]["live_bonus"] >= 60
    assert r.json()["classification"] != "Safe"

def test_resolved_shortlink_to_safe_destination_is_neutralised(monkeypatch):
    monkeypatch.setattr(intel, "resolve_redirects",
                        lambda url: {"resolved": True, "final_url": "https://www.google.com/", "hops": 1, "reason": "HTTP 200"})
    r = client.post("/api/scan/url", headers=auth(), json={"url": "https://bit.ly/3abc"})
    assert r.status_code == 200
    assert any("resolved to" in i for i in r.json()["indicators"])

def test_resolved_shortlink_to_phishing_destination_is_caught(monkeypatch):
    monkeypatch.setattr(intel, "resolve_redirects",
                        lambda url: {"resolved": True, "final_url": "http://paypa1-secure-login.xyz/verify?account=update", "hops": 1, "reason": "HTTP 200"})
    r = client.post("/api/scan/url", headers=auth(), json={"url": "https://bit.ly/3abc"})
    assert r.status_code == 200
    assert r.json()["classification"] in ("Suspicious", "Phishing")
    assert r.json()["risk_score"] >= 35

# ------------------------------------------------------------- bulk scan
def test_bulk_scan():
    r = client.post("/api/scan/bulk", headers=auth(), json={"text": "https://google.com\nhttp://facebook-security-alert.example/confirm, https://github.com"})
    assert r.status_code == 200
    d = r.json()
    assert d["summary"]["total"] == 3
    assert d["summary"]["phishing"] >= 1
    assert d["summary"]["safe"] >= 1
    assert len(d["items"]) == 3
    assert all(i["type"] == "url" for i in d["items"])

def test_bulk_scan_empty_400():
    r = client.post("/api/scan/bulk", headers=auth(), json={"text": "  \n "})
    assert r.status_code == 400

def test_bulk_scan_caps_at_100():
    text = "\n".join(f"https://example.org/page-{i}" for i in range(150))
    r = client.post("/api/scan/bulk", headers=auth(), json={"text": text})
    assert r.status_code == 200
    assert r.json()["summary"]["total"] == 100

# ------------------------------------------------------------- QR scan
def _qr_png_bytes(text_value):
    import numpy as np, cv2
    enc = cv2.QRCodeEncoder_create()
    img = enc.encode(text_value)
    img = cv2.copyMakeBorder(img, 20, 20, 20, 20, cv2.BORDER_CONSTANT, value=255)
    img = cv2.resize(img, (400, 400), interpolation=cv2.INTER_NEAREST)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return buf.tobytes()

def test_qr_scan_phishing_url():
    png = _qr_png_bytes("http://facebook-security-alert.example/confirm")
    r = client.post("/api/scan/qr", headers=auth(), files={"file": ("qr.png", png, "image/png")})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["type"] == "qr"
    assert d["url"] == "http://facebook-security-alert.example/confirm"
    assert d["classification"] == "Phishing"

def test_qr_scan_no_qr_400():
    import numpy as np, cv2
    ok, buf = cv2.imencode(".png", np.zeros((100, 100, 3), dtype=np.uint8))
    r = client.post("/api/scan/qr", headers=auth(), files={"file": ("blank.png", buf.tobytes(), "image/png")})
    assert r.status_code == 400

# ------------------------------------------------------------- .eml scan
def test_eml_scan_spoofed_paypal():
    eml = (b"From: PayPal Security <paypal-secure@evil.xyz>\r\n"
           b"Subject: URGENT Verify your account NOW!!!\r\n"
           b"Authentication-Results: spf=fail dmarc=fail\r\n"
           b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
           b"Dear Customer, your account has been SUSPENDED! Verify NOW immediately "
           b"within 24 hours or lose your money. Click here http://192.168.1.1/paypal/login "
           b"and enter your password to claim your refund payment of $500.\r\n")
    r = client.post("/api/scan/email/eml", headers=auth(), files={"file": ("mail.eml", eml, "message/rfc822")})
    assert r.status_code == 200, r.text
    d = r.json()
    assert "paypal-secure@evil.xyz" in d["sender"]
    assert d["classification"] != "Safe"

def test_eml_scan_safe_newsletter():
    eml = (b"From: GitHub <team@github.com>\r\n"
           b"Subject: Your weekly digest\r\n"
           b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
           b"Hi, here is your weekly summary of repository activity. "
           b"Review it at https://github.com/notifications . Thanks, GitHub Team\r\n")
    r = client.post("/api/scan/email/eml", headers=auth(), files={"file": ("ok.eml", eml, "message/rfc822")})
    assert r.status_code == 200
    assert r.json()["classification"] == "Safe"

# ------------------------------------------------------------- API keys
def test_api_key_lifecycle():
    r = client.post("/api/settings/api-keys", headers=auth(), json={"name": "test-key"})
    assert r.status_code == 200
    key = r.json()["api_key"]
    assert key.startswith("prx_")
    kid = r.json()["id"]
    # key authenticates a scan without a JWT
    r2 = client.post("/api/scan/url", headers={"X-API-Key": key}, json={"url": "https://google.com"})
    assert r2.status_code == 200
    # listed without the secret
    r3 = client.get("/api/settings/api-keys", headers=auth())
    assert r3.status_code == 200
    assert all("api_key" not in i for i in r3.json()["items"])
    # revoke -> 401
    assert client.delete(f"/api/settings/api-keys/{kid}", headers=auth()).status_code == 200
    r4 = client.post("/api/scan/url", headers={"X-API-Key": key}, json={"url": "https://google.com"})
    assert r4.status_code == 401

def test_api_key_invalid_401():
    r = client.post("/api/scan/url", headers={"X-API-Key": "prx_not-a-real-key"}, json={"url": "https://google.com"})
    assert r.status_code == 401

# ------------------------------------------------------------- webhook alerts
def test_fire_alert_unset_is_noop(monkeypatch):
    import asyncio
    monkeypatch.delenv("ALERT_WEBHOOK_URL", raising=False)
    assert asyncio.run(intel.fire_alert({"severity": "Critical"})) is False

def test_fire_alert_posts_when_configured(monkeypatch):
    import asyncio
    captured = {}
    class FakeResp:
        status_code = 200
    class FakeClient:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, json=None):
            captured["url"] = url; captured["json"] = json
            return FakeResp()
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://hooks.example.org/abc")
    monkeypatch.setattr(intel.httpx, "AsyncClient", FakeClient)
    ok = asyncio.run(
        intel.fire_alert({"severity": "Critical", "type": "url", "url": "http://x.example/",
                          "risk_score": 100, "classification": "Phishing", "id": 1}))
    assert ok is True
    assert captured["url"] == "https://hooks.example.org/abc"
    assert captured["json"]["event"] == "critical_scan"
