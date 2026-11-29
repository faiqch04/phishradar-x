import os, sys, uuid
os.environ["DATABASE_URL"] = "sqlite:///./test_phishradar.db"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)
EMAIL = f"test-{uuid.uuid4().hex[:8]}@example.com"
PW = "TestPass@1234"
_token = {}

def auth():
    return {"Authorization": f"Bearer {_token['t']}"}

def test_health():
    r = client.get("/api/health"); assert r.status_code==200; assert r.json()["status"]=="ok"; assert r.json()["ml_loaded"]==True

def test_model_info():
    r = client.get("/api/model/info"); assert r.status_code==200; assert "url_model" in r.json()["metrics"]

def test_register():
    r = client.post("/api/auth/register", json={"email":EMAIL,"password":PW,"full_name":"Tester"})
    assert r.status_code==200; _token['t']=r.json()["access_token"]

def test_register_duplicate():
    r = client.post("/api/auth/register", json={"email":EMAIL,"password":PW}); assert r.status_code==400

def test_login():
    r = client.post("/api/auth/login", json={"email":EMAIL,"password":PW}); assert r.status_code==200; _token['t']=r.json()["access_token"]

def test_login_wrong_password():
    r = client.post("/api/auth/login", json={"email":EMAIL,"password":"wrongpass123"}); assert r.status_code==401

def test_me():
    r = client.get("/api/auth/me", headers=auth()); assert r.status_code==200; assert r.json()["email"]==EMAIL

def test_unauthorized_scan():
    r = client.post("/api/scan/url", json={"url":"https://google.com"}); assert r.status_code in (401,403)

def test_scan_phishing_email():
    r = client.post("/api/scan/email", headers=auth(), json={"sender":"paypal-secure@evil.xyz","subject":"URGENT Verify your account NOW!!!","body":"Dear Customer, your account is SUSPENDED! Verify NOW immediately within 24 hours. Click here http://192.168.1.1/paypal/login and enter your password to claim refund money $500!!!"})
    assert r.status_code==200; d=r.json(); assert d["classification"]=="Phishing"; assert d["risk_score"]>65

def test_scan_safe_email():
    r = client.post("/api/scan/email", headers=auth(), json={"sender":"team@github.com","subject":"Your weekly digest","body":"Hi, here is your weekly summary of repository activity. Review at https://github.com/notifications Thanks."})
    assert r.status_code==200; assert r.json()["classification"]=="Safe"

def test_scan_phishing_url():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://paypa1-secure-login.xyz/verify?account=update&password=confirm"})
    assert r.status_code==200; assert r.json()["risk_score"]>50

def test_scan_safe_url():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"https://google.com"})
    assert r.status_code==200; assert r.json()["classification"]=="Safe"

def test_scan_brand_spoof_example_tld_facebook():
    # Regression (2026-11-28, user report): brand + security-alert on reserved .example TLD was wrongly Safe
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://facebook-security-alert.example/confirm"})
    assert r.status_code==200; d=r.json(); assert d["classification"]=="Phishing"; assert d["risk_score"]>65

def test_scan_brand_spoof_example_tld_amazon():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://amazon-payment-verification.example/signin"})
    assert r.status_code==200; d=r.json(); assert d["classification"]=="Phishing"; assert d["risk_score"]>65

def test_scan_official_brand_urls_stay_safe():
    for u in ("https://facebook.com","https://amazon.com/orders"):
        r = client.post("/api/scan/url", headers=auth(), json={"url":u})
        assert r.status_code==200; assert r.json()["classification"]=="Safe", u

def test_dashboard_stats():
    r = client.get("/api/dashboard/stats", headers=auth()); assert r.status_code==200; assert r.json()["total"]>=4

def test_history_filter():
    r = client.get("/api/scans?classification=Phishing", headers=auth()); assert r.status_code==200
    assert all(i["classification"]=="Phishing" for i in r.json()["items"]); assert r.json()["total"]>=1

def test_radar():
    r = client.get("/api/radar", headers=auth()); assert r.status_code==200; assert len(r.json()["items"])>=1

def test_report_csv():
    r = client.get("/api/reports/csv", headers=auth()); assert r.status_code==200; assert "text/csv" in r.headers["content-type"]; assert "risk_score" in r.text

def test_report_pdf():
    r = client.get("/api/reports/pdf", headers=auth()); assert r.status_code==200; assert r.content[:4]==b"%PDF"; assert len(r.content)>500

def test_scan_at_trick_not_safe():
    # Deep re-check 2026-11-28: https://google.com@evil.com/login was Safe 4.5 - real host is after '@'
    r = client.post("/api/scan/url", headers=auth(), json={"url":"https://google.com@evil.com/login"})
    assert r.status_code==200; assert r.json()["classification"]!="Safe"; assert r.json()["risk_score"]>=35

def test_scan_punycode_not_safe():
    # xn--paypa1-ove.com was Safe 6.0 - punycode hides a look-alike domain
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://xn--paypa1-ove.com/login"})
    assert r.status_code==200; assert r.json()["classification"]!="Safe"

def test_scan_typosquat_not_safe():
    for u in ("http://paypa1.com/login/verify","http://paypai.com/signin"):
        r = client.post("/api/scan/url", headers=auth(), json={"url":u})
        assert r.status_code==200; assert r.json()["classification"]!="Safe", u

def test_scan_https_generic_phish_not_safe():
    # HTTPS spoof/credential hosts must not be saved by https
    for u in ("https://secure-account-verify.com/login","https://paypal-secure-login.com/verify"):
        r = client.post("/api/scan/url", headers=auth(), json={"url":u})
        assert r.status_code==200; assert r.json()["classification"]!="Safe", u

def test_scan_percent_encoded_host_not_safe():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://secure-login%2e%65vil%2exyz/%76erify?%61ccount=1"})
    assert r.status_code==200; assert r.json()["classification"]!="Safe"

def test_scan_shortener_with_login_word_not_safe():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"https://bit.ly/3xPhishLogin"})
    assert r.status_code==200; assert r.json()["classification"]!="Safe"

def test_scan_ip_login_is_phishing():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"http://192.168.10.5/login/verify"})
    assert r.status_code==200; assert r.json()["classification"]=="Phishing"; assert r.json()["risk_score"]>65

def test_official_login_pages_stay_safe():
    # Deep re-check 2026-11-28 false positives: all of these scored Phishing 73-90 before the fix
    for u in ("https://www.paypal.com/signin","https://accounts.google.com/v3/signin/identifier",
              "https://login.microsoftonline.com","https://www.facebook.com/login",
              "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen","https://github.com/login",
              "https://www.instagram.com/accounts/login/","https://www.chase.com/personal/banking/login",
              "https://www.netflix.com/login","https://superior.edu.pk/login"):
        r = client.post("/api/scan/url", headers=auth(), json={"url":u})
        assert r.status_code==200; assert r.json()["classification"]=="Safe", u

def test_legit_content_with_security_words_in_path_stays_safe():
    for u in ("https://bbc.com/news/articles/security-alert","https://www.bbc.com/news/business/payment-security-update",
              "https://en.wikipedia.org/wiki/Phishing"):
        r = client.post("/api/scan/url", headers=auth(), json={"url":u})
        assert r.status_code==200; assert r.json()["classification"]=="Safe", u

def test_scan_spf_fail_email_not_safe():
    # SPF/DMARC failure + credential lure was Safe 25.9 before the email rule override
    r = client.post("/api/scan/email", headers=auth(), json={"sender":"team@github.com","subject":"Password reset requested","body":"Click here to verify your password and update your password immediately http://github-secure.evil.xyz/reset","headers":"Authentication-Results: spf=fail dmarc=fail"})
    assert r.status_code==200; assert r.json()["classification"]!="Safe"

def test_scan_empty_url_400_not_500():
    r = client.post("/api/scan/url", headers=auth(), json={"url":""})
    assert r.status_code==400

def test_scan_missing_url_field_422():
    r = client.post("/api/scan/url", headers=auth(), json={})
    assert r.status_code==422

def test_delete_then_get_404():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"https://example.org/delete-me"})
    sid = r.json()["id"]
    assert client.delete(f"/api/scans/{sid}", headers=auth()).status_code==200
    assert client.get(f"/api/scans/{sid}", headers=auth()).status_code==404

def test_cross_user_scan_isolation():
    r = client.post("/api/scan/url", headers=auth(), json={"url":"https://example.org/isolation-check"})
    sid = r.json()["id"]
    other = f"other-{uuid.uuid4().hex[:8]}@example.com"
    client.post("/api/auth/register", json={"email":other,"password":PW})
    lr = client.post("/api/auth/login", json={"email":other,"password":PW})
    h2 = {"Authorization": f"Bearer {lr.json()['access_token']}"}
    assert client.get(f"/api/scans/{sid}", headers=h2).status_code==404
    assert client.get("/api/scans", headers=h2).json()["total"]==0

def test_logout():
    r = client.post("/api/auth/logout", headers=auth()); assert r.status_code==200
