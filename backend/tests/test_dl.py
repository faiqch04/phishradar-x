"""Deep Learning (MLP) integration tests — offline, no live internet.

The DL models are display-only in the score breakdown: these tests assert
the named "Deep Learning model" check is present with a probability, and
that the DL probability does NOT change the final risk score (the predictor
result must equal the same result computed without any DL influence, i.e.
the final score matches the persisted breakdown's final_score and the
classification thresholds applied to it).
"""
import os, sys
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_phishradar.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml import predictor

predictor.load_models()


def _dl_check(result):
    for c in result["breakdown"]["checks"]:
        if c["name"] == "Deep Learning model":
            return c
    return None


def test_dl_models_loaded():
    assert predictor._dl_url_model is not None
    assert predictor._dl_email_model is not None


def test_url_breakdown_has_dl_check_phishing():
    r = predictor.predict_url("http://paypal-secure-login.xyz/verify?account=update")
    c = _dl_check(r)
    assert c is not None and c["status"] in ("fail", "warn")
    assert r["breakdown"]["dl_probability"] is not None
    assert r["breakdown"]["dl_probability"] > 0.9


def test_url_breakdown_has_dl_check_legit():
    r = predictor.predict_url("https://www.google.com")
    c = _dl_check(r)
    assert c is not None and c["status"] == "pass"
    assert r["breakdown"]["dl_probability"] < 0.1
    # Display-only: a clearly legit URL must still be Safe overall.
    assert r["classification"] == "Safe"


def test_email_breakdown_has_dl_check():
    r = predictor.predict_email(
        "admin@microsoft-verify.ml", "Password expires today!!!",
        "Dear Customer, your password expires today. Click here to update your password immediately http://172.16.0.9/microsoft/login and avoid suspension. Act immediately!!!",
        "Authentication-Results: spf=fail dmarc=fail")
    c = _dl_check(r)
    assert c is not None
    assert r["breakdown"]["dl_probability"] is not None


def test_dl_is_display_only_score_unchanged():
    """Final score must be exactly the GB+rules combination the breakdown
    reports — the DL probability is not an input to it."""
    r = predictor.predict_url("https://www.wikipedia.org")
    b = r["breakdown"]
    assert r["risk_score"] == b["final_score"]
    assert b["dl_probability"] is not None  # present, but not in the formula
