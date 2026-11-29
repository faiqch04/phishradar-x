import os, pickle, json
from ml.features import extract_url_features, extract_email_features, url_rule_score, email_rule_score

HERE = os.path.dirname(os.path.abspath(__file__))
_url_model = _email_model = None
_dl_url_model = _dl_email_model = None
_metrics = {}

def load_models():
    global _url_model, _email_model, _dl_url_model, _dl_email_model, _metrics
    try:
        with open(os.path.join(HERE,"url_model.pkl"),"rb") as f: _url_model = pickle.load(f)
        with open(os.path.join(HERE,"email_model.pkl"),"rb") as f: _email_model = pickle.load(f)
    except Exception as e:
        print(f"[ML] model load failed: {e}")
    # Deep Learning MLP models (ml/dl/) — display-only in the breakdown:
    # they add a named check with their phishing probability but have ZERO
    # influence on the final score (see VERIFICATION.md, DL prep section).
    try:
        with open(os.path.join(HERE,"dl","dl_url_mlp.pkl"),"rb") as f: _dl_url_model = pickle.load(f)
        with open(os.path.join(HERE,"dl","dl_email_mlp.pkl"),"rb") as f: _dl_email_model = pickle.load(f)
    except Exception as e:
        print(f"[ML] DL model load failed (DL check will be off): {e}")
    try:
        with open(os.path.join(HERE,"metrics.json")) as f: _metrics = json.load(f)
    except Exception:
        _metrics = {}
    return _url_model is not None

def get_metrics(): return _metrics
def model_loaded(): return _url_model is not None and _email_model is not None

def classify(score):
    if score > 65: return "Phishing"
    if score >= 35: return "Suspicious"
    return "Safe"

def severity_for(score):
    if score >= 85: return "Critical"
    if score >= 65: return "High"
    if score >= 35: return "Medium"
    return "Low"

def _dl_check(model, feats):
    """Named breakdown check from the Deep Learning MLP model.

    DISPLAY-ONLY: the returned probability is shown to the user but is never
    fed into the final score (decision documented in VERIFICATION.md).
    Returns (check_dict_or_None, probability_or_None)."""
    if model is None:
        return {"name": "Deep Learning model", "status": "off",
                "detail": "MLP neural network not loaded"}, None
    try:
        prob = float(model.predict_proba([feats])[0][1])
    except Exception:
        return {"name": "Deep Learning model", "status": "off",
                "detail": "MLP neural network unavailable for this input"}, None
    pct = round(prob * 100, 1)
    if prob >= 0.65: status = "fail"
    elif prob >= 0.35: status = "warn"
    else: status = "pass"
    return {"name": "Deep Learning model", "status": status,
            "detail": f"MLP neural network phishing probability {pct}% (informational — not counted in final score)"}, prob

def _ml_check(prob):
    pct = round(prob * 100, 1)
    if prob >= 0.65: status = "fail"
    elif prob >= 0.35: status = "warn"
    else: status = "pass"
    return {"name": "ML model", "status": status, "detail": f"Phishing probability {pct}%"}

def _rule_check(rule, count):
    if rule >= 50: status = "fail"
    elif rule >= 20: status = "warn"
    elif rule > 0: status = "warn"
    else: status = "pass"
    return {"name": "Heuristic rules", "status": status,
            "detail": f"Rule score {rule}/100 from {count} indicator(s)"}

def predict_url(url: str, enrich: dict = None):
    """Score a URL. `enrich` (from intel.enrich_url) may add a score bonus,
    extra indicators and extra named breakdown checks (redirect resolution,
    RDAP domain age, TLS certificate, threat intelligence)."""
    feats = extract_url_features(url)
    rule, indicators = url_rule_score(url, feats)
    prob = float(_url_model.predict_proba([feats])[0][1]) if _url_model else rule/100.0
    final = round(0.7*prob*100 + 0.3*rule, 1)
    # High-confidence rule override: strong rules (brand spoofing on a non-official /
    # reserved domain, raw IP, etc.) must not be diluted to Safe by the ML average.
    if rule >= 50:
        final = round(max(final, float(rule)), 1)
    checks = [_ml_check(prob), _rule_check(rule, len(indicators))]
    bonus = 0
    if enrich:
        bonus = int(enrich.get("bonus", 0))
        indicators = indicators + list(enrich.get("indicators", []))
        checks = checks + list(enrich.get("checks", []))
        if bonus:
            final = round(min(100.0, max(0.0, final + bonus)), 1)
    dl_check, dl_prob = _dl_check(_dl_url_model, feats)
    if dl_check: checks.append(dl_check)
    cls = classify(final)
    expl = f"ML probability {prob:.0%}, rule score {rule}/100. Combined risk {final}/100 -> {cls}."
    if enrich and bonus:
        expl += f" Live checks adjusted the score by {bonus:+d}."
    if enrich and enrich.get("resolved_url"):
        expl += f" Redirects resolved to: {enrich['resolved_url']}."
    if cls=="Safe" and not indicators: indicators = ["No strong phishing indicators found"]
    breakdown = {"ml_score": round(prob*100, 1), "rule_score": rule,
                 "live_bonus": bonus, "final_score": final, "checks": checks,
                 "dl_probability": (round(dl_prob, 4) if dl_prob is not None else None)}
    return {"risk_score":final,"classification":cls,"severity":severity_for(final),"ml_probability":round(prob,4),"indicators":indicators,"explanation":expl,"breakdown":breakdown}

def predict_email(sender, subject, body, headers=""):
    feats = extract_email_features(sender, subject, body, headers)
    rule, indicators = email_rule_score(sender, subject, body, feats)
    prob = float(_email_model.predict_proba([feats])[0][1]) if _email_model else rule/100.0
    final = round(0.7*prob*100 + 0.3*rule, 1)
    # Same high-confidence rule override as URLs (SPF/DMARC failure + credential
    # lure, spoofed sender + IP link, etc. must not be diluted to Safe).
    if rule >= 55:
        final = round(max(final, float(rule)), 1)
    dl_check, dl_prob = _dl_check(_dl_email_model, feats)
    email_checks = [_ml_check(prob), _rule_check(rule, len(indicators))]
    if dl_check: email_checks.append(dl_check)
    cls = classify(final)
    expl = f"ML probability {prob:.0%}, rule score {rule}/100. Combined risk {final}/100 -> {cls}."
    if cls=="Safe" and not indicators: indicators = ["No strong phishing indicators found"]
    breakdown = {"ml_score": round(prob*100, 1), "rule_score": rule,
                 "live_bonus": 0, "final_score": final,
                 "checks": email_checks,
                 "dl_probability": (round(dl_prob, 4) if dl_prob is not None else None)}
    return {"risk_score":final,"classification":cls,"severity":severity_for(final),"ml_probability":round(prob,4),"indicators":indicators,"explanation":expl,"breakdown":breakdown}
