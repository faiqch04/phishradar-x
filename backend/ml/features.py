import re, math
from urllib.parse import urlparse, unquote
from collections import Counter

_LEET = str.maketrans({"0":"o","1":"l","3":"e","4":"a","5":"s","7":"t","@":"a","$":"s"})
def _lev(a,b):
    if abs(len(a)-len(b))>1: return 9
    prev=list(range(len(b)+1))
    for i,ca in enumerate(a,1):
        cur=[i]+[0]*len(b)
        for j,cb in enumerate(b,1):
            cur[j]=min(prev[j]+1,cur[j-1]+1,prev[j-1]+(ca!=cb))
        prev=cur
    return prev[-1]

def typosquat_brand(host):
    """Brand whose name the registrable label imitates (edit distance 1 or
    leet-speak normalisation), or None. Exact brand labels are not typosquats."""
    label=_registrable(host).split(".")[0] if host else ""
    if not label or label in BRAND_OFFICIAL: return None
    norm=label.translate(_LEET)
    for brand in BRAND_OFFICIAL:
        if norm==brand or _lev(label,brand)==1:
            return brand
    return None

SUSPICIOUS_WORDS = ["login","verify","verification","secure","security","account","update","confirm","password","bank","paypal","signin","wallet","suspend","unlock","validate","alert","payment","billing","authenticate","authentication","credential","recover","recovery","signin","sign-in","support-alert"]
URGENCY_WORDS = ["urgent","immediately","now","expire","expires","suspended","verify now","act now","limited time","within 24 hours","final warning","attention required"]
MONEY_WORDS = ["money","prize","won","winner","lottery","refund","payment","transfer","bitcoin","crypto","gift card","cash","reward","claim"]
SPOOF_DOMAINS = ["paypal","apple","microsoft","amazon","google","chase","facebook","instagram","netflix"]
# Brand -> official registrable domains. A brand name in a host is only spoofing
# when the registrable domain is NOT one of these. ("bank" alone is a generic
# word, not a brand - it falsely flagged bankofamerica.com; microsoftonline.com
# is Microsoft's real login domain, not microsoft.com.)
BRAND_OFFICIAL = {
    "paypal": {"paypal.com"},
    "apple": {"apple.com","icloud.com"},
    "microsoft": {"microsoft.com","microsoftonline.com","office.com","live.com","outlook.com"},
    "amazon": {"amazon.com","amazon.co.uk","amazon.de","amazon.in","amazon.ca","amazon.com.au"},
    "google": {"google.com","gmail.com","youtube.com"},
    "facebook": {"facebook.com","fb.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com","jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com"},
}
SHORTENER_HOSTS = {"bit.ly","tinyurl.com","t.co","rb.gy","cutt.ly","shorturl.at","tiny.cc","is.gd","buff.ly","ow.ly","rebrand.ly","s.id","qr.ae"}

def _registrable(host):
    parts = (host or "").split(".")
    if len(parts) >= 3 and parts[-2] in ("co","com","org","net","ac","gov") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host or ""

def _brand_in_host(host):
    """Return (brand, is_official) for the first known brand found in host, else (None, False)."""
    for brand, officials in BRAND_OFFICIAL.items():
        if brand in (host or ""):
            return brand, _registrable(host) in officials
    return None, False

def brand_spoof_host(host):
    brand, official = _brand_in_host(host)
    return 1 if brand and not official else 0

def entropy(s):
    if not s: return 0.0
    c = Counter(s); n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def extract_url_features(url: str):
    u = (url or "").strip()
    low = u.lower()
    try:
        p = urlparse(u if "://" in u else "http://"+u)
        host = p.hostname or ""
        path = p.path or ""
        query = p.query or ""
    except Exception:
        host, path, query = "", "", ""
    is_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0
    digits = sum(c.isdigit() for c in u)
    return [
        len(u), host.count("."), 1 if low.startswith("https://") else 0, is_ip,
        1 if "@" in u else 0, sum(1 for w in SUSPICIOUS_WORDS if w in low),
        round(entropy(host),3), max(0, host.count(".")-1), len(path), len(query),
        u.count("-"), u.count("_"), u.count("/"), digits, (digits/len(u) if u else 0),
        brand_spoof_host(host),
        1 if re.search(r"(xyz|top|club|online|site|fun|click|loan|men|work|party|gq|tk|ml|cf|example|test|invalid|localhost|local|internal)$", host.split(".")[-1] if "." in host else "") else 0,
        1 if "%" in u else 0, 1 if "//" in path else 0, len(host),
    ]

URL_FEATURE_NAMES = ["length","dots","https","is_ip","has_at","suspicious_words","entropy","subdomains","path_len","query_len","hyphens","underscores","slashes","digits","digit_ratio","brand_spoof","suspicious_tld","has_percent","double_slash_path","host_len"]

def extract_email_features(sender="", subject="", body="", headers=""):
    text = f"{subject} {body}".lower()
    full = f"{sender} {subject} {body}"
    links = re.findall(r"https?://[^\s)]+", body or "")
    sender_domain = sender.split("@")[-1].lower().strip("> ") if "@" in (sender or "") else ""
    caps = sum(c.isupper() for c in full); letters = sum(c.isalpha() for c in full) or 1
    link_domains = []
    for l in links:
        try: link_domains.append(urlparse(l).hostname or "")
        except Exception: pass
    mismatch = 1 if link_domains and sender_domain and not any(sender_domain in d or d in sender_domain for d in link_domains) else 0
    ip_link = 1 if any(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", d or "") for d in link_domains) else 0
    return [
        sum(1 for w in URGENCY_WORDS if w in text), len(links), mismatch, caps/letters,
        (subject or "").count("!") + (body or "").count("!"),
        sum(1 for w in MONEY_WORDS if w in text),
        brand_spoof_host(sender_domain),
        1 if re.search(r"attach|attachment|\.exe|\.zip|invoice attached", text) else 0,
        len(subject or ""), len(body or ""), 1 if "dear customer" in text or "dear user" in text or "dear sir" in text else 0,
        1 if re.search(r"click here|verify your|confirm your|update your password|enter your password", text) else 0,
        sum(1 for w in SUSPICIOUS_WORDS if w in text), ip_link,
        1 if re.search(r"\$\s?\d|usd|£\s?\d", text) else 0,
        (subject or "").count("!"), 1 if (subject or "").isupper() and len(subject or "")>5 else 0,
        len(re.findall(r"\b[A-Z]{3,}\b", subject or "")), 1 if "spf=fail" in (headers or "").lower() or "dmarc=fail" in (headers or "").lower() else 0,
        1 if sender_domain.endswith((".xyz",".top",".club",".online",".tk",".ml")) else 0,
    ]

EMAIL_FEATURE_NAMES = ["urgency_words","link_count","domain_mismatch","caps_ratio","exclamations","money_words","spoof_sender","attachment_mention","subject_len","body_len","generic_greeting","cta_phishing_phrase","suspicious_words","ip_link","currency_amount","subject_exclamations","subject_all_caps","caps_words_subject","auth_fail_header","suspicious_sender_tld"]

def url_rule_score(url, feats):
    score=0; ind=[]
    names=dict(zip(URL_FEATURE_NAMES, feats))
    low=(url or "").lower()
    tld=low.split("?")[0].rstrip("/").split(".")[-1].split("/")[0] if "." in low else ""
    if names["is_ip"]: score+=30; ind.append("URL uses a raw IP address instead of a domain")
    if not names["https"]: score+=12; ind.append("URL does not use HTTPS")
    # '@' trick: parse the authority properly - urlparse's hostname is the REAL
    # host (after '@'); everything before '@' is decoration meant to fool the eye.
    try:
        _u = url if "://" in (url or "") else "http://"+(url or "")
        _p = urlparse(_u); _authority = _p.netloc or ""; _host = _p.hostname or ""
    except Exception:
        _authority, _host = "", ""
    if "@" in _authority:
        _userinfo = _authority.rsplit("@",1)[0]
        score+=40; ind.append(f"URL uses the '@' trick: it pretends to be '{_userinfo}' but the real host is '{_host}'")
        _b,_off = _brand_in_host(_userinfo)
        if _b and not _off or (_b and _userinfo not in ("",_host)):
            score+=20; ind.append(f"Brand '{_b}' appears before '@' to impersonate the official site")
    elif names["has_at"]: score+=10; ind.append("URL contains '@' which can hide the real destination")
    # Punycode (xn--) hides the real, look-alike domain name
    if any(lbl.startswith("xn--") for lbl in _host.split(".")):
        score+=35; ind.append("Punycode domain (xn--...) hides a look-alike internationalised domain name")
        if names["suspicious_words"]>=1: score+=15; ind.append("Punycode domain combined with login/verify keywords")
    # URL shorteners hide the destination entirely - cannot be verified from the link text
    if _host in SHORTENER_HOSTS:
        score+=20; ind.append("URL shortener hides the real destination (cannot be verified without opening it)")
        if names["suspicious_words"]>=1: score+=30; ind.append("Shortened link whose visible text contains login/verify keywords")
    if names["brand_spoof"]: score+=35; ind.append("Domain imitates a known brand but is NOT the official brand domain (spoofing)")
    if tld in ("example","test","invalid","localhost","local","internal"):
        score+=20; ind.append(f"Reserved/fake TLD '.{tld}' - not a real public website domain")
    elif names["suspicious_tld"]: score+=15; ind.append("Suspicious top-level domain often used in phishing")
    if names["suspicious_words"]>=2: score+=12; ind.append(f"Contains {int(names['suspicious_words'])} suspicious keywords (login/verify/security/payment...)")
    if names["brand_spoof"] and names["suspicious_words"]>=1: score+=20; ind.append("Brand name combined with login/security/payment words on a non-official domain - classic phishing pattern")
    if names["brand_spoof"] and names["hyphens"]>=2: score+=10; ind.append("Fake brand domain built with many hyphens (e.g. brand-security-alert)")
    # Typosquatting: label is 1 edit (or a leet swap) away from a real brand
    _tsq = typosquat_brand(_host)
    if _tsq: score+=40; ind.append(f"Domain '{_host}' is a typosquat of '{_tsq}' (look-alike spelling)")
    # Sensitive words packed into the HOST itself (not the path, where news /
    # help articles legitimately contain them) on a non-official domain
    _host_words = sum(1 for w in SUSPICIOUS_WORDS if w in _host)
    _brand,_official = _brand_in_host(_host)
    if _host_words>=3 and not _official: score+=45; ind.append(f"Host itself packs {_host_words} credential keywords (secure/verify/account...) - credential-harvest pattern")
    elif _host_words==2 and not _official and not _brand: score+=18; ind.append("Host contains 2 credential keywords on an unknown domain")
    # Percent-encoding used to obfuscate the host / sensitive words
    if "%" in _host: score+=30; ind.append("Percent-encoding inside the domain name hides its true spelling")
    elif "%" in (url or "") and sum(1 for w in SUSPICIOUS_WORDS if w in unquote(url or "").lower())>=3 and names["suspicious_words"]<3:
        score+=20; ind.append("Percent-encoded text decodes to credential keywords")
    # Raw IP hosting a login/brand page is high-confidence phishing
    if names["is_ip"] and names["suspicious_words"]>=2: score+=15; ind.append("Raw IP address hosting a login/brand page")
    if names["length"]>75: score+=10; ind.append("Unusually long URL")
    if names["subdomains"]>=3: score+=10; ind.append("Many subdomains used to disguise destination")
    if names["entropy"]>4.0: score+=8; ind.append("High-entropy domain looks randomly generated")
    if names["hyphens"]>=3: score+=8; ind.append("Many hyphens in URL, common in fake brand domains")
    return min(100,score), ind

def email_rule_score(sender, subject, body, feats):
    score=0; ind=[]
    n=dict(zip(EMAIL_FEATURE_NAMES, feats))
    if n["urgency_words"]>=1: score+=min(20, 8*n["urgency_words"]); ind.append(f"Urgency pressure language detected ({int(n['urgency_words'])} phrases)")
    if n["domain_mismatch"]: score+=20; ind.append("Link domain does not match sender domain")
    if n["spoof_sender"]: score+=25; ind.append("Sender domain imitates a trusted brand")
    if n["ip_link"]: score+=20; ind.append("Email link points to a raw IP address")
    if n["money_words"]>=1: score+=min(15,5*n["money_words"]); ind.append("Money / prize / refund lure language detected")
    if n["cta_phishing_phrase"]: score+=15; ind.append("Asks victim to click / verify / enter password")
    if n["generic_greeting"]: score+=8; ind.append("Generic greeting ('Dear Customer') instead of your name")
    if n["caps_ratio"]>0.25: score+=10; ind.append("Excessive capital letters (shouting / pressure)")
    if n["exclamations"]>=3: score+=8; ind.append("Excessive exclamation marks")
    if n["suspicious_sender_tld"]: score+=12; ind.append("Sender uses a suspicious TLD")
    if n["auth_fail_header"]: score+=20; ind.append("SPF/DMARC authentication failure in headers")
    if n["attachment_mention"]: score+=6; ind.append("Attachment lure mentioned")
    return min(100,score), ind
