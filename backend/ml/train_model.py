"""Generate programmatic training data and train real scikit-learn models."""
import os, random, json, pickle
random.seed(42)
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml.features import extract_url_features, extract_email_features
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

HERE = os.path.dirname(os.path.abspath(__file__))

LEGIT_DOMAINS = ["google.com","amazon.com","microsoft.com","apple.com","github.com","stackoverflow.com","wikipedia.org","bbc.com","nytimes.com","youtube.com","linkedin.com","openai.com","mozilla.org","cloudflare.com","adobe.com","salesforce.com","shopify.com","wordpress.org","dropbox.com","zoom.us","paypal.com","facebook.com","instagram.com","chase.com","bankofamerica.com","netflix.com","microsoftonline.com","superior.edu.pk"]
# NOTE (deep re-check 2026-11-28): legit paths MUST include official login/signin
# pages and ordinary content pages whose path contains security/payment words -
# without them the model learned "login/signin/security in URL = phishing" and
# flagged paypal.com/signin, accounts.google.com, even BBC news articles.
LEGIT_PATHS = ["","/","/about","/products","/docs/guide","/blog/post-1","/help","/pricing","/search?q=hello","/watch?v=abc123","/en/article","/company/careers","/signin","/login","/accounts/login/","/v3/signin/identifier","/login/sign-in/signOnV2Screen","/gp/css/order-history","/news/articles/security-alert","/news/business/payment-security-update","/section/technology","/personal/banking/login","/password_reset","/wiki/Phishing","/shop/account","/services","/student/login"]
LEGIT_URLS_EXACT = [
    "https://www.paypal.com/signin","https://accounts.google.com/v3/signin/identifier",
    "https://login.microsoftonline.com","https://www.facebook.com/login",
    "https://secure.bankofamerica.com/login/sign-in/signOnV2Screen","https://github.com/login",
    "https://www.instagram.com/accounts/login/","https://www.chase.com/personal/banking/login",
    "https://www.netflix.com/login","https://www.amazon.com/gp/css/order-history",
    "https://bbc.com/news/articles/security-alert","https://www.bbc.com/news/business/payment-security-update",
    "https://en.wikipedia.org/wiki/Phishing","https://superior.edu.pk/login","https://portal.superior.edu.pk/student/login",
    "https://account.microsoft.com/services","https://www.apple.com/shop/account",
]
PHISH_TLDS = ["xyz","top","club","online","site","tk","ml","cf","gq","fun","click"]
BRANDS = ["paypal","apple","microsoft","amazon","google","chase","facebook","netflix","instagram"]

def legit_url():
    d = random.choice(LEGIT_DOMAINS)
    return f"https://{random.choice(['www.',''] )}{d}{random.choice(LEGIT_PATHS)}"

def phish_url():
    b = random.choice(BRANDS); tld = random.choice(PHISH_TLDS)
    style = random.randint(0,5)
    if style==0: return f"http://{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}/{b}/login?verify=account"
    if style==1: return f"http://{b}-secure-login.{tld}/verify?account=update&password=confirm"
    if style==2: return f"http://{b.replace('a','@',1) if 'a' in b else b+'1'}.{tld}/signin/secure/update"
    if style==3: return f"http://secure-{b}-verify-account-update.{tld}/login/" + "x"*random.randint(10,40)
    if style==5: return random.choice([
        f"http://{b}-security-alert.example/confirm",
        f"http://{b}-payment-verification.example/signin",
        f"http://{b}-account-verification.example/login",
        f"http://{b}-security-alert.test/confirm",
        f"https://{b}-secure-login.com/verify?account=update",          # HTTPS must not save a spoof domain
        f"https://{b}.com@evil-login.xyz/login",                        # '@' userinfo trick - real host after @
        f"https://www.{b}.com@secure-verify.top/confirm",
        f"http://xn--{b}1-secure.com/login/verify",                     # punycode look-alike
        f"http://xn--{b}-secure-9sd.xyz/verify?password=confirm",
    ])
    return f"http://login.{b}.evil-{random.choice(['host','verify'])}.{tld}/confirm/password?user=@victim"

LEGIT_EMAILS = [
    ("team@github.com","Your weekly digest","Hi Faiq, here is your weekly summary of repository activity. You can review it in your dashboard at https://github.com/notifications . Thanks, GitHub Team"),
    ("newsletter@bbc.com","BBC News briefing","Good morning. Here are today's top stories from our editors, with links to full articles on bbc.com."),
    ("receipts@amazon.com","Your order has shipped","Hello, your order #123 has shipped and will arrive on Thursday. Track it at https://amazon.com/orders ."),
    ("hr@superior.edu.pk","Class schedule update","Dear students, please note the class schedule for next week is attached to the portal. Regards, HR Office"),
    ("support@microsoft.com","Your Microsoft 365 invoice","Hello, your monthly invoice is ready in the admin center at https://microsoft.com . Thank you."),
    ("noreply@linkedin.com","You have new connections","Hi, you have 3 new connection requests waiting. Visit https://linkedin.com to view them."),
]
PHISH_EMAILS = [
    ("paypal-secure@evil.xyz","URGENT Verify your account NOW!!!","Dear Customer, your account has been SUSPENDED! Verify NOW immediately within 24 hours or lose your money. Click here http://192.168.1.1/paypal/login and enter your password to claim your refund payment of $500."),
    ("security@apple-verify.top","ATTENTION REQUIRED: Account expires!!!","Dear User, act now! Your account will expire. Click here to verify your password and confirm your payment details immediately http://apple-secure-login.xyz/verify"),
    ("winner@lottery-club.online","YOU WON $10000 PRIZE!!! CLAIM NOW","Congratulations winner! You won the lottery prize money. Transfer fee required. Click here immediately to claim your cash reward http://10.0.0.5/claim"),
    ("support@chase-secure.tk","Final Warning: Unlock your bank account","URGENT! Your bank account is suspended. Update your password NOW and verify your account at http://chase-secure-login.tk/unlock or your money will be lost."),
    ("admin@microsoft-verify.ml","Password expires today!!!","Dear Customer, your password expires today. Click here to update your password immediately http://172.16.0.9/microsoft/login and avoid suspension."),
    ("refund@amazon-prize.site","Refund payment waiting!!!","You have a refund payment of $299 waiting. Claim your money now, limited time! Verify your account http://amazon-refund.site/claim"),
]

def main():
    # URL data (raw rows are kept so the exact training dataset can be
    # exported to <project-root>/dataset/ for the semester-project repo)
    X_url, y_url, raw_url = [], [], []
    for _ in range(600):
        u = legit_url(); X_url.append(extract_url_features(u)); y_url.append(0); raw_url.append((u, 0))
        u = phish_url(); X_url.append(extract_url_features(u)); y_url.append(1); raw_url.append((u, 1))
    # variations for robustness
    for _ in range(200):
        u = legit_url().replace("https://","http://"); X_url.append(extract_url_features(u)); y_url.append(0); raw_url.append((u, 0))
    # exact official login/content pages, repeated so the model learns them
    for _ in range(12):
        for u in LEGIT_URLS_EXACT:
            X_url.append(extract_url_features(u)); y_url.append(0); raw_url.append((u, 0))
    # REAL phishing URLs (OpenPhish feed, fetched by ml/fetch_real_data.py).
    # Present only when that script has been run; metrics record the count.
    real_phish_count = 0
    real_file = os.path.join(HERE, "real_phish_urls.txt")
    if os.path.exists(real_file):
        with open(real_file) as f:
            for line in f:
                u = line.strip()
                if u.startswith("http"):
                    X_url.append(extract_url_features(u)); y_url.append(1); raw_url.append((u, 1))
                    real_phish_count += 1
    Xtr,Xte,ytr,yte = train_test_split(X_url,y_url,test_size=0.2,random_state=42)
    url_model = GradientBoostingClassifier(random_state=42).fit(Xtr,ytr)
    pred = url_model.predict(Xte)
    url_metrics = {"accuracy":round(float(accuracy_score(yte,pred)),4),"f1":round(float(f1_score(yte,pred)),4),"precision":round(float(precision_score(yte,pred)),4),"recall":round(float(recall_score(yte,pred)),4),"train_samples":len(Xtr),"test_samples":len(Xte)}
    # Email data: augment templates with random variation
    X_em, y_em, raw_em = [], [], []
    for _ in range(500):
        s,sub,b = random.choice(LEGIT_EMAILS)
        b2 = b + random.choice([""," Best regards."," Thank you for reading."," See you soon."])
        X_em.append(extract_email_features(s,sub,b2)); y_em.append(0); raw_em.append((s, sub, b2, 0))
        s,sub,b = random.choice(PHISH_EMAILS)
        b2 = b + random.choice([""," Act immediately!!!"," Do not ignore this final warning!"," $$$"])
        X_em.append(extract_email_features(s,sub,b2)); y_em.append(1); raw_em.append((s, sub, b2, 1))
    Xtr,Xte,ytr,yte = train_test_split(X_em,y_em,test_size=0.2,random_state=42)
    email_model = GradientBoostingClassifier(random_state=42).fit(Xtr,ytr)
    pred = email_model.predict(Xte)
    email_metrics = {"accuracy":round(float(accuracy_score(yte,pred)),4),"f1":round(float(f1_score(yte,pred)),4),"precision":round(float(precision_score(yte,pred)),4),"recall":round(float(recall_score(yte,pred)),4),"train_samples":len(Xtr),"test_samples":len(Xte)}
    with open(os.path.join(HERE,"url_model.pkl"),"wb") as f: pickle.dump(url_model,f)
    with open(os.path.join(HERE,"email_model.pkl"),"wb") as f: pickle.dump(email_model,f)
    metrics = {"url_model":url_metrics,"email_model":email_metrics,"algorithm":"GradientBoostingClassifier","final_score":"70% ML + 30% rules","thresholds":{"Safe":"<35","Suspicious":"35-65","Phishing":">65"},
               "dataset": ("programmatic (generated brand-spoof / legitimate patterns + exact official pages)"
                           + (f" + {real_phish_count} real phishing URLs from the OpenPhish community feed (ml/fetch_real_data.py)" if real_phish_count else ""))}
    with open(os.path.join(HERE,"metrics.json"),"w") as f: json.dump(metrics,f,indent=2)
    # Export the exact raw training rows for the public project repository
    import csv as _csv
    ds_dir = os.path.join(HERE, "..", "..", "dataset")
    os.makedirs(ds_dir, exist_ok=True)
    with open(os.path.join(ds_dir, "url_dataset.csv"), "w", newline="", encoding="utf-8") as f:
        w = _csv.writer(f); w.writerow(["url", "label"])
        for u, lab in raw_url: w.writerow([u, lab])
    with open(os.path.join(ds_dir, "email_dataset.csv"), "w", newline="", encoding="utf-8") as f:
        w = _csv.writer(f); w.writerow(["sender", "subject", "body", "label"])
        for s, sub, b, lab in raw_em: w.writerow([s, sub, b, lab])
    print(f"[dataset] wrote {len(raw_url)} URL rows and {len(raw_em)} email rows to {os.path.abspath(ds_dir)}")
    print(json.dumps(metrics,indent=2))

if __name__ == "__main__":
    main()
