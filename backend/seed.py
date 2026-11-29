"""Seed demo user demo@phishradar.local / Demo@1234 with sample scans."""
import asyncio
from database import SessionLocal, engine
import models
models.Base.metadata.create_all(bind=engine)
from auth import hash_password
from ml import predictor
predictor.load_models()

def main():
    db = SessionLocal()
    u = db.query(models.User).filter(models.User.email=="demo@phishradar.local").first()
    if not u:
        u = models.User(email="demo@phishradar.local", full_name="Demo Analyst", hashed_password=hash_password("Demo@1234"))
        db.add(u); db.commit(); db.refresh(u)
        print("Created demo user", u.id)
    if db.query(models.Scan).filter(models.Scan.user_id==u.id).count()==0:
        samples_url = ["https://google.com","http://paypa1-secure-login.xyz/verify?account=update","https://github.com/about"]
        for url in samples_url:
            r = predictor.predict_url(url)
            db.add(models.Scan(type="url", user_id=u.id, url=url, input_data=url, **r))
        r = predictor.predict_email("paypal-secure@evil.xyz","URGENT Verify your account NOW!!!","Dear Customer, verify NOW immediately. Click here http://192.168.1.1/paypal/login enter your password to claim money refund $500.")
        db.add(models.Scan(type="email", user_id=u.id, sender="paypal-secure@evil.xyz", subject="URGENT Verify your account NOW!!!", input_data="sample phishing email", **r))
        r = predictor.predict_email("team@github.com","Your weekly digest","Hi, here is your weekly summary. Visit https://github.com/notifications")
        db.add(models.Scan(type="email", user_id=u.id, sender="team@github.com", subject="Your weekly digest", input_data="sample safe email", **r))
        db.commit()
        print("Seeded sample scans")
    else:
        print("Demo user already has scans, skipping seed scans")
    db.close()

if __name__ == "__main__":
    main()
