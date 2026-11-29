import os, hashlib, secrets
from datetime import datetime, timedelta, timezone
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
from passlib.context import CryptContext
from sqlalchemy.orm import Session
from database import get_db
import models

SECRET_KEY = os.getenv("SECRET_KEY", "phishradar-x-dev-secret-change-in-production")
ALGORITHM = "HS256"
EXPIRE = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer = HTTPBearer(auto_error=False)

def hash_password(p): return pwd_context.hash(p)
def verify_password(p, h): return pwd_context.verify(p, h)

def create_token(user_id: int, email: str):
    exp = datetime.now(timezone.utc) + timedelta(minutes=EXPIRE)
    return jwt.encode({"sub": str(user_id), "email": email, "exp": exp}, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        return None

def generate_api_key():
    """Returns (full_key, prefix, sha256_hash). The full key is shown ONCE."""
    full = "prx_" + secrets.token_urlsafe(32)
    return full, full[:12] + "…", hashlib.sha256(full.encode()).hexdigest()

def hash_api_key(full: str):
    return hashlib.sha256((full or "").encode()).hexdigest()

def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer),
                    x_api_key: str = Header(default=None),
                    db: Session = Depends(get_db)):
    # API-key auth (for scripts / the browser extension): X-API-Key header.
    if x_api_key:
        rec = db.query(models.ApiKey).filter(models.ApiKey.key_hash == hash_api_key(x_api_key),
                                             models.ApiKey.revoked == 0).first()
        if not rec:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        user = db.query(models.User).filter(models.User.id == rec.user_id).first()
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        rec.last_used_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.commit()
        return user
    if not creds:
        raise HTTPException(status_code=401, detail="Not authenticated")
    payload = decode_token(creds.credentials)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = db.query(models.User).filter(models.User.id == int(payload.get("sub", 0))).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user
