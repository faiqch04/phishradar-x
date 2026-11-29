from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from database import Base

def utcnow():
    return datetime.now(timezone.utc)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, default="")
    hashed_password = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    scans = relationship("Scan", back_populates="user", cascade="all, delete-orphan")

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    type = Column(String, index=True, nullable=False)  # email | url | qr
    input_data = Column(Text, default="")
    sender = Column(String, default="")
    url = Column(String, default="")
    subject = Column(String, default="")
    risk_score = Column(Float, default=0)
    classification = Column(String, index=True, default="Safe")  # Safe|Suspicious|Phishing
    severity = Column(String, index=True, default="Low")  # Low|Medium|High|Critical
    indicators = Column(JSON, default=list)
    breakdown = Column(JSON, default=dict)
    ml_probability = Column(Float, default=0)
    explanation = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    user = relationship("User", back_populates="scans")

    def to_dict(self):
        return {
            "id": self.id, "type": self.type, "input_data": self.input_data,
            "sender": self.sender, "url": self.url, "subject": self.subject,
            "risk_score": self.risk_score, "classification": self.classification,
            "severity": self.severity, "indicators": self.indicators or [],
            "breakdown": self.breakdown or {},
            "ml_probability": self.ml_probability, "explanation": self.explanation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "user_id": self.user_id,
        }

class ApiKey(Base):
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String, default="default")
    key_prefix = Column(String, default="")       # shown in UI, e.g. prx_Ab3d…
    key_hash = Column(String, unique=True, index=True, nullable=False)  # sha256 hex of the full key
    revoked = Column(Integer, default=0)
    created_at = Column(DateTime, default=utcnow)
    last_used_at = Column(DateTime, nullable=True)
    user = relationship("User")

    def to_dict(self):
        return {"id": self.id, "name": self.name, "key_prefix": self.key_prefix,
                "revoked": bool(self.revoked),
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None}
