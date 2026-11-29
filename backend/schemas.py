from pydantic import BaseModel, field_validator
from typing import Optional

def _check_email(v: str):
    if "@" not in v or "." not in v.split("@")[-1]:
        raise ValueError("value is not a valid email address")
    return v.strip().lower()

class RegisterIn(BaseModel):
    email: str
    password: str
    full_name: str = ""
    @field_validator("email")
    @classmethod
    def validate_email(cls, v): return _check_email(v)

class LoginIn(BaseModel):
    email: str
    password: str
    @field_validator("email")
    @classmethod
    def validate_email(cls, v): return _check_email(v)

class EmailScanIn(BaseModel):
    sender: str = ""
    subject: str = ""
    body: str = ""
    headers: Optional[str] = ""

class UrlScanIn(BaseModel):
    url: str

class BulkScanIn(BaseModel):
    urls: list[str] = []
    text: str = ""   # newline- or comma-separated list (e.g. pasted CSV column)

class ApiKeyIn(BaseModel):
    name: str = "default"
