"""Pydantic models for the OTP Auth web API."""

from typing import List, Optional

from pydantic import BaseModel


class Account(BaseModel):
    label: str = ""
    issuer: str = ""
    secret: str  # base32, no padding
    type: str = "totp"
    algorithm: str = "sha1"
    digits: int = 6
    counter: int = 0
    period: int = 30
    otpauth_uri: Optional[str] = None


class DecryptResponse(BaseModel):
    version: float
    count: int
    accounts: List[Account]


class EncryptRequest(BaseModel):
    password: str
    accounts: List[Account]
