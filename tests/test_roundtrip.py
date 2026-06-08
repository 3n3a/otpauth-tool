"""
Correctness gate: decrypt the real OTP Auth sample backups, prove the
encrypt direction round-trips, and check the Google Authenticator mapping.

The sample fixtures (password ``abc123``) come from CooperRS/decrypt-otpauth-files.
"""

import base64
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
import otpauth_crypto as oc  # noqa: E402

SAMPLES = ROOT / "samples"
PASSWORD = "abc123"


def _core(accounts):
    """Comparable view of the fields that must survive a round-trip."""
    return [
        (a.secret, a.label, a.issuer, a.type, a.algorithm, a.digits, a.period)
        for a in accounts
    ]


@pytest.mark.parametrize("fixture,version", [
    ("backup-1.0.otpauthdb", 1.0),
    ("backup-1.1.otpauthdb", 1.1),
])
def test_decrypt_real_samples(fixture, version):
    blob = (SAMPLES / fixture).read_bytes()
    assert oc._unwrap_outer(blob)["Version"] == version
    accounts = oc.decrypt_backup(blob, PASSWORD)
    assert len(accounts) == 6
    facebook = next(a for a in accounts if a.issuer == "Facebook")
    assert facebook.label == "max@facebook.com"
    assert facebook.type is oc.Type.TOTP
    nas = next(a for a in accounts if a.issuer == "Heim-NAS")
    assert nas.type is oc.Type.HOTP


@pytest.mark.parametrize("fixture", ["backup-1.0.otpauthdb", "backup-1.1.otpauthdb"])
def test_reencrypt_roundtrip(fixture):
    blob = (SAMPLES / fixture).read_bytes()
    original = oc.decrypt_backup(blob, PASSWORD)
    reencrypted = oc.encrypt_backup_v11(oc.renumber(original), PASSWORD)
    # Re-encrypted output is always Version 1.1 (RNCryptor).
    assert oc._unwrap_outer(reencrypted)["Version"] == 1.1
    restored = oc.decrypt_backup(reencrypted, PASSWORD)
    assert _core(restored) == _core(original)


def test_wrong_password_fails():
    blob = (SAMPLES / "backup-1.1.otpauthdb").read_bytes()
    with pytest.raises(Exception):
        oc.decrypt_backup(blob, "wrong-password")


def test_google_auth_mapping():
    entry = {
        "secret": "ignored-base64",
        "name": "Test",
        "issuer": "Example",
        "algorithm": "SHA1",
        "digits": "SIX",
        "type": "TOTP",
        "counter": 0,
        "totpSecret": "JBSWY3DPEHPK3PXP",
    }
    acct = oc.account_from_google_auth(entry)
    assert acct.label == "Test"
    assert acct.issuer == "Example"
    assert acct.type is oc.Type.TOTP
    assert acct.algorithm is oc.Algorithm.SHA1
    assert acct.digits == 6
    assert acct.period == 30
    # totpSecret is the base32 secret -> re-encoding reproduces it.
    assert base64.b32encode(acct.secret).decode().rstrip("=") == "JBSWY3DPEHPK3PXP"
    assert acct.otp_uri().startswith("otpauth://totp/Example%3ATest?")


def test_google_auth_added_to_backup_decrypts_back():
    blob = (SAMPLES / "backup-1.1.otpauthdb").read_bytes()
    existing = oc.decrypt_backup(blob, PASSWORD)
    added = oc.account_from_google_auth(
        {"name": "New", "issuer": "Acme", "totpSecret": "GEZDGNBVGY3TQOJQ",
         "algorithm": "SHA256", "digits": "EIGHT", "type": "TOTP"})
    merged = oc.renumber(existing + [added])
    out = oc.encrypt_backup_v11(merged, PASSWORD)
    restored = oc.decrypt_backup(out, PASSWORD)
    assert len(restored) == len(existing) + 1
    new = next(a for a in restored if a.issuer == "Acme")
    assert new.label == "New"
    assert new.algorithm is oc.Algorithm.SHA256
    assert new.digits == 8
