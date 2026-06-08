"""
OTP Auth web tool — FastAPI backend.

Runs locally and serves both the API and the static PicoCSS frontend.
Secrets/passwords are processed in-memory only: nothing sensitive is written
to disk or logged.
"""

import io
import json
import sys
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles

# Make the sibling crypto/model modules importable regardless of CWD.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import otpauth_crypto as oc  # noqa: E402
from models import Account, DecryptResponse, EncryptRequest  # noqa: E402

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(title="OTP Auth Web Tool", version="1.0.0")

# Local-only tool: allow the browser origins you'd actually open it from.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8000", "http://127.0.0.1:8000",
        "http://localhost:5173", "http://127.0.0.1:5173",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _otpauthdb_response(blob: bytes, filename: str) -> StreamingResponse:
    return StreamingResponse(
        io.BytesIO(blob),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _parse_version(blob: bytes) -> float:
    try:
        return float(oc._unwrap_outer(blob).get("Version"))
    except Exception:
        return 0.0


@app.post("/api/decrypt", response_model=DecryptResponse)
async def decrypt(file: UploadFile = File(...), password: str = Form(...)):
    """Decrypt an uploaded .otpauthdb backup into a list of accounts."""
    blob = await file.read()
    try:
        version = _parse_version(blob)
        accounts = oc.decrypt_backup(blob, password)
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Could not decrypt — wrong password or unsupported/corrupt file.",
        ) from exc
    return DecryptResponse(
        version=version,
        count=len(accounts),
        accounts=[Account(**a.public_dict()) for a in accounts],
    )


@app.post("/api/encrypt")
async def encrypt(req: EncryptRequest):
    """Re-encrypt an edited account list into a Version 1.1 .otpauthdb backup."""
    try:
        accounts = [oc.account_from_public_dict(a.model_dump()) for a in req.accounts]
        oc.renumber(accounts)
        blob = oc.encrypt_backup_v11(accounts, req.password)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Encryption failed: {exc}") from exc
    return _otpauthdb_response(blob, "backup.otpauthdb")


@app.post("/api/add-google-auth")
async def add_google_auth(
    file: UploadFile = File(...),
    password: str = Form(...),
    google_auth_json: str = Form(...),
):
    """Decrypt a backup, append Google Authenticator entries, re-encrypt (v1.1)."""
    blob = await file.read()
    try:
        existing = oc.decrypt_backup(blob, password)
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Could not decrypt the backup — wrong password or unsupported file.",
        ) from exc

    try:
        entries = json.loads(google_auth_json)
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list):
            raise ValueError("Expected a JSON array of accounts.")
        added = [oc.account_from_google_auth(e) for e in entries]
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Google Auth JSON: {exc}") from exc

    merged = existing + added
    oc.renumber(merged)
    try:
        out = oc.encrypt_backup_v11(merged, password)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Encryption failed: {exc}") from exc
    return _otpauthdb_response(out, "backup.otpauthdb")


# Serve the static frontend at "/" (mounted last so /api/* wins).
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
