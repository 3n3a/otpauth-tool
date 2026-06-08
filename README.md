# OTP Auth Web Tool

A small **local** web app to work with [OTP Auth](https://cooperrs.de/otpauth.html)
(iOS) encrypted backups (`.otpauthdb`). It has two tools:

1. **Decrypt / Encrypt database** — decrypt a backup to view/edit its accounts as
   JSON (with QR codes), then re-encrypt an edited list back to `.otpauthdb`.
2. **Add Google Authenticator codes** — upload a backup, paste the JSON array
   exported from a Google Authenticator migration QR, and download the merged,
   re-encrypted backup.

The crypto (`NSKeyedArchiver`, RNCryptor, AES-CBC) is handled server-side by
proven Python libraries; the frontend is plain HTML + [Pico CSS](https://picocss.com/)
(no custom CSS). It is meant to run **on your own machine** — passwords and OTP
secrets are processed in memory and are never written to disk or logged.

## Quick start

```bash
uv python install 3.12                       # uv's own self-contained Python
uv venv --python 3.12                         # first time only
uv pip install -r backend/requirements.txt
./run.sh                                       # API + frontend on http://127.0.0.1:8000
```

Then open <http://127.0.0.1:8000>.

> **macOS / Homebrew note:** don't use Homebrew's `python@3.14` directly — its
> `pyexpat` is currently linked against the wrong `libexpat`, which breaks both
> `pip` and `plistlib` (`Symbol not found: _XML_SetAllocTrackerActivationThreshold`).
> Letting `uv` manage the interpreter (commands above) avoids it entirely. To
> instead repair Homebrew: `brew update && brew upgrade expat python@3.14`
> (or `brew reinstall python@3.14`).

## How it works

- **Backup decrypt:** AES-256-CBC outer unwrap (`key = sha256("Authenticator")`,
  zero IV) → version dict. **v1.0** uses an inner AES-CBC layer
  (`iv = sha1(IV)[:16]`, `key = sha256(salt + "-" + password)`); **v1.1** uses
  RNCryptor. The inner `NSKeyedArchive` yields `Folders → accounts`.
- **Backup encrypt** (always written as **v1.1 / RNCryptor**): build the folder
  graph → `NSKeyedArchive` → RNCryptor encrypt → wrap dict → `NSKeyedArchive` →
  AES-CBC. Accounts get sequential `ID`/`widgetIndex` so OTP Auth re-imports them.
- **Google Authenticator mapping:** entries come from a CyberChef recipe that
  decodes the `otpauth-migration://` QR. The **`totpSecret`** field is base32 and
  becomes the raw secret; enum names map directly (`SHA1/256/512/MD5`,
  `TOTP/HOTP`, `SIX→6 / SEVEN→7 / EIGHT→8`); `period` defaults to 30.

## API

| Endpoint | Body | Returns |
| --- | --- | --- |
| `POST /api/decrypt` | multipart `file` + `password` | `{version, count, accounts[]}` |
| `POST /api/encrypt` | JSON `{password, accounts[]}` | `.otpauthdb` download |
| `POST /api/add-google-auth` | multipart `file` + `password` + `google_auth_json` | `.otpauthdb` download |

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

The suite decrypts the real `samples/backup-1.0.otpauthdb` and
`backup-1.1.otpauthdb` fixtures (password `abc123`), proves the encrypt direction
round-trips, and checks the Google Authenticator mapping.

## Layout

```
backend/   otpauth_crypto.py (core), app.py (FastAPI), models.py, requirements.txt
frontend/  index.html, app.js   (Pico CSS via CDN, vanilla JS)
samples/   backup-1.0.otpauthdb, backup-1.1.otpauthdb (test fixtures)
tests/     test_roundtrip.py
run.sh
```

## Credits

Ports the decrypt logic from
[CooperRS/decrypt-otpauth-files](https://github.com/CooperRS/decrypt-otpauth-files)
and the encrypt/re-archive logic from
[Vascomax/andotp-otpauth-converter](https://github.com/Vascomax/andotp-otpauth-converter).
Use only with your own data.
