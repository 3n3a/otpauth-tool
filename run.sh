#!/usr/bin/env bash
# Launch the OTP Auth web tool locally (API + frontend on http://127.0.0.1:8000).
set -euo pipefail
cd "$(dirname "$0")"
exec .venv/bin/uvicorn backend.app:app --host 127.0.0.1 --port 8000 "$@"
