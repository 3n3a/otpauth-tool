#!/usr/bin/env bash
# Launch the OTP Auth web tool locally (API + frontend on http://127.0.0.1:8000).
# Uses `uv run` so it works against the uv-managed interpreter regardless of any
# broken system/Homebrew Python on PATH.
set -euo pipefail
cd "$(dirname "$0")"
exec uv run uvicorn backend.app:app --host 127.0.0.1 --port 8000 "$@"
