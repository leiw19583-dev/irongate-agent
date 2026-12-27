#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-8000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "${SCRIPT_DIR}/../backend" && pwd)"

cd "${BACKEND_DIR}"

if [ ! -x ".venv/bin/python" ]; then
  echo "[IronGate] Creating Python 3.11+ virtual environment..."
  python3 -m venv .venv
  echo "[IronGate] Installing dependencies..."
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi

echo "============================================================"
echo " IronGate Agent v1.0.0 starting on http://127.0.0.1:${PORT}"
echo " Web Control Plane : http://127.0.0.1:${PORT}/"
echo " Swagger API Docs  : http://127.0.0.1:${PORT}/docs"
echo "============================================================"

exec .venv/bin/python -m uvicorn app.main:app --reload --host 127.0.0.1 --port "${PORT}"
