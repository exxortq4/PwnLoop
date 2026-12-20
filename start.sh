#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

export PWNLOOP_PORT="${1:-${PWNLOOP_PORT:-5000}}"
export PWNLOOP_HOST="${PWNLOOP_HOST:-127.0.0.1}"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
  ./.venv/bin/pip install --quiet --upgrade pip
  ./.venv/bin/pip install --quiet -r requirements.txt
fi

exec ./.venv/bin/python app.py
