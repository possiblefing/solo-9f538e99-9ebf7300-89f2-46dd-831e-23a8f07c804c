#!/usr/bin/env bash
# Run the full self-test (manager unit scenarios + real Flask/UDP e2e).
# Uses /tmp/pcapvenv if present (local bootstrap venv), otherwise python3.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-/tmp/pcapvenv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi
echo "Using interpreter: $PY"
cd "$ROOT"
exec "$PY" tests/selftest.py "$@"
