#!/usr/bin/env sh
set -eu
ATLAS_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$ATLAS_DIR"

if command -v uv >/dev/null 2>&1; then
  uv venv --python 3.13 "$ATLAS_DIR/.venv" 2>/dev/null || uv venv "$ATLAS_DIR/.venv"
  uv pip install --python "$ATLAS_DIR/.venv/bin/python" -e "$ATLAS_DIR"
else
  python3 -m venv "$ATLAS_DIR/.venv"
  "$ATLAS_DIR/.venv/bin/python" -m pip install --upgrade pip
  "$ATLAS_DIR/.venv/bin/python" -m pip install -e "$ATLAS_DIR"
fi

echo "Veil Atlas environment ready at $ATLAS_DIR/.venv"
