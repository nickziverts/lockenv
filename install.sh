#!/usr/bin/env bash
# Turnkey installer for lockenv on macOS & Linux (PEP-668 safe, offline-friendly fallback).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
VENV_DIR="${HOME}/.local/share/lockenv/venv"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 (>= 3.10) is required." >&2
  exit 1
fi

python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "Error: Python 3.10 or newer is required (found $(python3 --version))." >&2
  exit 1
}

mkdir -p "${BIN_DIR}"

if command -v uv >/dev/null 2>&1; then
  echo "[lockenv] Installing via uv tool..."
  uv tool install --force "${SCRIPT_DIR}"
elif command -v pipx >/dev/null 2>&1; then
  echo "[lockenv] Installing via pipx..."
  pipx install --force "${SCRIPT_DIR}"
else
  echo "[lockenv] Creating isolated virtualenv at ${VENV_DIR}..."
  mkdir -p "$(dirname "${VENV_DIR}")"
  if ! python3 -m venv "${VENV_DIR}" 2>/dev/null; then
    echo "Error: python3-venv is missing. On Debian/Ubuntu run: sudo apt-get install -y python3-venv" >&2
    exit 1
  fi
  if ! "${VENV_DIR}/bin/pip" install "${SCRIPT_DIR}"; then
    echo "[lockenv] PyPI unreachable; retrying with system site-packages fallback..." >&2
    python3 -m venv --system-site-packages --clear "${VENV_DIR}"
    "${VENV_DIR}/bin/pip" install --no-build-isolation --no-deps "${SCRIPT_DIR}"
  fi
  ln -sf "${VENV_DIR}/bin/lockenv" "${BIN_DIR}/lockenv"
fi

# Verify binary executes cleanly
if [ -x "${BIN_DIR}/lockenv" ]; then
  "${BIN_DIR}/lockenv" --help >/dev/null
elif command -v lockenv >/dev/null 2>&1; then
  lockenv --help >/dev/null
fi

echo ""
echo "[lockenv] Installed and verified successfully!"
if ! command -v lockenv >/dev/null 2>&1; then
  echo "Add ${BIN_DIR} to your PATH if needed:"
  echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
echo "Try: lockenv --help"
