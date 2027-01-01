#!/usr/bin/env bash
# Usage: ./build.sh [--static]
#   --static  also run staticx

set -euo pipefail
cd "$(dirname "$0")"

NAME="amcache-evilhunter"
SCRIPT="$PWD/amcache-evilhunter.py"
REQ="requirements.txt"
VENV="build/venv"
STATIC=0
[ "${1:-}" = "--static" ] && STATIC=1

if [ ! -f "$REQ" ] || [ ! -f "$SCRIPT" ]; then
  echo "Error: run this script from the repository (missing $REQ or $NAME.py)." >&2
  exit 1
fi

# Install Python, venv and binutils (PyInstaller needs objdump) if missing
if ! python3 -c "import venv, ensurepip" 2>/dev/null || ! command -v objdump >/dev/null; then
  echo "[*] Installing build dependencies..."
  if command -v apt-get >/dev/null; then
    sudo apt-get update
    sudo apt-get install -y python3 python3-venv python3-pip binutils
  elif command -v dnf >/dev/null; then
    sudo dnf install -y python3 python3-pip binutils
  else
    echo "Error: install python3 (with venv and pip) and binutils, then run this script again." >&2
    exit 1
  fi
fi

echo "[*] Creating the build environment..."
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$REQ" pyinstaller

echo "[*] Building $NAME..."
"$VENV/bin/python" -m PyInstaller --clean --noconfirm --onefile \
  --name "$NAME" \
  --distpath dist --workpath build/work --specpath build \
  --hidden-import=Registry \
  --collect-all=requests \
  --collect-all=rich \
  "$SCRIPT"

if [ "$STATIC" = 1 ]; then
  echo "[*] Making the binary static with staticx..."
  "$VENV/bin/python" -m pip install staticx patchelf
  PATH="$PWD/$VENV/bin:$PATH" staticx "dist/$NAME" "dist/$NAME.static"
  mv "dist/$NAME.static" "dist/$NAME"
  chmod 755 "dist/$NAME"
fi

echo
echo "[*] Build complete: dist/$NAME"
