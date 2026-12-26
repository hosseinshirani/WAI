#!/usr/bin/env bash
# Build single-file native executables for Linux or macOS (App + CLI Agent).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

OS_RAW="$(uname -s)"
ARCH="$(uname -m)"
case "$OS_RAW" in
  Linux)  OS_TAG="Linux" ;;
  Darwin) OS_TAG="macOS" ;;
  *)      OS_TAG="$OS_RAW" ;;
esac

if [ "${USE_ACTIVE_ENV:-0}" = "1" ]; then
  PYINSTALLER_BIN="pyinstaller"
else
  VENV_DIR="${VENV_DIR:-$ROOT/.venv}"
  if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3 -m venv "$VENV_DIR"
  fi
  "$VENV_DIR/bin/pip" install -q -r requirements.txt pyinstaller
  PYINSTALLER_BIN="$VENV_DIR/bin/pyinstaller"
fi

APP_NAME="WAI-${OS_TAG}-${ARCH}"
AGENT_NAME="WAI-Agent-${OS_TAG}-${ARCH}"

echo "[1/2] Building ${APP_NAME}..."
"$PYINSTALLER_BIN" --noconfirm --clean --onefile \
  --name "$APP_NAME" \
  --paths "src" \
  --add-data "web:web" \
  --add-data "src/wai/standalone_agent.py:src/wai" \
  --hidden-import uvicorn.logging \
  --hidden-import uvicorn.loops \
  --hidden-import uvicorn.loops.auto \
  --hidden-import uvicorn.protocols \
  --hidden-import uvicorn.protocols.http \
  --hidden-import uvicorn.protocols.http.auto \
  --hidden-import uvicorn.protocols.http.h11_impl \
  --hidden-import uvicorn.protocols.http.httptools_impl \
  --hidden-import uvicorn.protocols.websockets \
  --hidden-import uvicorn.protocols.websockets.auto \
  --hidden-import uvicorn.lifespan \
  --hidden-import uvicorn.lifespan.on \
  --hidden-import uvicorn.lifespan.off \
  --hidden-import anyio._backends._asyncio \
  --collect-data certifi \
  main.py

echo "[2/2] Building ${AGENT_NAME}..."
"$PYINSTALLER_BIN" --noconfirm --clean --onefile \
  --name "$AGENT_NAME" \
  --paths "src" \
  --collect-data certifi \
  --hidden-import anyio._backends._asyncio \
  agent.py

rm -f "${APP_NAME}.spec" "${AGENT_NAME}.spec"

echo "Built executables in $ROOT/dist/:"
ls -lh "$ROOT/dist/${APP_NAME}" "$ROOT/dist/${AGENT_NAME}"

