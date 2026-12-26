#!/usr/bin/env bash
# WAI Android (Termux) Installer & Runner
# Usage inside Termux on Android:
#   curl -fsSL https://raw.githubusercontent.com/hosseinshirani/WAI/main/mobile/android-termux.sh | bash
set -euo pipefail

echo "[WAI] Preparing Python runtime in Termux..."
if command -v pkg >/dev/null 2>&1; then
  pkg update -y >/dev/null 2>&1 || true
  pkg install -y python curl >/dev/null 2>&1 || true
fi

INSTALL_DIR="${HOME}/wai"
mkdir -p "$INSTALL_DIR"
cd "$INSTALL_DIR"

echo "[WAI] Downloading zero-dependency standalone agent..."
curl -fsSL "https://raw.githubusercontent.com/hosseinshirani/WAI/main/src/wai/standalone_agent.py" -o "$INSTALL_DIR/wai_agent.py"
chmod +x "$INSTALL_DIR/wai_agent.py"

echo ""
echo "[WAI] Installed to $INSTALL_DIR/wai_agent.py"
echo "Run against your WAI server:"
echo "  python ~/wai/wai_agent.py --server https://<your-wai-server>"
echo ""
echo "Or install full local WAI web app on Android (Termux):"
echo "  git clone https://github.com/hosseinshirani/WAI.git ~/WAI && cd ~/WAI && pip install -r requirements.txt && python main.py --no-browser"
echo "  Then open http://127.0.0.1:8787 in Chrome and tap 'Add to Home Screen'."

