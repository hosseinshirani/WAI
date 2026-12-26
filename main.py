from __future__ import annotations

import argparse
from pathlib import Path
import sys
import threading
import time
import webbrowser

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import uvicorn  # noqa: E402
from wai import __version__  # noqa: E402
from wai.config import WAIConfig  # noqa: E402
from wai.server import create_app  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description="WAI ('Where Am I?') — High-Accuracy VPN & IP Verification Server")
    p.add_argument("--mode", choices=["local", "server"], default=None, help="local (127.0.0.1 + Windows OS checks) or server (0.0.0.0 central service)")
    p.add_argument("--host", type=str, default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open browser in local mode")
    args = p.parse_args()

    cfg = WAIConfig.from_env()
    if args.mode:
        cfg.mode = args.mode
        if args.host is None:
            cfg.host = "127.0.0.1" if cfg.mode == "local" else "0.0.0.0"
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port

    url = f"http://127.0.0.1:{cfg.port}" if cfg.host in ("127.0.0.1", "0.0.0.0") else f"http://{cfg.host}:{cfg.port}"
    print(f"Starting WAI v{__version__} | mode={cfg.mode.upper()} | listening on {cfg.host}:{cfg.port}")
    print(f"Dashboard: {url}")

    if cfg.is_local and not args.no_browser:
        def _open() -> None:
            time.sleep(1.2)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    app = create_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")


if __name__ == "__main__":
    main()
