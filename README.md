# WAI — Where Am I?

**Cross-platform VPN, IPv4/IPv6, DNS, UDP STUN, WebRTC, and OS Routing Verifier.**

WAI is a lightweight, zero-mandatory-API-key network verification toolkit that detects VPN leaks, split-tunnel anomalies, TCP-only proxy bypasses, DNS resolver mismatches, WebRTC exposure, hosting/datacenter ASNs, and timezone/fingerprint inconsistencies.

---

## Key Capabilities

- **Multi-Provider IPv4 & IPv6 Consensus:** Cross-checks public egress across independent endpoints and flags split-exit or IPv6 leaks.
- **Direct vs. System Proxy Differential:** Compares direct socket egress against OS/WinINET proxy egress to detect proxy-only setups.
- **RFC 5389 Raw UDP STUN:** Detects UDP traffic leaking outside TCP-only proxies.
- **DNS Leak Detection:** Correlates OS DNS configuration, external DNS oracle, and optional self-hosted authoritative UDP/53 DNS probe.
- **Browser Signal Audit:** Inspects WebRTC ICE/STUN candidates, timezone offset vs. exit GeoIP, and client fingerprint consistency.
- **OS Routing & Tunnel Inspection:** Inspects active TUN/WireGuard/OpenVPN/sing-box interfaces, default routes, and split-tunnel indicators.
- **Ephemeral Privacy by Default:** Baseline and scan telemetry remain in-memory during local runs, with tamper-evident SHA-256 JSON export.

---

## Download Prebuilt Single-File Executables

Download the latest native binaries from **[GitHub Releases](https://github.com/hosseinshirani/WAI/releases)** (no Python installation required):

| Platform | Full App (Web UI + Local Engine) | CLI / Watchdog Agent |
| :--- | :--- | :--- |
| **Windows (x64)** | `WAI-Windows-x64.exe` | `WAI-Agent-Windows-x64.exe` |
| **Linux (x86_64)** | `WAI-Linux-x86_64` | `WAI-Agent-Linux-x86_64` |
| **macOS (Apple Silicon)** | `WAI-macOS-arm64` | `WAI-Agent-macOS-arm64` |
| **macOS (Intel)** | `WAI-macOS-x86_64` | `WAI-Agent-macOS-x86_64` |
| **Android** | PWA (*Add to Home Screen*) or Termux (`mobile/android-termux.sh`) | `wai_agent.py` (stdlib-only) |
| **iOS** | PWA (*Share -> Add to Home Screen* in Safari) | — |

---

## Quick Start

### 1. Desktop App (Windows / macOS / Linux)
Run the single-file executable (or from source):
```bash
# From prebuilt binary (opens dashboard at http://127.0.0.1:8787)
./WAI-Windows-x64.exe        # Windows
./WAI-Linux-x86_64           # Linux
./WAI-macOS-arm64            # macOS (Apple Silicon)
```

Or run directly from Python 3.10+:
```bash
python -m venv .venv
source .venv/bin/activate    # Windows: .\.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

### 2. Multi-Machine Server Mode (Phones, Tablets & Remote Hosts)
Start WAI in server mode on any host:
```bash
python main.py --mode server --host 0.0.0.0 --port 8787 --no-browser
```
- **iOS (Safari) & Android (Chrome):** Open `http://<server-host>:8787` (or your HTTPS reverse proxy URL) and tap **Add to Home Screen** to install WAI as a standalone full-screen mobile app (PWA).
- **Android (Termux Native CLI / Local Mode):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/hosseinshirani/WAI/main/mobile/android-termux.sh | bash
  ```
- **Remote Desktop / Server Agent (Zero Dependencies):**
  ```bash
  python agent.py --server https://wai.example.com --label Workstation-01 --country DE --watch 60
  ```

---

## Building Single-File Executables Locally

- **Windows:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build_windows.ps1
  ```
- **Linux & macOS:**
  ```bash
  chmod +x ./build_unix.sh
  ./build_unix.sh
  ```

Outputs are written to `dist/`.

---

## Testing & Verification

```bash
python -m unittest discover -s tests -v
```

Built-in synthetic self-test scenarios (8 ground-truth cases covering residential ISP, verified VPN, IPv6 leak, DNS leak, UDP STUN leak, proxy bypass, WebRTC leak, and conflicting providers) are also available via `GET /api/self-test` or the **Self-Test** button in the dashboard.

---

## Configuration

Copy `.env.example` to `.env` to customize bind host/port, bearer token authentication (`WAI_API_TOKEN`), trusted reverse proxies (`WAI_TRUSTED_PROXIES`), optional authoritative DNS leak listener (`WAI_DNS_ENABLED`), or optional IP intelligence keys (`WAI_IPINFO_TOKEN`, `WAI_IPQS_KEY`).

---

## License

MIT License — see [LICENSE](LICENSE).
