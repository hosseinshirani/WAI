<div align="center">

# 🌐 WAI — Where Am I?

**Cross-Platform VPN, IPv4/IPv6, DNS Leak, UDP STUN, WebRTC & OS Routing Verifier**

[![Release](https://img.shields.io/github/v/release/hosseinshirani/WAI?color=0ea5e9&style=for-the-badge&logo=github)](https://github.com/hosseinshirani/WAI/releases)
[![Build Executables](https://img.shields.io/github/actions/workflow/status/hosseinshirani/WAI/build-executables.yml?label=Cross-OS%20Builds&style=for-the-badge&logo=githubactions)](https://github.com/hosseinshirani/WAI/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Zero API Keys](https://img.shields.io/badge/API%20Keys-Zero%20Required-a855f7?style=for-the-badge)](#configuration-reference)

[![Windows](https://img.shields.io/badge/Windows-x64-0078d4?style=flat-square&logo=windows&logoColor=white)](#download-prebuilt-single-file-executables)
[![Linux](https://img.shields.io/badge/Linux-x86__64-f59e0b?style=flat-square&logo=linux&logoColor=white)](#download-prebuilt-single-file-executables)
[![macOS](https://img.shields.io/badge/macOS-arm64%20%7C%20x86__64-111827?style=flat-square&logo=apple&logoColor=white)](#download-prebuilt-single-file-executables)
[![Android](https://img.shields.io/badge/Android-PWA%20%2B%20Termux-10b981?style=flat-square&logo=android&logoColor=white)](#mobile-support-android--ios)
[![iOS](https://img.shields.io/badge/iOS-Safari%20PWA-6366f1?style=flat-square&logo=apple&logoColor=white)](#mobile-support-android--ios)

</div>

---

**WAI** (*Where Am I?*) is an open-source, evidence-driven network verification suite that proves whether your traffic is genuinely protected by a VPN or leaking through split tunnels, TCP-only proxies, IPv6, DNS resolvers, raw UDP STUN, WebRTC, or browser timezone mismatches.

> [!TIP]
> **Works out of the box with zero paid API keys.** WAI cross-checks multiple independent open intelligence sources and runs entirely from a single native binary or Python runtime — no containers or heavy infrastructure required.

---

## ✨ Key Capabilities

| Layer | What WAI Verifies |
| :--- | :--- |
| 🌍 **Multi-Provider IPv4 & IPv6 Consensus** | Queries independent IPv4 and IPv6 endpoints in parallel to detect split-exit routing, dual-stack IPv6 leaks, and inconsistent exit nodes. |
| 🔀 **Direct vs. System Proxy Differential** | Compares raw direct sockets against OS/WinINET proxy paths to expose browser-only or TCP-only proxy setups that leave background apps unprotected. |
| 📡 **RFC 5389 Raw UDP STUN** | Sends raw UDP STUN probes directly to public STUN servers to catch UDP traffic bypassing TCP-only VPNs or SOCKS proxies. |
| 🔎 **Multi-Signal DNS Leak Detection** | Correlates OS DNS configuration, external DNS leak oracles, and an optional self-hosted authoritative `UDP/53` DNS listener. |
| 🧠 **Browser & WebRTC Signal Audit** | Collects WebRTC ICE/STUN host & srflx candidates, browser timezone vs. exit GeoIP timezone, and client metadata. |
| 🖥️ **OS Routing & Tunnel Inspection** | Inspects active TUN/WireGuard/OpenVPN/sing-box interfaces, default gateways, route metrics, and split-tunnel indicators. |
| 🏷️ **ASN & Residential vs. Hosting Analysis** | Classifies exit ASNs (residential ISP vs. datacenter/hosting/VPN/Tor exit) and verifies optional claimed country, provider, ASN, or expected IP. |
| 🔒 **Ephemeral Privacy & Evidence Export** | Keeps local session data in memory by default (`EPHEMERAL SESSION`) and supports tamper-evident SHA-256 JSON audit exports. |

---

## 🏗️ Architecture: Local Mode vs. Server Mode vs. Agents

WAI is designed around **three complementary components** so you can audit a single laptop locally or monitor an entire fleet of desktops, servers, and phones from one central dashboard.

```mermaid
flowchart LR
    subgraph Local["1. Local Mode (127.0.0.1:8787)"]
        LUI["Browser Dashboard"] <--> LApp["WAI Local Engine<br/>(OS + Proxy + STUN + DNS + WebRTC)"]
    end

    subgraph Central["2. Central Server Mode (0.0.0.0:8787)"]
        Phone["iOS / Android PWA<br/>(Browser & WebRTC Audit)"] -->|HTTPS| Hub["Central WAI Server<br/>(Dashboard + Correlator + Storage)"]
        Agent1["WAI-Agent / wai_agent.py<br/>(Windows / Linux / macOS)"] -->|POST /api/agent/submit<br/>Bearer Token| Hub
        Agent2["Android Termux Agent<br/>(CLI / --watch Watchdog)"] -->|POST /api/agent/submit| Hub
        Hub -.->|Optional UDP/53| DNS["Built-in Authoritative<br/>DNS Leak Server"]
    end
```

| Mode / Component | Where It Runs | What It Can Inspect | Best Used For |
| :--- | :--- | :--- | :--- |
| **🖥️ Local App** (`WAI` binary / `main.py --mode local`) | Your own Windows, Linux, or macOS machine (`127.0.0.1:8787`) | **Everything:** OS adapters/routes, TUN/VPN interfaces, WinINET proxy vs. direct sockets, UDP STUN, DNS, IPv4/IPv6, and browser WebRTC. | Personal day-to-day VPN audits on a single machine with ephemeral in-memory privacy. |
| **☁️ Central Server** (`main.py --mode server`) | A VPS, home server, or LAN host (`0.0.0.0:8787`, ideally behind Nginx/Caddy HTTPS) | Verified peer IP (anti-spoofed), browser WebRTC/timezone audits for phones & browsers, **plus** aggregates deep OS reports pushed by remote agents. | Auditing phones/tablets (iOS/Android PWA) and monitoring multiple workstations or servers from one unified web UI. |
| **🤖 Remote Endpoint Agent** (`WAI-Agent` / `agent.py` / `wai_agent.py`) | Any Windows, Linux, macOS, or Android Termux endpoint | **Full deep OS + network telemetry** (adapters, routes, direct vs. proxy, UDP STUN, DNS) that a web browser is sandboxed from seeing. | Continuous VPN kill-switch monitoring (`--watch`) or submitting deep OS audits from remote machines to a Central WAI Server. |
| **📡 Authoritative DNS Server** (`WAI_DNS_ENABLED=true`) | Built into WAI Server on `UDP/53` (VPS with a delegated subdomain) | Exact recursive DNS resolver IP that queried `<token>.dns.yourdomain.com` directly — zero third-party DNS leak APIs needed. | Maximum-accuracy, fully self-hosted DNS leak verification. |

---

## 🔍 Deep Dive: Servers, Agents & Watchdog Mode

### 1. Why Remote Agents Exist (Browser Sandbox vs. OS Reality)
A web browser alone can check your HTTP exit IP, timezone, and WebRTC candidates — but browsers are intentionally sandboxed from seeing your **OS routing table, TUN/WireGuard adapters, WinINET system proxy rules, or raw UDP STUN sockets**.

Running a **WAI Agent** directly on the endpoint closes that blind spot. It inspects the real OS network stack and either:
- **Prints a full verification verdict directly in the terminal** (standalone CLI mode — no server required), **or**
- **Pushes the signed telemetry bundle to your Central WAI Server** (`POST /api/agent/submit`) so every machine appears in one live dashboard.

### 2. Two Flavors of the Agent
WAI ships two ways to run an endpoint agent depending on your environment:

1. **Compiled Binary (`WAI-Agent-*`) or `agent.py`:** Standalone executable (or Python + `requirements.txt`) with full local correlation and server upload support.
2. **Zero-Dependency Portable Script (`wai_agent.py`):** Uses **100% Python standard library** — requires zero `pip install`. When running WAI in Server Mode, your server automatically serves a pre-configured copy and 1-click launchers:
   - `GET /api/download/agent` → downloads `wai_agent.py` pre-bound to your server URL
   - `GET /api/download/launcher/windows` → downloads `run_wai_windows.ps1`
   - `GET /api/download/launcher/linux` → downloads `run_wai_linux.sh`

### 3. One-Shot Audits vs. Continuous Kill-Switch Watchdog (`--watch`)
You can assert your expected VPN exit (`--country`, `--provider`, `--asn`, `--ip`) and optionally run the agent in continuous watchdog mode:

```bash
# One-shot standalone CLI audit (no central server required)
./WAI-Agent-Windows-x64.exe --country DE --asn AS12345

# Push deep OS telemetry to a central WAI server
./WAI-Agent-Linux-x86_64 \
  --server https://wai.example.com \
  --token YOUR_WAI_API_TOKEN \
  --label Workstation-01 \
  --country DE

# Continuous kill-switch watchdog (re-verifies every 60 seconds)
python agent.py \
  --server https://wai.example.com \
  --token YOUR_WAI_API_TOKEN \
  --label Prod-Gateway \
  --country NL \
  --watch 60
```

> [!IMPORTANT]
> **Security in Server Mode:** Always set `WAI_API_TOKEN` when exposing WAI in `--mode server`. By default, `WAI_TRUSTED_PROXIES` is empty — WAI strictly ignores `X-Forwarded-For` headers so external clients cannot spoof their IP. Only add your reverse proxy CIDR (e.g., `127.0.0.1/32`) when running behind Nginx or Caddy.

### 4. Optional Self-Hosted Authoritative DNS & Dual-Stack Echo
When hosting WAI Server on a VPS with a domain, you can eliminate external DNS/IP dependencies completely:
- **Authoritative DNS Leak Listener (`WAI_DNS_ENABLED=true`):** Delegate a subdomain (e.g., `NS` record `dns.wai.example.com` → your VPS) and set `WAI_DNS_DOMAIN=dns.wai.example.com`. Every audit generates a unique nonce subdomain (`<nonce>.dns.wai.example.com`) and records the exact upstream resolver IP hitting your VPS on `UDP/53`.
- **Dual-Stack Echo Endpoints (`WAI_IPV4_ECHO_URL`, `WAI_IPV6_ECHO_URL`):** Point A-only (`v4.wai.example.com`) and AAAA-only (`v6.wai.example.com`) records to your WAI server to independently verify IPv4 and IPv6 egress paths.

---

## 📦 Download Prebuilt Single-File Executables

Download the latest native binaries from **[GitHub Releases](https://github.com/hosseinshirani/WAI/releases)** — no Python installation required:

| Platform | Full App (Web UI + Local Engine) | CLI / Watchdog Agent |
| :--- | :--- | :--- |
| **Windows (x64)** | `WAI-Windows-x64.exe` | `WAI-Agent-Windows-x64.exe` |
| **Linux (x86_64)** | `WAI-Linux-x86_64` | `WAI-Agent-Linux-x86_64` |
| **macOS (Apple Silicon)** | `WAI-macOS-arm64` | `WAI-Agent-macOS-arm64` |
| **macOS (Intel)** | Build locally via `./build_unix.sh` (or `python3 main.py`) | `wai_agent.py` (stdlib-only) |
| **Android** | PWA (*Add to Home Screen*) or Termux (`wai-android-termux.sh`) | `wai_agent.py` (stdlib-only) |
| **iOS** | PWA (*Share → Add to Home Screen* in Safari) | — |

---

## 🚀 Quick Start

### Desktop Local Mode (Windows / Linux / macOS)
Run the prebuilt binary — it launches the local engine on `http://127.0.0.1:8787` and opens the dashboard automatically:

```bash
# Windows
.\WAI-Windows-x64.exe

# Linux / macOS
chmod +x ./WAI-Linux-x86_64 && ./WAI-Linux-x86_64
chmod +x ./WAI-macOS-arm64  && ./WAI-macOS-arm64
```

Or run directly from Python 3.10+:
```bash
git clone https://github.com/hosseinshirani/WAI.git
cd WAI
python -m venv .venv
source .venv/bin/activate      # Windows: .\.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

### Central Server Mode (Multi-Device Hub)
```bash
WAI_MODE=server WAI_API_TOKEN="replace-with-strong-secret" \
  python main.py --mode server --host 0.0.0.0 --port 8787 --no-browser
```

### Mobile Support (Android & iOS)
- **iOS (Safari PWA):** Open your WAI server URL in Safari, tap **Share → Add to Home Screen**. WAI installs as a full-screen native-style web app (`/manifest.json`, `/icon.svg`, `/sw.js`).
- **Android (Chrome PWA):** Open your WAI server URL in Chrome and tap **Install App / Add to Home Screen**.
- **Android (Native Termux CLI / Local Engine):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/hosseinshirani/WAI/main/mobile/android-termux.sh | bash
  ```

---

## 📊 Understanding Verdicts & Baselines

| Verdict | Meaning |
| :--- | :--- |
| 🟢 **VERIFIED** | Exit IP, ASN, DNS, UDP STUN, WebRTC, and routing signals agree with zero detected leaks. |
| 🟡 **SUSPICIOUS** | No confirmed direct ISP leak, but risk signals were detected (e.g., datacenter/hosting ASN, timezone mismatch, or missing baseline). |
| 🔴 **LEAK / INCONSISTENT** | Confirmed exposure — such as DNS resolver leak, IPv6 leak, raw UDP STUN bypass, WebRTC public IP leak, saved ISP IP overlap, or expected-country mismatch. |
| ⚪ **INSUFFICIENT EVIDENCE** | Network probes could not gather enough consensus data to issue a reliable verdict. |

> [!NOTE]
> **Using an always-on router VPN?** Click **Run Audit** directly without saving a baseline. Only click **Save ISP Baseline** when your VPN is genuinely **disconnected** — saving a baseline while your VPN is already active will make subsequent VPN audits look identical to your baseline.

---

## ⚙️ Configuration Reference

Copy `.env.example` to `.env` (or pass environment variables directly):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WAI_MODE` | `local` | `local` (`127.0.0.1`, ephemeral RAM storage, local OS checks) or `server` (`0.0.0.0`, multi-device hub). |
| `WAI_HOST` | `127.0.0.1` | Bind interface (`0.0.0.0` automatically when `--mode server`). |
| `WAI_PORT` | `8787` | HTTP server port. |
| `WAI_API_TOKEN` | *(empty)* | Bearer token required for remote agent uploads and API calls in server mode. |
| `WAI_TRUSTED_PROXIES` | *(empty)* | Comma-separated reverse proxy CIDRs allowed to supply `X-Forwarded-For` (empty = ignore `XFF`). |
| `WAI_DNS_ENABLED` | `false` | Enables the built-in authoritative UDP DNS leak listener. |
| `WAI_DNS_BIND` / `WAI_DNS_PORT` | `0.0.0.0` / `53` | Bind address and port for the authoritative DNS listener. |
| `WAI_DNS_DOMAIN` | *(empty)* | Delegated DNS subdomain (e.g., `dns.wai.example.com`) for self-hosted DNS leak checks. |
| `WAI_IPV4_ECHO_URL` / `WAI_IPV6_ECHO_URL` | *(empty)* | Optional dedicated IPv4-only / IPv6-only echo URLs for dual-stack confirmation. |
| `WAI_IPINFO_TOKEN` / `WAI_IPQS_KEY` | *(empty)* | Optional third-party IP intelligence keys (not required — free open sources work by default). |

---

## 🛠️ Building Single-File Executables Locally

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build_windows.ps1
  ```
- **Linux & macOS (Bash):**
  ```bash
  chmod +x ./build_unix.sh
  ./build_unix.sh
  ```

Compiled standalone executables are output to `dist/`.

---

## 🧪 Testing & Built-In Self-Test

Run the unit test suite:
```bash
python -m unittest discover -s tests -v
```

WAI also ships **8 built-in ground-truth synthetic verification scenarios** (residential ISP, verified VPN, IPv6 leak, DNS leak, UDP STUN leak, TCP-only proxy bypass, WebRTC public IP leak, and conflicting providers) accessible via `GET /api/self-test` or the **Self-Test** button in the dashboard.

---

## 📄 License

Released under the **MIT License** — see [LICENSE](LICENSE) for details.
