from __future__ import annotations

import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import secrets
import socket
import time
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .collectors.dns_leak import collect_dns_leak_report
from .collectors.ip_intel import lookup_ip_intel
from .collectors.ip_prober import probe_external_ips
from .collectors.os_windows import collect_os_network
from .collectors.udp_stun import probe_udp_stun
from .config import WAIConfig, WEB_DIR
from .correlator import _ipv4_prefix_24, correlate_report
from .dns_server import AuthoritativeDNSLeakStore, start_dns_leak_server
from .models import (
    AgentUploadPayload,
    ISPBaseline,
    ProviderIPObservation,
    ScanRequest,
    VerificationReport,
)
from .self_test import run_self_test
from .storage import WAIStorage


class SimpleRateLimiter:
    """In-memory per-IP sliding-window rate limiter to protect self-hosted deployments."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window = window_seconds
        self._hits: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str) -> None:
        now = time.time()
        recent = [t for t in self._hits[key] if now - t < self.window]
        if len(recent) >= self.max_requests:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Please wait before scanning again.")
        recent.append(now)
        self._hits[key] = recent


def extract_verified_peer_ip(request: Request, config: WAIConfig) -> Optional[str]:
    """
    Anti-spoofing client IP extraction:
      - Always starts from the actual TCP socket peer IP.
      - ONLY honors X-Forwarded-For if the direct TCP peer belongs to WAI_TRUSTED_PROXIES!
    """
    peer = request.client.host if request.client else None
    if not peer:
        return None
    trusted_nets = config.trusted_proxy_networks()
    if not trusted_nets:
        return peer

    try:
        peer_obj = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    if any(peer_obj in net for net in trusted_nets):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            first_hop = xff.split(",")[0].strip()
            try:
                ipaddress.ip_address(first_hop)
                return first_hop
            except ValueError:
                pass
    return peer


def create_app(config: Optional[WAIConfig] = None, data_dir: Optional[Path] = None) -> FastAPI:
    cfg = config or WAIConfig.from_env()
    storage = WAIStorage(data_dir=data_dir) if data_dir is not None else WAIStorage()
    rate_limiter = SimpleRateLimiter(max_requests=40, window_seconds=60)
    csrf_token = secrets.token_urlsafe(24)
    dns_store = AuthoritativeDNSLeakStore()
    dns_transport_holder: dict[str, Any] = {"transport": None}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if cfg.dns_enabled and cfg.dns_domain:
            dns_transport_holder["transport"] = await start_dns_leak_server(
                cfg.dns_bind, cfg.dns_port, cfg.dns_domain, dns_store
            )
        yield
        if dns_transport_holder["transport"] is not None:
            dns_transport_holder["transport"].close()

    app = FastAPI(
        title="WAI — High-Accuracy VPN & IP Verification System",
        version=__version__,
        lifespan=lifespan,
    )

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    def verify_auth(
        request: Request,
        x_wai_csrf: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ) -> None:
        peer = extract_verified_peer_ip(request, cfg) or "unknown"
        rate_limiter.check(peer)

        # If API token is configured (server mode), allow either valid Bearer token OR valid page CSRF token
        if cfg.api_token:
            bearer = (authorization or "").replace("Bearer ", "").strip()
            if secrets.compare_digest(bearer, cfg.api_token):
                return
            if x_wai_csrf and secrets.compare_digest(x_wai_csrf, csrf_token):
                return
            raise HTTPException(status_code=401, detail="Valid Bearer token or session CSRF token required.")

        # In local mode, strictly require the per-session CSRF token to block cross-origin local scans
        if cfg.is_local:
            if not x_wai_csrf or not secrets.compare_digest(x_wai_csrf, csrf_token):
                raise HTTPException(status_code=403, detail="Invalid or missing X-WAI-CSRF token.")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html_path = WEB_DIR / "index.html"
        if not html_path.exists():
            return HTMLResponse("<h1>WAI UI missing (web/index.html)</h1>", status_code=500)
        html = html_path.read_text(encoding="utf-8")
        boot = {
            "csrf_token": csrf_token,
            "mode": cfg.mode,
            "version": __version__,
            "dns_domain": cfg.dns_domain if cfg.dns_enabled else "",
            "ipv4_echo_url": cfg.ipv4_echo_url,
            "ipv6_echo_url": cfg.ipv6_echo_url,
            "hostname": socket.gethostname() if cfg.is_local else "",
        }
        inject = f"<script>window.__WAI_BOOT__ = {JSONResponse(boot).body.decode('utf-8')};</script>"
        html = html.replace("<!--__WAI_BOOT__-->", inject)
        return HTMLResponse(
            content=html,
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.get("/manifest.json")
    async def pwa_manifest() -> dict[str, Any]:
        """PWA manifest enabling Home Screen installation on Android Chrome and iOS Safari."""
        return {
            "name": "WAI — Where Am I? VPN & Leak Verifier",
            "short_name": "WAI Verifier",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "orientation": "portrait-primary",
            "background_color": "#070d19",
            "theme_color": "#0f172a",
            "description": "Multi-source VPN, IPv4/IPv6, DNS, UDP STUN, WebRTC, and OS routing verifier.",
            "icons": [
                {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"},
            ],
        }

    @app.get("/icon.svg")
    async def pwa_icon() -> PlainTextResponse:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">'
            '<rect width="128" height="128" rx="28" fill="#0f172a"/>'
            '<circle cx="64" cy="64" r="42" fill="none" stroke="#38bdf8" stroke-width="8"/>'
            '<circle cx="64" cy="64" r="18" fill="#10b981"/>'
            '<path d="M64 14v16M64 98v16M14 64h16M98 64h16" stroke="#38bdf8" stroke-width="6" stroke-linecap="round"/>'
            '</svg>'
        )
        return PlainTextResponse(content=svg, media_type="image/svg+xml")

    @app.get("/sw.js")
    async def pwa_service_worker() -> PlainTextResponse:
        js = (
            "self.addEventListener('install', () => self.skipWaiting());\n"
            "self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));\n"
            "self.addEventListener('fetch', (e) => { e.respondWith(fetch(e.request)); });\n"
        )
        return PlainTextResponse(content=js, media_type="application/javascript")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "mode": cfg.mode,
            "dns_server_active": dns_transport_holder["transport"] is not None,
            "dns_domain": cfg.dns_domain if cfg.dns_enabled else None,
        }

    @app.get("/api/echo")
    async def echo(request: Request) -> dict[str, Any]:
        """Anti-spoofing IP echo endpoint for dual-stack browser/agent checks."""
        ip = extract_verified_peer_ip(request, cfg)
        return {"ip": ip, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    @app.get("/api/self-test")
    async def self_test() -> dict[str, Any]:
        return run_self_test()

    @app.get("/api/baseline")
    async def get_baseline() -> dict[str, Any]:
        b = storage.load_baseline()
        return {"baseline": b.model_dump() if b else None}

    @app.post("/api/baseline", dependencies=[Depends(verify_auth)])
    async def save_baseline_from_current() -> dict[str, Any]:
        """Snapshot the current connection (intended to be run with VPN OFF) as your local ISP baseline."""
        if not cfg.is_local:
            raise HTTPException(status_code=400, detail="Local ISP baseline capture is only supported in local mode.")
        os_snap = await asyncio.to_thread(collect_os_network)
        ip_obs = await probe_external_ips(cfg, system_proxy_server=os_snap.system_proxy_server if os_snap.system_proxy_enabled else None)
        v4_ips = [o.ip for o in ip_obs if o.path_type in ("direct", "default") and o.ip and o.ip_version == 4]
        v6_ips = [o.ip for o in ip_obs if o.ip and o.ip_version == 6]
        primary_v4 = max(set(v4_ips), key=v4_ips.count) if v4_ips else None
        primary_v6 = max(set(v6_ips), key=v6_ips.count) if v6_ips else None
        intel = await lookup_ip_intel(primary_v4, cfg, ip_obs) if primary_v4 else None

        baseline = ISPBaseline(
            saved_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            ipv4=primary_v4,
            ipv4_prefix_24=_ipv4_prefix_24(primary_v4),
            ipv6=primary_v6,
            asn=intel.asn if intel else None,
            org=intel.asn_holder if intel else None,
            country_code=intel.country_code if intel else None,
            dns_servers=os_snap.dns_servers,
        )
        storage.save_baseline(baseline)
        return {"saved": True, "baseline": baseline.model_dump()}

    @app.delete("/api/baseline", dependencies=[Depends(verify_auth)])
    async def delete_baseline() -> dict[str, Any]:
        return {"deleted": storage.clear_baseline()}

    @app.post("/api/scan", response_model=VerificationReport, dependencies=[Depends(verify_auth)])
    async def run_scan(req: ScanRequest, request: Request) -> VerificationReport:
        peer_ip = extract_verified_peer_ip(request, cfg)
        baseline = req.baseline_override or (storage.load_baseline() if cfg.is_local else None)

        if cfg.is_local:
            # LOCAL HYBRID MODE: Full Windows/OS inspection + Multi-Provider IP + Direct/Proxy + Raw UDP STUN + DNS + Browser WebRTC
            os_snap = await asyncio.to_thread(collect_os_network) if req.include_os_inspection else None
            proxy_srv = os_snap.system_proxy_server if (os_snap and os_snap.system_proxy_enabled) else None

            ip_task = probe_external_ips(cfg, system_proxy_server=proxy_srv)
            udp_task = probe_udp_stun() if req.include_udp_stun else asyncio.sleep(0, result=[])
            dns_task = collect_dns_leak_report(
                cfg,
                os_snapshot=os_snap,
                include_external_oracle=req.include_dns_oracle,
            )
            ip_obs, udp_res, dns_rep = await asyncio.gather(ip_task, udp_task, dns_task)

            # Determine primary v4 & v6 for multi-source intel enrichment
            v4_candidates = [o.ip for o in ip_obs if o.path_type == "proxy" and o.ip and o.ip_version == 4] or [
                o.ip for o in ip_obs if o.path_type == "default" and o.ip and o.ip_version == 4
            ] or [o.ip for o in ip_obs if o.path_type == "direct" and o.ip and o.ip_version == 4]
            v6_candidates = [o.ip for o in ip_obs if o.ip and o.ip_version == 6]

            primary_v4 = max(set(v4_candidates), key=v4_candidates.count) if v4_candidates else None
            primary_v6 = max(set(v6_candidates), key=v6_candidates.count) if v6_candidates else None

            intel_v4_task = lookup_ip_intel(primary_v4, cfg, ip_obs) if primary_v4 else asyncio.sleep(0, result=None)
            intel_v6_task = lookup_ip_intel(primary_v6, cfg, ip_obs) if primary_v6 else asyncio.sleep(0, result=None)
            intel_v4, intel_v6 = await asyncio.gather(intel_v4_task, intel_v6_task)

            label = req.machine_label or (os_snap.hostname if os_snap and os_snap.hostname else socket.gethostname())
            report = correlate_report(
                mode="local",
                machine_label=label,
                ip_observations=ip_obs,
                ipv4_intel=intel_v4,
                ipv6_intel=intel_v6,
                server_peer_ip=peer_ip,
                udp_stun=udp_res,
                os_snapshot=os_snap,
                dns_report=dns_rep,
                browser_signals=req.browser,
                claimed_vpn=req.claimed_vpn,
                baseline=baseline,
            )
        else:
            # SELF-HOSTED WEB SERVICE MODE: Verify ANY remote browser visitor using server-observed peer IP + browser echoes + self-hosted DNS
            ip_obs = []
            if peer_ip:
                ver = 6 if ":" in peer_ip else 4
                ip_obs.append(ProviderIPObservation(provider="wai_server_peer", path_type="default" if ver == 4 else "ipv6", ip=peer_ip, ip_version=ver))
            if req.browser and req.browser.client_ipv4_echo:
                ip_obs.append(ProviderIPObservation(provider="client_ipv4_echo", path_type="default", ip=req.browser.client_ipv4_echo, ip_version=4))
            if req.browser and req.browser.client_ipv6_echo:
                ip_obs.append(ProviderIPObservation(provider="client_ipv6_echo", path_type="ipv6", ip=req.browser.client_ipv6_echo, ip_version=6))

            v4_ip = next((o.ip for o in ip_obs if o.ip and o.ip_version == 4), None)
            v6_ip = next((o.ip for o in ip_obs if o.ip and o.ip_version == 6), None)

            self_dns_ips = (
                dns_store.get_resolvers(req.browser.dns_probe_token)
                if (req.browser and req.browser.dns_probe_token and cfg.dns_enabled)
                else []
            )
            dns_task = collect_dns_leak_report(
                cfg, os_snapshot=None, include_external_oracle=False, self_hosted_resolvers=self_dns_ips
            )
            intel_v4_task = lookup_ip_intel(v4_ip, cfg, ip_obs) if v4_ip else asyncio.sleep(0, result=None)
            intel_v6_task = lookup_ip_intel(v6_ip, cfg, ip_obs) if v6_ip else asyncio.sleep(0, result=None)
            dns_rep, intel_v4, intel_v6 = await asyncio.gather(dns_task, intel_v4_task, intel_v6_task)

            report = correlate_report(
                mode="web_client",
                machine_label=req.machine_label or f"web-{peer_ip or 'visitor'}",
                ip_observations=ip_obs,
                ipv4_intel=intel_v4,
                ipv6_intel=intel_v6,
                server_peer_ip=peer_ip,
                dns_report=dns_rep,
                browser_signals=req.browser,
                claimed_vpn=req.claimed_vpn,
                baseline=baseline,
            )

        storage.save_report(report)
        return report

    @app.post("/api/agent/submit", response_model=VerificationReport, dependencies=[Depends(verify_auth)])
    async def submit_agent_report(payload: AgentUploadPayload, request: Request) -> VerificationReport:
        """
        Accept deep OS + Direct/Proxy + Raw UDP STUN + DNS evidence pushed by `agent.py`
        from ANY remote Windows/Linux/macOS machine into this central WAI dashboard!
        """
        peer_ip = extract_verified_peer_ip(request, cfg)
        ip_obs = list(payload.ip_observations)
        if peer_ip and ":" not in peer_ip:
            ip_obs.append(ProviderIPObservation(provider="wai_server_peer", path_type="server_peer", ip=peer_ip, ip_version=4))

        v4_cands = [o.ip for o in ip_obs if o.path_type == "proxy" and o.ip and o.ip_version == 4] or [
            o.ip for o in ip_obs if o.path_type == "default" and o.ip and o.ip_version == 4
        ] or [o.ip for o in ip_obs if o.ip and o.ip_version == 4]
        v6_cands = [o.ip for o in ip_obs if o.ip and o.ip_version == 6]

        primary_v4 = max(set(v4_cands), key=v4_cands.count) if v4_cands else None
        primary_v6 = max(set(v6_cands), key=v6_cands.count) if v6_cands else None

        intel_v4_task = lookup_ip_intel(primary_v4, cfg, ip_obs) if primary_v4 else asyncio.sleep(0, result=None)
        intel_v6_task = lookup_ip_intel(primary_v6, cfg, ip_obs) if primary_v6 else asyncio.sleep(0, result=None)
        intel_v4, intel_v6 = await asyncio.gather(intel_v4_task, intel_v6_task)

        # Enrich any DNS resolvers from standalone zero-dependency agent that lack ASN/country
        if payload.dns_report and payload.dns_report.resolvers:
            from .collectors.dns_leak import KNOWN_PUBLIC_DNS, KNOWN_PUBLIC_DNS_ASNS
            to_enrich = [r for r in payload.dns_report.resolvers if not r.is_private and (not r.asn or not r.country_code)][:6]
            if to_enrich:
                enriched = await asyncio.gather(*(lookup_ip_intel(r.ip, cfg) for r in to_enrich))
                for r_obs, r_intel in zip(to_enrich, enriched):
                    r_obs.asn = r_intel.asn or r_obs.asn
                    r_obs.org = r_intel.asn_holder or KNOWN_PUBLIC_DNS.get(r_obs.ip) or r_obs.org
                    r_obs.country_code = r_intel.country_code or r_obs.country_code
                    if r_obs.asn and r_obs.asn.upper() in KNOWN_PUBLIC_DNS_ASNS:
                        r_obs.is_public_resolver = True

        report = correlate_report(
            mode="remote_agent",
            machine_label=payload.machine_label,
            ip_observations=ip_obs,
            ipv4_intel=intel_v4,
            ipv6_intel=intel_v6,
            server_peer_ip=peer_ip,
            udp_stun=payload.udp_stun,
            os_snapshot=payload.os_snapshot,
            dns_report=payload.dns_report,
            claimed_vpn=payload.claimed_vpn,
            baseline=payload.baseline,
        )
        storage.save_report(report)
        return report

    @app.get("/api/reports")
    async def list_reports(limit: int = 30, machine: Optional[str] = None) -> dict[str, Any]:
        return {"reports": storage.list_reports(limit=min(limit, 100), machine_label=machine)}

    @app.get("/api/reports/{report_id}", response_model=VerificationReport)
    async def get_report(report_id: str) -> VerificationReport:
        rep = storage.get_report(report_id)
        if not rep:
            raise HTTPException(status_code=404, detail="Report not found")
        return rep

    def _public_base_url(request: Request) -> str:
        proto = request.headers.get("x-forwarded-proto") if cfg.trusted_proxy_networks() else None
        scheme = proto or request.url.scheme
        host = request.headers.get("host") or f"{cfg.host}:{cfg.port}"
        return f"{scheme}://{host}".rstrip("/")

    @app.get("/api/download/agent")
    async def download_standalone_agent(request: Request) -> PlainTextResponse:
        """Download zero-dependency standalone wai_agent.py pre-configured with this server's URL."""
        agent_src_path = Path(__file__).with_name("standalone_agent.py")
        if not agent_src_path.exists():
            raise HTTPException(status_code=500, detail="standalone_agent.py missing on server")
        base_url = _public_base_url(request)
        code = agent_src_path.read_text(encoding="utf-8").replace("__WAI_DEFAULT_SERVER__", base_url)
        return PlainTextResponse(
            content=code,
            media_type="text/x-python; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="wai_agent.py"'},
        )

    @app.get("/api/download/launcher/windows")
    async def download_windows_launcher(request: Request) -> PlainTextResponse:
        """Download 1-click PowerShell launcher for Windows (zero pip install required)."""
        base_url = _public_base_url(request)
        script = (
            "# WAI Deep-OS Verification Launcher for Windows (Zero Dependencies)\n"
            f'$Server = "{base_url}"\n'
            '$AgentPath = Join-Path $env:TEMP "wai_agent.py"\n'
            'Write-Host "[WAI] Downloading standalone agent from $Server ..." -ForegroundColor Cyan\n'
            'Invoke-WebRequest -Uri "$Server/api/download/agent" -OutFile $AgentPath -UseBasicParsing\n'
            'python $AgentPath --server $Server @args\n'
        )
        return PlainTextResponse(
            content=script,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="run_wai_windows.ps1"'},
        )

    @app.get("/api/download/launcher/linux")
    async def download_linux_launcher(request: Request) -> PlainTextResponse:
        """Download 1-click Bash launcher for Linux (zero pip install required)."""
        base_url = _public_base_url(request)
        script = (
            "#!/usr/bin/env bash\n"
            "# WAI Deep-OS Verification Launcher for Linux (Zero Dependencies)\n"
            "set -euo pipefail\n"
            f'SERVER="{base_url}"\n'
            'AGENT_PATH="/tmp/wai_agent.py"\n'
            'echo "[WAI] Downloading standalone agent from $SERVER ..."\n'
            'curl -fsSL "$SERVER/api/download/agent" -o "$AGENT_PATH"\n'
            'python3 "$AGENT_PATH" --server "$SERVER" "$@"\n'
        )
        return PlainTextResponse(
            content=script,
            media_type="text/x-shellscript; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="run_wai_linux.sh"'},
        )

    return app
