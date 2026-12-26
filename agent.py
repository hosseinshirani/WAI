"""
WAI Remote Endpoint Agent (`agent.py`).
Run on ANY Windows/Linux/macOS machine to perform deep OS-level inspection
(adapters, TUN/VPN, routes, split-tunnel, WinINET proxy, Direct-vs-Proxy diff,
Raw UDP STUN, DNS leak oracle) and either:
  - Print a full verification report locally (standalone CLI mode), OR
  - Push the signed evidence bundle to your self-hosted central WAI server
    (`--server http://<host>:8787 --token <WAI_API_TOKEN>`) so all machines
    appear in one unified dashboard!
  - Supports `--watch <seconds>` continuous kill-switch watchdog mode!
"""
from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import socket
import sys
import time

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import httpx  # noqa: E402
from wai.collectors.dns_leak import collect_dns_leak_report  # noqa: E402
from wai.collectors.ip_intel import lookup_ip_intel  # noqa: E402
from wai.collectors.ip_prober import probe_external_ips  # noqa: E402
from wai.collectors.os_windows import collect_os_network  # noqa: E402
from wai.collectors.udp_stun import probe_udp_stun  # noqa: E402
from wai.config import WAIConfig  # noqa: E402
from wai.correlator import correlate_report  # noqa: E402
from wai.models import AgentUploadPayload, ClaimedVPN, VerificationReport  # noqa: E402
from wai.storage import WAIStorage  # noqa: E402


async def run_once(args: argparse.Namespace) -> VerificationReport:
    cfg = WAIConfig.from_env()
    storage = WAIStorage()
    baseline = storage.load_baseline()
    claimed = ClaimedVPN(
        expected_country=args.country,
        expected_provider=args.provider,
        expected_asn=args.asn,
        expected_ip=args.ip,
    ) if any([args.country, args.provider, args.asn, args.ip]) else None

    os_snap = await asyncio.to_thread(collect_os_network)
    proxy_srv = os_snap.system_proxy_server if os_snap.system_proxy_enabled else None

    ip_obs, udp_res, dns_rep = await asyncio.gather(
        probe_external_ips(cfg, system_proxy_server=proxy_srv),
        probe_udp_stun(),
        collect_dns_leak_report(cfg, os_snapshot=os_snap, include_external_oracle=True),
    )

    label = args.label or os_snap.hostname or socket.gethostname()

    if args.server:
        payload = AgentUploadPayload(
            machine_label=label,
            claimed_vpn=claimed,
            os_snapshot=os_snap,
            ip_observations=ip_obs,
            udp_stun=udp_res,
            dns_report=dns_rep,
            baseline=baseline,
        )
        headers = {"Content-Type": "application/json"}
        if args.token:
            headers["Authorization"] = f"Bearer {args.token}"
        url = args.server.rstrip("/") + "/api/agent/submit"
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(url, content=payload.model_dump_json(), headers=headers)
            r.raise_for_status()
            return VerificationReport.model_validate(r.json())

    # Local standalone CLI correlation
    v4_cands = [o.ip for o in ip_obs if o.path_type in ("proxy", "default", "direct") and o.ip and o.ip_version == 4]
    v6_cands = [o.ip for o in ip_obs if o.ip and o.ip_version == 6]
    p_v4 = max(set(v4_cands), key=v4_cands.count) if v4_cands else None
    p_v6 = max(set(v6_cands), key=v6_cands.count) if v6_cands else None
    intel_v4, intel_v6 = await asyncio.gather(
        lookup_ip_intel(p_v4, cfg, ip_obs) if p_v4 else asyncio.sleep(0, result=None),
        lookup_ip_intel(p_v6, cfg, ip_obs) if p_v6 else asyncio.sleep(0, result=None),
    )
    report = correlate_report(
        mode="remote_agent",
        machine_label=label,
        ip_observations=ip_obs,
        ipv4_intel=intel_v4,
        ipv6_intel=intel_v6,
        udp_stun=udp_res,
        os_snapshot=os_snap,
        dns_report=dns_rep,
        claimed_vpn=claimed,
        baseline=baseline,
    )
    storage.save_report(report)
    return report


def print_report(rep: VerificationReport) -> None:
    print("\n" + "=" * 78)
    print(f"WAI REPORT [{rep.report_id}] | Machine: {rep.machine_label} ({rep.device_type}) | Mode: {rep.mode}")
    print(f"SCORE     : {rep.authenticity_score}% — {rep.score_grade}")
    print(f"VERDICT   : {rep.overall_verdict.value} (Confidence: {rep.overall_confidence.value})")
    print(f"SUMMARY   : {rep.summary}")
    print("-" * 78)
    print(f"IPv4      : {rep.primary_ipv4} | Direct={rep.direct_ipv4} | Proxy={rep.proxy_ipv4} | UDP={rep.udp_public_ip}")
    print(f"IPv6      : {rep.primary_ipv6 or 'None'}")
    if rep.ipv4_intel:
        i = rep.ipv4_intel
        print(f"INTEL     : {i.country_code}/{i.country_name} ({i.city or '?'}) | {i.asn} {i.asn_holder or ''} | {i.network_type}")
    print("-" * 78)
    if rep.score_breakdown:
        print(f"DETECTED PROBLEMS ({len(rep.score_breakdown)}):")
        for p in rep.score_breakdown:
            print(f"  [{p.severity.upper():8s} | {p.points:4d} pts] {p.reason}")
            if p.fix_hint:
                print(f"      Fix: {p.fix_hint}")
    else:
        print("DETECTED PROBLEMS (0): Indistinguishable from a native residential machine in the target country.")
    print("-" * 78)
    for f in rep.findings:
        print(f"  [{f.status.value:19s} | {f.confidence.value:6s}] {f.title}: {f.summary}")
    print(f"\nSHA-256   : {rep.evidence_sha256}")
    print("=" * 78)


def main() -> None:
    p = argparse.ArgumentParser(description="WAI Remote Endpoint Agent & Watchdog")
    p.add_argument("--server", type=str, default=None, help="Central WAI server URL (e.g. https://wai.example.com)")
    p.add_argument("--token", type=str, default=None, help="Bearer token if server requires auth")
    p.add_argument("--label", type=str, default=None, help="Machine label shown in dashboard")
    p.add_argument("--country", type=str, default=None, help="Claimed VPN country (e.g. DE)")
    p.add_argument("--provider", type=str, default=None, help="Claimed VPN provider/org keyword")
    p.add_argument("--asn", type=str, default=None, help="Claimed ASN (e.g. AS24940)")
    p.add_argument("--ip", type=str, default=None, help="Claimed static exit IP")
    p.add_argument("--watch", type=int, default=0, help="Continuous watchdog interval in seconds (0 = run once)")
    args = p.parse_args()

    try:
        while True:
            rep = asyncio.run(run_once(args))
            print_report(rep)
            if args.watch <= 0:
                break
            print(f"Watchdog sleeping {args.watch}s (Ctrl+C to stop)...")
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
