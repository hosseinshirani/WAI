from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
from typing import Any, Optional

import httpx

from ..config import WAIConfig
from ..models import DNSLeakReport, DNSResolverObservation, OSNetworkSnapshot
from .ip_intel import lookup_ip_intel


# Well-known public DNS resolver IPs (often intentionally used by users or VPNs, NOT necessarily ISP leaks)
KNOWN_PUBLIC_DNS: dict[str, str] = {
    "1.1.1.1": "Cloudflare",
    "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google",
    "8.8.4.4": "Google",
    "9.9.9.9": "Quad9",
    "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
    "94.140.14.14": "AdGuard",
    "94.140.15.15": "AdGuard",
    "2606:4700:4700::1111": "Cloudflare",
    "2606:4700:4700::1001": "Cloudflare",
    "2001:4860:4860::8888": "Google",
    "2001:4860:4860::8844": "Google",
}


KNOWN_PUBLIC_DNS_ASNS: set[str] = {
    "AS13335",  # Cloudflare (1.1.1.1 anycast egress)
    "AS15169",  # Google Public DNS (8.8.8.8 anycast egress)
    "AS19281",  # Quad9
    "AS36692",  # OpenDNS / Cisco Umbrella
    "AS214961", # AdGuard DNS
}


def _is_private_ip(ip_str: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip_str)
        return obj.is_private or obj.is_loopback or obj.is_link_local
    except ValueError:
        return False


def _resolve_hostname_sync(hostname: str) -> None:
    try:
        socket.getaddrinfo(hostname, 80)
    except OSError:
        pass


async def _run_bashws_oracle(config: WAIConfig) -> tuple[list[DNSResolverObservation], Optional[str]]:
    """
    Live external DNS leak test via bash.ws (zero paid keys, zero VPS required):
    1) Trigger 6 unique DNS lookups against <i.id>.bash.ws through the OS resolver.
    2) Query https://bash.ws/dnsleak/test/<id>?json to retrieve the exact recursive
       resolver IPs that hit the authoritative DNS server.
    """
    test_id = str(random.SystemRandom().randint(1000000, 9999999))
    loop = asyncio.get_running_loop()

    # Fire 6 concurrent unique subdomain lookups through system DNS
    lookup_tasks = [
        loop.run_in_executor(None, _resolve_hostname_sync, f"{i}.{test_id}.bash.ws")
        for i in range(1, 7)
    ]
    await asyncio.gather(*lookup_tasks)

    timeout = httpx.Timeout(config.probe_timeout)
    try:
        async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": "WAI-Verifier/1.0"}) as client:
            r = await client.get(f"https://bash.ws/dnsleak/test/{test_id}?json")
            if r.status_code != 200:
                return [], f"bash.ws oracle returned HTTP {r.status_code}"
            items: list[dict[str, Any]] = r.json()
    except Exception as e:
        return [], f"External DNS oracle unreachable: {type(e).__name__}: {str(e)[:100]}"

    observations: list[DNSResolverObservation] = []
    seen_ips: set[str] = set()
    for entry in items:
        if entry.get("type") != "dns":
            continue
        ip = str(entry.get("ip") or "").strip()
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        raw_asn = str(entry.get("asn") or "").strip()
        parsed_asn: Optional[str] = None
        parsed_org: Optional[str] = None
        if raw_asn:
            parts = raw_asn.split(None, 1)
            first = parts[0].upper()
            if first.isdigit():
                parsed_asn = f"AS{first}"
            elif first.startswith("AS") and first[2:].isdigit():
                parsed_asn = first
            if len(parts) > 1:
                parsed_org = parts[1].strip()
            elif not parsed_asn:
                parsed_org = raw_asn

        observations.append(
            DNSResolverObservation(
                ip=ip,
                source="external_oracle",
                asn=parsed_asn,
                org=parsed_org,
                country_code=(str(entry.get("country") or "").upper() or None),
                is_private=_is_private_ip(ip),
                is_public_resolver=(ip in KNOWN_PUBLIC_DNS) or (bool(parsed_asn) and parsed_asn in KNOWN_PUBLIC_DNS_ASNS),
            )
        )
    return observations, None


async def collect_dns_leak_report(
    config: WAIConfig,
    os_snapshot: Optional[OSNetworkSnapshot] = None,
    include_external_oracle: bool = True,
    self_hosted_resolvers: Optional[list[str]] = None,
) -> DNSLeakReport:
    report = DNSLeakReport(tested=False, method="none")
    methods: list[str] = []
    seen: set[tuple[str, str]] = set()

    # 1. Self-hosted UDP:53 DNS listener results (when running on VPS with WAI_DNS_ENABLED=true)
    if self_hosted_resolvers:
        methods.append("self_hosted_authoritative_dns")
        for ip in self_hosted_resolvers:
            if ("self_hosted_dns", ip) in seen:
                continue
            seen.add(("self_hosted_dns", ip))
            report.resolvers.append(
                DNSResolverObservation(
                    ip=ip,
                    source="self_hosted_dns",
                    is_private=_is_private_ip(ip),
                    is_public_resolver=ip in KNOWN_PUBLIC_DNS,
                )
            )

    # 2. Local OS DNS config (from Windows/Linux inspector)
    if os_snapshot and os_snapshot.collected and os_snapshot.dns_servers:
        methods.append("os_dns_config")
        for ip in os_snapshot.dns_servers:
            if ("os_config", ip) in seen:
                continue
            seen.add(("os_config", ip))
            report.resolvers.append(
                DNSResolverObservation(
                    ip=ip,
                    source="os_config",
                    org=KNOWN_PUBLIC_DNS.get(ip),
                    is_private=_is_private_ip(ip),
                    is_public_resolver=ip in KNOWN_PUBLIC_DNS,
                )
            )

    # 3. External live DNS leak oracle (bash.ws)
    if include_external_oracle:
        oracle_obs, oracle_err = await _run_bashws_oracle(config)
        if oracle_obs:
            methods.append("external_dns_oracle")
            for obs in oracle_obs:
                if ("external_oracle", obs.ip) not in seen:
                    seen.add(("external_oracle", obs.ip))
                    report.resolvers.append(obs)
        elif oracle_err:
            report.error = oracle_err

    # Enrich unique public resolver IPs with ASN/country via RIPEstat/ipinfo (max 6 to keep scans fast)
    public_to_enrich = [r for r in report.resolvers if not r.is_private and (not r.asn or not r.country_code)][:6]
    if public_to_enrich:
        intel_results = await asyncio.gather(
            *(lookup_ip_intel(r.ip, config) for r in public_to_enrich)
        )
        for r_obs, intel in zip(public_to_enrich, intel_results):
            r_obs.asn = intel.asn or r_obs.asn
            r_obs.org = intel.asn_holder or KNOWN_PUBLIC_DNS.get(r_obs.ip) or r_obs.org
            r_obs.country_code = intel.country_code or r_obs.country_code
            if r_obs.asn and r_obs.asn.upper() in KNOWN_PUBLIC_DNS_ASNS:
                r_obs.is_public_resolver = True

    report.tested = bool(methods)
    report.method = " + ".join(methods) if methods else "none"
    return report
