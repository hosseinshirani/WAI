from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Optional

import httpx

from ..config import IPV4_ENDPOINTS, IPV6_ENDPOINTS, WAIConfig
from ..models import ProviderIPObservation


def _ip_version(ip_str: Optional[str]) -> Optional[int]:
    if not ip_str:
        return None
    try:
        return ipaddress.ip_address(ip_str.strip()).version
    except ValueError:
        return None


def _parse_cloudflare_trace(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


async def _probe_one(
    client: httpx.AsyncClient,
    name: str,
    url: str,
    path_type: str,
    ipinfo_token: str = "",
) -> ProviderIPObservation:
    t0 = time.perf_counter()
    req_url = f"{url}?token={ipinfo_token}" if (name == "ipinfo" and ipinfo_token) else url
    try:
        resp = await client.get(req_url)
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if resp.status_code != 200:
            return ProviderIPObservation(
                provider=name, path_type=path_type, rtt_ms=rtt_ms, error=f"HTTP {resp.status_code}"
            )

        if "cdn-cgi/trace" in url:
            data = _parse_cloudflare_trace(resp.text)
            ip = data.get("ip")
            return ProviderIPObservation(
                provider=name,
                path_type=path_type,
                ip=ip,
                ip_version=_ip_version(ip),
                country_code=data.get("loc"),
                colo=data.get("colo"),
                rtt_ms=rtt_ms,
                raw=data,
            )

        j: dict[str, Any] = resp.json()
        if name.startswith("ipify"):
            ip = j.get("ip")
            return ProviderIPObservation(
                provider=name, path_type=path_type, ip=ip, ip_version=_ip_version(ip), rtt_ms=rtt_ms, raw=j
            )

        if name == "ipinfo":
            ip = j.get("ip")
            org_str = str(j.get("org") or "")
            asn = org_str.split()[0] if org_str.startswith("AS") else None
            return ProviderIPObservation(
                provider=name,
                path_type=path_type,
                ip=ip,
                ip_version=_ip_version(ip),
                country_code=j.get("country"),
                region=j.get("region"),
                city=j.get("city"),
                timezone=j.get("timezone"),
                asn=asn,
                org=org_str or None,
                isp=org_str or None,
                rtt_ms=rtt_ms,
                raw=j,
            )

        if name == "ipwhois":
            if j.get("success") is False:
                return ProviderIPObservation(
                    provider=name, path_type=path_type, rtt_ms=rtt_ms, error=str(j.get("message") or "lookup failed")
                )
            ip = j.get("ip")
            conn = j.get("connection") or {}
            tz = j.get("timezone") or {}
            asn_num = conn.get("asn")
            return ProviderIPObservation(
                provider=name,
                path_type=path_type,
                ip=ip,
                ip_version=_ip_version(ip),
                country_code=j.get("country_code"),
                country_name=j.get("country"),
                region=j.get("region"),
                city=j.get("city"),
                timezone=tz.get("id") if isinstance(tz, dict) else None,
                asn=f"AS{asn_num}" if asn_num else None,
                org=conn.get("org"),
                isp=conn.get("isp"),
                rtt_ms=rtt_ms,
                raw=j,
            )

        if name == "ident_v6":
            ip = j.get("ip")
            asn_num = j.get("asn")
            return ProviderIPObservation(
                provider=name,
                path_type=path_type,
                ip=ip,
                ip_version=_ip_version(ip),
                country_code=j.get("cc"),
                country_name=j.get("country"),
                city=j.get("city"),
                timezone=j.get("tz"),
                asn=f"AS{asn_num}" if asn_num else None,
                org=j.get("aso"),
                rtt_ms=rtt_ms,
                raw=j,
            )

        # Generic JSON echo server (e.g., optional self-hosted VPS echo)
        ip = j.get("ip") or j.get("client_ip")
        return ProviderIPObservation(
            provider=name, path_type=path_type, ip=ip, ip_version=_ip_version(ip), rtt_ms=rtt_ms, raw=j
        )
    except Exception as e:
        return ProviderIPObservation(
            provider=name,
            path_type=path_type,
            rtt_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            error=f"{type(e).__name__}: {str(e)[:120]}",
        )


def _format_proxy_url(proxy_server: Optional[str]) -> Optional[str]:
    if not proxy_server:
        return None
    raw = proxy_server.strip()
    # Handle Windows format like "http=127.0.0.1:10809;https=127.0.0.1:10809"
    if ";" in raw or "=" in raw:
        parts = dict(p.split("=", 1) for p in raw.split(";") if "=" in p)
        chosen = parts.get("https") or parts.get("http") or next(iter(parts.values()), "")
        raw = chosen.strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    return raw


async def probe_external_ips(
    config: WAIConfig,
    system_proxy_server: Optional[str] = None,
) -> list[ProviderIPObservation]:
    """
    Runs parallel multi-source IPv4 + IPv6 probes.
    When a Windows/env system proxy is detected, also runs a Direct-vs-Proxy
    differential test (direct socket bypassing proxy vs explicit proxy) to prove
    whether non-proxy-aware traffic leaks outside the proxy!
    """
    timeout = httpx.Timeout(config.probe_timeout)
    headers = {"User-Agent": "WAI-Verifier/1.0"}
    results: list[ProviderIPObservation] = []

    v4_targets = list(IPV4_ENDPOINTS)
    if config.ipv4_echo_url:
        v4_targets.append(("vps_echo_v4", config.ipv4_echo_url))

    v6_targets = list(IPV6_ENDPOINTS)
    if config.ipv6_echo_url:
        v6_targets.append(("vps_echo_v6", config.ipv6_echo_url))

    # 1. Default path (follows env proxy if set) + IPv6 probes
    async with httpx.AsyncClient(timeout=timeout, headers=headers, trust_env=True) as default_client:
        tasks = [
            _probe_one(default_client, name, url, "default", config.ipinfo_token)
            for name, url in v4_targets
        ] + [
            _probe_one(default_client, name, url, "ipv6", config.ipinfo_token)
            for name, url in v6_targets
        ]
        results.extend(await asyncio.gather(*tasks))

    # 2. Direct-vs-Proxy Differential Test!
    # Always probe direct socket (trust_env=False) on ipify_v4 + cloudflare_v4
    async with httpx.AsyncClient(timeout=timeout, headers=headers, trust_env=False) as direct_client:
        direct_tasks = [
            _probe_one(direct_client, "ipify_v4", "https://api4.ipify.org?format=json", "direct"),
            _probe_one(direct_client, "cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace", "direct"),
        ]
        results.extend(await asyncio.gather(*direct_tasks))

    proxy_url = _format_proxy_url(system_proxy_server)
    if proxy_url:
        try:
            async with httpx.AsyncClient(timeout=timeout, headers=headers, proxy=proxy_url, trust_env=False) as proxy_client:
                proxy_tasks = [
                    _probe_one(proxy_client, "ipify_v4", "https://api4.ipify.org?format=json", "proxy"),
                    _probe_one(proxy_client, "cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace", "proxy"),
                ]
                results.extend(await asyncio.gather(*proxy_tasks))
        except Exception as e:
            results.append(
                ProviderIPObservation(
                    provider="system_proxy_probe",
                    path_type="proxy",
                    error=f"Proxy probe ({proxy_url}) failed: {e}",
                )
            )

    return results
