from __future__ import annotations

import ipaddress
import time
from typing import Any, Optional

import httpx

from ..config import (
    DATA_DIR,
    HOSTING_VPN_KEYWORDS,
    RIPESTAT_ASN_OVERVIEW_URL,
    RIPESTAT_NETINFO_URL,
    TOR_EXIT_LIST_URL,
    WAIConfig,
)
from ..models import IPIntelSummary, ProviderIPObservation


_TOR_CACHE_MEM: tuple[float, set[str]] = (0.0, set())


async def _get_tor_exit_set(config: WAIConfig, client: httpx.AsyncClient) -> set[str]:
    """Fetch official Tor exit node list strictly into RAM (zero disk writes)."""
    global _TOR_CACHE_MEM
    now = time.time()
    cached_at, exits = _TOR_CACHE_MEM
    if exits and (now - cached_at) < config.tor_cache_ttl_seconds:
        return exits

    try:
        resp = await client.get(TOR_EXIT_LIST_URL)
        if resp.status_code == 200 and len(resp.text) > 1000:
            exits = {
                line.strip()
                for line in resp.text.splitlines()
                if line.strip() and not line.startswith("#")
            }
            _TOR_CACHE_MEM = (now, exits)
            return exits
    except Exception:
        pass
    return exits


async def lookup_ip_intel(
    ip: str,
    config: WAIConfig,
    existing_observations: Optional[list[ProviderIPObservation]] = None,
) -> IPIntelSummary:
    """
    Multi-source IP intelligence enrichment for any IPv4/IPv6 address:
      - RIPEstat BGP network-info + as-overview (authoritative ASN & prefix)
      - Official Tor Project bulk exit list
      - ipinfo.io + ipwho.is (GeoIP, org, ISP, security hints)
      - Optional IPQualityScore if WAI_IPQS_KEY is configured
      - Flags conflicts between independent sources honestly.
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return IPIntelSummary(ip=ip, network_type="Invalid")

    summary = IPIntelSummary(ip=ip, ip_version=ip_obj.version)
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
        summary.network_type = "Private/Local"
        summary.signals.append("RFC1918 / Loopback / Link-Local address")
        return summary

    countries: dict[str, str] = {}
    asns: dict[str, str] = {}
    orgs: list[str] = []

    # Incorporate already-collected observations for this exact IP
    for obs in existing_observations or []:
        if obs.ip == ip and not obs.error:
            summary.sources_consulted.append(obs.provider)
            if obs.country_code:
                countries[obs.provider] = obs.country_code.upper()
            if obs.country_name and not summary.country_name:
                summary.country_name = obs.country_name
            if obs.region and not summary.region:
                summary.region = obs.region
            if obs.city and not summary.city:
                summary.city = obs.city
            if obs.timezone and not summary.timezone:
                summary.timezone = obs.timezone
            if obs.asn:
                asns[obs.provider] = obs.asn.upper()
            if obs.org:
                orgs.append(obs.org)
            if obs.isp and obs.isp != obs.org:
                orgs.append(obs.isp)

    timeout = httpx.Timeout(config.probe_timeout)
    async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": "WAI-Verifier/1.0"}) as client:
        # 1. Tor exit check
        tor_exits = await _get_tor_exit_set(config, client)
        if tor_exits:
            summary.sources_consulted.append("tor_exit_list")
            if ip in tor_exits:
                summary.is_tor_exit = True
                summary.is_vpn_or_proxy_suspected = True
                summary.signals.append("IP appears in official Tor Project exit node list")

        # 2. RIPEstat BGP network-info (authoritative prefix & ASN)
        try:
            r = await client.get(RIPESTAT_NETINFO_URL, params={"resource": ip})
            if r.status_code == 200:
                data = (r.json() or {}).get("data") or {}
                summary.sources_consulted.append("ripestat")
                if data.get("prefix"):
                    summary.prefix = str(data["prefix"])
                asn_list = data.get("asns") or []
                if asn_list:
                    asn_code = f"AS{asn_list[0]}"
                    asns["ripestat"] = asn_code
                    summary.asn = asn_code
                    # Fetch ASN holder name
                    r2 = await client.get(RIPESTAT_ASN_OVERVIEW_URL, params={"resource": asn_code})
                    if r2.status_code == 200:
                        holder = ((r2.json() or {}).get("data") or {}).get("holder")
                        if holder:
                            summary.asn_holder = str(holder)
                            orgs.append(str(holder))
        except Exception:
            pass

        # 3. Query ipwho.is & ipinfo for this specific IP if not already observed (e.g. server_peer or DNS resolver IP)
        if "ipwhois" not in countries:
            try:
                r = await client.get(f"https://ipwho.is/{ip}")
                if r.status_code == 200:
                    j: dict[str, Any] = r.json()
                    if j.get("success") is not False:
                        summary.sources_consulted.append("ipwhois")
                        if j.get("country_code"):
                            countries["ipwhois"] = str(j["country_code"]).upper()
                        summary.country_name = summary.country_name or j.get("country")
                        summary.region = summary.region or j.get("region")
                        summary.city = summary.city or j.get("city")
                        tz = j.get("timezone") or {}
                        if isinstance(tz, dict) and tz.get("id") and not summary.timezone:
                            summary.timezone = tz["id"]
                        conn = j.get("connection") or {}
                        if conn.get("asn"):
                            asns["ipwhois"] = f"AS{conn['asn']}"
                        if conn.get("org"):
                            orgs.append(str(conn["org"]))
                        if conn.get("isp"):
                            orgs.append(str(conn["isp"]))
            except Exception:
                pass

        if "ipinfo" not in countries:
            try:
                url = f"https://ipinfo.io/{ip}/json"
                if config.ipinfo_token:
                    url += f"?token={config.ipinfo_token}"
                r = await client.get(url)
                if r.status_code == 200:
                    j = r.json()
                    if not j.get("bogon"):
                        summary.sources_consulted.append("ipinfo")
                        if j.get("country"):
                            countries["ipinfo"] = str(j["country"]).upper()
                        summary.region = summary.region or j.get("region")
                        summary.city = summary.city or j.get("city")
                        summary.timezone = summary.timezone or j.get("timezone")
                        org_str = str(j.get("org") or "")
                        if org_str.startswith("AS"):
                            asns["ipinfo"] = org_str.split()[0]
                        if org_str:
                            orgs.append(org_str)
            except Exception:
                pass

        # 4. Optional IPQualityScore if user supplied WAI_IPQS_KEY
        if config.ipqs_key:
            try:
                r = await client.get(
                    f"https://ipqualityscore.com/api/json/ip/{config.ipqs_key}/{ip}",
                    params={"strictness": 1, "allow_public_access_points": "true"},
                )
                if r.status_code == 200:
                    j = r.json()
                    if j.get("success"):
                        summary.sources_consulted.append("ipqs")
                        if j.get("vpn") or j.get("active_vpn"):
                            summary.is_vpn_or_proxy_suspected = True
                            summary.signals.append("IPQualityScore flagged active/commercial VPN")
                        if j.get("proxy"):
                            summary.is_vpn_or_proxy_suspected = True
                            summary.signals.append("IPQualityScore flagged proxy")
                        if j.get("tor"):
                            summary.is_tor_exit = True
                            summary.is_vpn_or_proxy_suspected = True
                            summary.signals.append("IPQualityScore flagged Tor")
            except Exception:
                pass

    # Deduplicate sources
    summary.sources_consulted = sorted(set(summary.sources_consulted))

    # Reconcile country & ASN across providers, recording any conflict
    unique_countries = sorted(set(countries.values()))
    if unique_countries:
        # Majority vote if >1 provider, else first
        summary.country_code = max(unique_countries, key=lambda c: list(countries.values()).count(c))
        if len(unique_countries) > 1:
            detail = ", ".join(f"{p}={c}" for p, c in countries.items())
            summary.conflicts.append(f"GeoIP country conflict across providers for {ip}: {detail}")

    unique_asns = sorted(set(asns.values()))
    if unique_asns:
        summary.asn = asns.get("ripestat") or unique_asns[0]
        if len(unique_asns) > 1:
            detail = ", ".join(f"{p}={a}" for p, a in asns.items())
            summary.conflicts.append(f"ASN mismatch across providers for {ip}: {detail}")

    if not summary.asn_holder and orgs:
        summary.asn_holder = orgs[0]

    # Hosting / Datacenter / Commercial VPN classification via ASN holder + ISP/org text
    combined_org = " | ".join(orgs).lower()
    matched_kw = [kw for kw in HOSTING_VPN_KEYWORDS if kw in combined_org]
    if matched_kw:
        summary.is_hosting_or_datacenter = True
        summary.is_vpn_or_proxy_suspected = True
        summary.signals.append(f"ASN/Org matches hosting/VPN keyword(s): {', '.join(matched_kw[:4])}")

    if summary.is_tor_exit:
        summary.network_type = "Tor Exit Node"
    elif summary.is_hosting_or_datacenter:
        summary.network_type = "Hosting / Datacenter / VPN"
    elif summary.is_vpn_or_proxy_suspected:
        summary.network_type = "VPN / Proxy Suspected"
    elif summary.asn:
        summary.network_type = "Residential / ISP / Enterprise"
    else:
        summary.network_type = "Unknown"

    return summary
