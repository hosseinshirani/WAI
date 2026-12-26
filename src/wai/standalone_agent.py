#!/usr/bin/env python3
"""
WAI Standalone Deep-OS Endpoint Agent (Zero External Dependencies — Python 3.9+ Stdlib Only!)
Works on Windows and Linux without `pip install`.
Collects:
  - OS network adapters, VPN/TUN interfaces, default routes, split-tunnel indicators, DNS, proxy
  - Multi-provider IPv4 + IPv6 + Direct-vs-Proxy differential probes
  - RFC 5389 Raw UDP STUN egress IP check (catches TCP-only proxy UDP leaks)
  - Live external DNS leak oracle (bash.ws)
And pushes evidence straight to your self-hosted WAI web app (`POST /api/agent/submit`).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
import platform
import random
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_SERVER = "__WAI_DEFAULT_SERVER__"

VPN_KEYWORDS = (
    "wintun", "wireguard", "tap-windows", "openvpn", "sing-box", "singbox",
    "v2ray", "nekoray", "nekobox", "clash", "mihomo", "hiddify", "tailscale",
    "zerotier", "anyconnect", "fortinet", "fortissl", "globalprotect", "nordlynx",
    "mullvad", "proton", "warp", "outline", "amnezia", "tun", "utun", "wg0", "ppp",
)

IPV4_URLS = (
    ("ipify_v4", "https://api4.ipify.org?format=json"),
    ("cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace"),
    ("ipinfo", "https://ipinfo.io/json"),
    ("ipwhois", "https://ipwho.is/"),
)

IPV6_URLS = (
    ("ipify_v6", "https://api6.ipify.org?format=json"),
    ("cloudflare_v6", "https://[2606:4700:4700::1111]/cdn-cgi/trace"),
    ("ident_v6", "https://v6.ident.me/json"),
)

STUN_SERVERS = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
)

KNOWN_PUBLIC_DNS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "94.140.14.14": "AdGuard",
}

WIN_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$adapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, ifIndex
$ipAddrs = Get-NetIPAddress | Select-Object InterfaceIndex, IPAddress, AddressFamily
$dnsAll = Get-DnsClientServerAddress | Select-Object InterfaceIndex, ServerAddresses, AddressFamily
$ifaces = Get-NetIPInterface | Select-Object InterfaceIndex, NlMtu
$routesV4 = Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') } | Select-Object DestinationPrefix, NextHop, ifIndex, InterfaceAlias, RouteMetric
$routesV6 = Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -in @('::/0','::/1','8000::/1') } | Select-Object DestinationPrefix, NextHop, ifIndex, InterfaceAlias, RouteMetric
$proxyKey = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
[PSCustomObject]@{
  adapters=@($adapters); ip_addrs=@($ipAddrs); dns_all=@($dnsAll); ifaces=@($ifaces);
  routes_v4=@($routesV4); routes_v6=@($routesV6);
  proxy_enable=[bool]$proxyKey.ProxyEnable; proxy_server=[string]$proxyKey.ProxyServer
} | ConvertTo-Json -Depth 5 -Compress
""".strip()


def _ip_ver(ip_str: str | None) -> int | None:
    if not ip_str:
        return None
    try:
        return ipaddress.ip_address(ip_str.strip()).version
    except ValueError:
        return None


def _is_priv(ip_str: str) -> bool:
    try:
        o = ipaddress.ip_address(ip_str.strip())
        return o.is_private or o.is_loopback or o.is_link_local
    except ValueError:
        return False


def _match_vpn(name: str, desc: str) -> str | None:
    h = f"{name} {desc}".lower()
    for kw in VPN_KEYWORDS:
        if kw in h:
            return kw
    return None


def _env_proxies() -> dict[str, str]:
    return {k: os.environ[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") if os.environ.get(k)}


def collect_os() -> dict:
    sys_name = platform.system().lower()
    snap = {
        "collected": True,
        "os_name": f"{platform.system()} {platform.release()}",
        "hostname": socket.gethostname(),
        "adapters": [],
        "active_vpn_adapters": [],
        "default_ipv4_routes": [],
        "default_ipv6_routes": [],
        "split_tunnel_suspected": False,
        "split_tunnel_reasons": [],
        "system_proxy_enabled": False,
        "system_proxy_server": None,
        "env_proxies": _env_proxies(),
        "dns_servers": [],
        "error": None,
    }
    if sys_name == "windows":
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", WIN_PS],
                capture_output=True, text=True, timeout=12, encoding="utf-8", errors="replace",
            )
            raw = json.loads(proc.stdout)
        except Exception as e:
            snap["collected"] = False
            snap["error"] = str(e)
            return snap

        snap["system_proxy_enabled"] = bool(raw.get("proxy_enable"))
        pserv = str(raw.get("proxy_server") or "").strip()
        snap["system_proxy_server"] = pserv or None

        v4_if, v6_if, dns_if, mtu_if = {}, {}, {}, {}
        for x in raw.get("ip_addrs") or []:
            idx, addr, fam = x.get("InterfaceIndex"), str(x.get("IPAddress") or ""), x.get("AddressFamily")
            if idx is None or not addr:
                continue
            if fam in (2, "IPv4"):
                v4_if.setdefault(int(idx), []).append(addr)
            elif fam in (23, "IPv6") and not addr.startswith("fe80:"):
                v6_if.setdefault(int(idx), []).append(addr)
        for x in raw.get("dns_all") or []:
            idx, srvs = x.get("InterfaceIndex"), x.get("ServerAddresses") or []
            if isinstance(srvs, str):
                srvs = [srvs]
            if idx is not None:
                for s in srvs:
                    s = str(s).strip()
                    if s and not s.startswith("fec0:"):
                        dns_if.setdefault(int(idx), []).append(s)
        for x in raw.get("ifaces") or []:
            if x.get("InterfaceIndex") is not None and x.get("NlMtu") is not None:
                mtu_if.setdefault(int(x["InterfaceIndex"]), int(x["NlMtu"]))

        vpn_ids, up_ids = set(), set()
        for ad in raw.get("adapters") or []:
            name, desc, status = str(ad.get("Name") or ""), str(ad.get("InterfaceDescription") or ""), str(ad.get("Status") or "")
            idx = int(ad["ifIndex"]) if ad.get("ifIndex") is not None else None
            sig = _match_vpn(name, desc)
            is_up = status.lower() == "up"
            dlist = sorted(set(dns_if.get(idx, []))) if idx is not None else []
            if is_up:
                if idx is not None:
                    up_ids.add(idx)
                for d in dlist:
                    if d not in snap["dns_servers"]:
                        snap["dns_servers"].append(d)
                if sig:
                    snap["active_vpn_adapters"].append(f"{name} ({desc})" if desc else name)
                    if idx is not None:
                        vpn_ids.add(idx)
            snap["adapters"].append({
                "name": name, "description": desc, "status": status, "if_index": idx,
                "mtu": mtu_if.get(idx) if idx is not None else None,
                "ipv4_addresses": v4_if.get(idx, []) if idx is not None else [],
                "ipv6_addresses": v6_if.get(idx, []) if idx is not None else [],
                "dns_servers": dlist, "is_vpn_adapter": sig is not None, "matched_signature": sig,
            })

        def parse_routes(items, fam):
            out = [{
                "destination_prefix": str(r.get("DestinationPrefix") or ""),
                "next_hop": str(r.get("NextHop") or ""),
                "if_index": int(r["ifIndex"]) if r.get("ifIndex") is not None else None,
                "interface_alias": str(r.get("InterfaceAlias") or ""),
                "route_metric": int(r["RouteMetric"]) if r.get("RouteMetric") is not None else None,
                "address_family": fam,
            } for r in (items or [])]
            out.sort(key=lambda r: r["route_metric"] if r["route_metric"] is not None else 99999)
            return out

        snap["default_ipv4_routes"] = parse_routes(raw.get("routes_v4"), "IPv4")
        snap["default_ipv6_routes"] = parse_routes(raw.get("routes_v6"), "IPv6")

        has_vpn_v4 = any(r["if_index"] in vpn_ids for r in snap["default_ipv4_routes"])
        has_non_v4 = any(r["if_index"] not in vpn_ids and r["if_index"] in up_ids for r in snap["default_ipv4_routes"])
        has_vpn_v6 = any(r["if_index"] in vpn_ids for r in snap["default_ipv6_routes"])
        has_non_v6 = any(r["if_index"] not in vpn_ids and r["if_index"] in up_ids for r in snap["default_ipv6_routes"])
        if snap["active_vpn_adapters"]:
            if not has_vpn_v4:
                snap["split_tunnel_suspected"] = True
                snap["split_tunnel_reasons"].append("Active VPN adapter found, but no IPv4 default route points through it.")
            if has_vpn_v4 and has_non_v6 and not has_vpn_v6:
                snap["split_tunnel_suspected"] = True
                snap["split_tunnel_reasons"].append("IPv4 routes through VPN, but IPv6 default route exits via non-VPN interface.")
        if snap["system_proxy_enabled"] and not snap["active_vpn_adapters"]:
            snap["split_tunnel_suspected"] = True
            snap["split_tunnel_reasons"].append(f"System proxy enabled ({snap['system_proxy_server']}) without full-tunnel TUN adapter.")
        return snap

    # Linux / macOS inspection
    try:
        for line in open("/etc/resolv.conf", encoding="utf-8", errors="ignore"):
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2 and parts[1] not in snap["dns_servers"]:
                    snap["dns_servers"].append(parts[1])
    except OSError:
        pass
    try:
        out = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip()
                sig = _match_vpn(name, line)
                is_up = "UP" in line
                if sig and is_up:
                    snap["active_vpn_adapters"].append(name)
                snap["adapters"].append({"name": name, "status": "Up" if is_up else "Down", "is_vpn_adapter": sig is not None, "matched_signature": sig})
    except Exception:
        pass
    try:
        rt = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
        for line in rt.splitlines():
            toks = line.split()
            dev = toks[toks.index("dev") + 1] if "dev" in toks else ""
            via = toks[toks.index("via") + 1] if "via" in toks else "0.0.0.0"
            snap["default_ipv4_routes"].append({"destination_prefix": "0.0.0.0/0", "next_hop": via, "interface_alias": dev, "address_family": "IPv4"})
    except Exception:
        pass
    return snap


def _probe_url(name: str, url: str, path_type: str, proxy_url: str | None = None, bypass_proxy: bool = False) -> dict:
    t0 = time.perf_counter()
    handlers = []
    if bypass_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    elif proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "WAI-StandaloneAgent/1.0"})
    try:
        with opener.open(req, timeout=6.5) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        if "cdn-cgi/trace" in url:
            kv = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
            ip = kv.get("ip")
            return {"provider": name, "path_type": path_type, "ip": ip, "ip_version": _ip_ver(ip), "country_code": kv.get("loc"), "colo": kv.get("colo"), "rtt_ms": rtt, "raw": kv}
        j = json.loads(text)
        ip = j.get("ip")
        obs = {"provider": name, "path_type": path_type, "ip": ip, "ip_version": _ip_ver(ip), "rtt_ms": rtt, "raw": j}
        if name == "ipinfo":
            org = str(j.get("org") or "")
            obs.update({"country_code": j.get("country"), "region": j.get("region"), "city": j.get("city"), "timezone": j.get("timezone"), "asn": org.split()[0] if org.startswith("AS") else None, "org": org or None})
        elif name == "ipwhois" and j.get("success") is not False:
            conn = j.get("connection") or {}
            tz = j.get("timezone") or {}
            obs.update({"country_code": j.get("country_code"), "country_name": j.get("country"), "region": j.get("region"), "city": j.get("city"), "timezone": tz.get("id") if isinstance(tz, dict) else None, "asn": f"AS{conn['asn']}" if conn.get("asn") else None, "org": conn.get("org"), "isp": conn.get("isp")})
        elif name == "ident_v6":
            obs.update({"country_code": j.get("cc"), "country_name": j.get("country"), "city": j.get("city"), "asn": f"AS{j['asn']}" if j.get("asn") else None, "org": j.get("aso")})
        return obs
    except Exception as e:
        return {"provider": name, "path_type": path_type, "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": f"{type(e).__name__}: {str(e)[:100]}"}


def _stun_probe(host: str, port: int) -> dict:
    label = f"{host}:{port}"
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3.5)
    try:
        tx = os.urandom(12)
        s.sendto(struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, tx), (host, port))
        data, _ = s.recvfrom(2048)
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        if len(data) >= 20:
            off, end = 20, min(len(data), 20 + struct.unpack("!H", data[2:4])[0])
            while off + 4 <= end:
                at, al = struct.unpack("!HH", data[off : off + 4])
                off += 4
                val = data[off : off + al]
                off += (al + 3) & ~3
                if at == 0x0020 and len(val) >= 8 and val[1] == 0x01:
                    xp = struct.unpack("!H", val[2:4])[0] ^ (0x2112A442 >> 16)
                    xi = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
                    return {"server": label, "public_ip": str(ipaddress.IPv4Address(xi)), "public_port": xp, "rtt_ms": rtt}
        return {"server": label, "rtt_ms": rtt, "error": "No mapped address"}
    except Exception as e:
        return {"server": label, "rtt_ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": str(e)[:100]}
    finally:
        s.close()


def _dns_oracle(os_dns: list[str]) -> dict:
    resolvers = [{"ip": ip, "source": "os_config", "org": KNOWN_PUBLIC_DNS.get(ip), "is_private": _is_priv(ip), "is_public_resolver": ip in KNOWN_PUBLIC_DNS} for ip in os_dns]
    methods = ["os_dns_config"] if os_dns else []
    tid = str(random.SystemRandom().randint(1000000, 9999999))
    with ThreadPoolExecutor(max_workers=6) as ex:
        list(ex.map(lambda i: _safe_resolve(f"{i}.{tid}.bash.ws"), range(1, 7)))
    err = None
    try:
        req = urllib.request.Request(f"https://bash.ws/dnsleak/test/{tid}?json", headers={"User-Agent": "WAI-StandaloneAgent/1.0"})
        with urllib.request.urlopen(req, timeout=6.5) as resp:
            items = json.loads(resp.read().decode("utf-8"))
        seen = set()
        for it in items:
            if it.get("type") == "dns" and it.get("ip") and it["ip"] not in seen:
                seen.add(it["ip"])
                ip = it["ip"]
                resolvers.append({"ip": ip, "source": "external_oracle", "country_code": (it.get("country") or "").upper() or None, "org": it.get("asn"), "is_private": _is_priv(ip), "is_public_resolver": ip in KNOWN_PUBLIC_DNS})
        if seen:
            methods.append("external_dns_oracle")
    except Exception as e:
        err = str(e)[:120]
    return {"tested": bool(methods), "method": " + ".join(methods) if methods else "none", "resolvers": resolvers, "leak_suspected": False, "reasons": [], "error": err}


def _safe_resolve(host: str) -> None:
    try:
        socket.getaddrinfo(host, 80)
    except OSError:
        pass


def _fmt_proxy(raw: str | None) -> str | None:
    if not raw:
        return None
    s = raw.strip()
    if ";" in s or "=" in s:
        parts = dict(p.split("=", 1) for p in s.split(";") if "=" in p)
        s = (parts.get("https") or parts.get("http") or next(iter(parts.values()), "")).strip()
    return f"http://{s}" if s and "://" not in s else (s or None)


def run_agent(server: str, token: str, label: str, country: str | None, provider: str | None, asn: str | None) -> None:
    print(f"[WAI Agent] Inspecting {label} ({platform.system()} {platform.release()})...")
    os_snap = collect_os()
    proxy_url = _fmt_proxy(os_snap["system_proxy_server"]) if os_snap["system_proxy_enabled"] else None

    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(_probe_url, n, u, "default") for n, u in IPV4_URLS]
        futs += [ex.submit(_probe_url, n, u, "ipv6") for n, u in IPV6_URLS]
        futs += [ex.submit(_probe_url, "ipify_v4", "https://api4.ipify.org?format=json", "direct", None, True)]
        futs += [ex.submit(_probe_url, "cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace", "direct", None, True)]
        if proxy_url:
            futs += [ex.submit(_probe_url, "ipify_v4", "https://api4.ipify.org?format=json", "proxy", proxy_url, False)]
            futs += [ex.submit(_probe_url, "cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace", "proxy", proxy_url, False)]
        stun_futs = [ex.submit(_stun_probe, h, p) for h, p in STUN_SERVERS]
        dns_fut = ex.submit(_dns_oracle, os_snap["dns_servers"])

        ip_obs = [f.result() for f in futs]
        udp_stun = [f.result() for f in stun_futs]
        dns_rep = dns_fut.result()

    payload = {
        "machine_label": label,
        "claimed_vpn": {"expected_country": country, "expected_provider": provider, "expected_asn": asn} if any([country, provider, asn]) else None,
        "os_snapshot": os_snap,
        "ip_observations": ip_obs,
        "udp_stun": udp_stun,
        "dns_report": dns_rep,
    }

    url = server.rstrip("/") + "/api/agent/submit"
    headers = {"Content-Type": "application/json", "User-Agent": "WAI-StandaloneAgent/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    print(f"[WAI Agent] Uploading evidence bundle to {url} ...")
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=25) as resp:
        rep = json.loads(resp.read().decode("utf-8"))

    print("\n" + "=" * 74)
    print(f"WAI VERDICT : {rep['overall_verdict']} (Confidence: {rep['overall_confidence']})")
    print(f"SUMMARY     : {rep['summary']}")
    print(f"IPv4 / UDP  : {rep.get('primary_ipv4')} | Direct={rep.get('direct_ipv4')} | Proxy={rep.get('proxy_ipv4')} | UDP={rep.get('udp_public_ip')}")
    print(f"REPORT ID   : {rep['report_id']}  (View live on {server.rstrip('/')}/)")
    print(f"SHA-256     : {rep['evidence_sha256']}")
    print("=" * 74)


def main() -> None:
    p = argparse.ArgumentParser(description="WAI Standalone Endpoint Agent (Zero Dependencies)")
    default_srv = DEFAULT_SERVER if not DEFAULT_SERVER.startswith("__WAI_") else "http://127.0.0.1:8787"
    p.add_argument("--server", default=default_srv, help=f"WAI server URL (default: {default_srv})")
    p.add_argument("--token", default=os.environ.get("WAI_API_TOKEN", ""), help="Bearer token if required")
    p.add_argument("--label", default=socket.gethostname(), help="Machine label shown in WAI dashboard")
    p.add_argument("--country", default=None, help="Optional claimed VPN country (e.g. DE)")
    p.add_argument("--provider", default=None, help="Optional claimed VPN provider")
    p.add_argument("--asn", default=None, help="Optional claimed ASN (e.g. AS24940)")
    p.add_argument("--watch", type=int, default=0, help="Repeat every N seconds (watchdog mode)")
    args = p.parse_args()

    try:
        while True:
            run_agent(args.server, args.token, args.label, args.country, args.provider, args.asn)
            if args.watch <= 0:
                break
            print(f"[WAI Agent] Watchdog sleeping {args.watch}s (Ctrl+C to stop)...")
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print("\nStopped.")
    except urllib.error.HTTPError as e:
        print(f"[ERROR] Server returned HTTP {e.code}: {e.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
