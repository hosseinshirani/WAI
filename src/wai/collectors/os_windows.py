from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
from typing import Any

from ..config import VPN_ADAPTER_KEYWORDS
from ..models import OSAdapterInfo, OSNetworkSnapshot, OSRouteEntry


# Strictly hardcoded read-only PowerShell inspection script (zero user input interpolation -> zero injection risk)
_WINDOWS_INSPECT_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$adapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, ifIndex, LinkSpeed
$ipAddrs = Get-NetIPAddress | Select-Object InterfaceIndex, IPAddress, AddressFamily
$dnsAll = Get-DnsClientServerAddress | Select-Object InterfaceIndex, ServerAddresses, AddressFamily
$ifaces = Get-NetIPInterface | Select-Object InterfaceIndex, AddressFamily, NlMtu, InterfaceMetric
$routesV4 = Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1') } | Select-Object DestinationPrefix, NextHop, ifIndex, InterfaceAlias, RouteMetric
$routesV6 = Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -in @('::/0', '::/1', '8000::/1') } | Select-Object DestinationPrefix, NextHop, ifIndex, InterfaceAlias, RouteMetric

$proxyKey = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$out = [PSCustomObject]@{
  adapters = @($adapters)
  ip_addrs = @($ipAddrs)
  dns_all  = @($dnsAll)
  ifaces   = @($ifaces)
  routes_v4 = @($routesV4)
  routes_v6 = @($routesV6)
  proxy_enable = [bool]$proxyKey.ProxyEnable
  proxy_server = [string]$proxyKey.ProxyServer
}
$out | ConvertTo-Json -Depth 5 -Compress
""".strip()


def _match_vpn_signature(name: str, desc: str) -> str | None:
    haystack = f"{name} {desc}".lower()
    for kw in VPN_ADAPTER_KEYWORDS:
        if kw in haystack:
            return kw
    return None


def _get_env_proxies() -> dict[str, str]:
    found: dict[str, str] = {}
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        val = os.environ.get(key)
        if val:
            found[key] = val
    return found


def _collect_windows() -> OSNetworkSnapshot:
    snap = OSNetworkSnapshot(
        collected=True,
        os_name=f"Windows {platform.release()}",
        hostname=socket.gethostname(),
        env_proxies=_get_env_proxies(),
    )

    try:
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": 12,
            "encoding": "utf-8",
            "errors": "replace",
        }
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window:
            kwargs["creationflags"] = create_no_window
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_INSPECT_PS],
            **kwargs,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            snap.collected = False
            snap.error = (proc.stderr or "PowerShell returned empty output").strip()[:300]
            return snap
        raw: dict[str, Any] = json.loads(proc.stdout)
    except Exception as e:
        snap.collected = False
        snap.error = f"Windows inspection failed: {e}"
        return snap

    snap.system_proxy_enabled = bool(raw.get("proxy_enable", False))
    pserv = str(raw.get("proxy_server") or "").strip()
    snap.system_proxy_server = pserv if pserv else None

    # Index IPs, DNS, MTU by InterfaceIndex
    v4_by_if: dict[int, list[str]] = {}
    v6_by_if: dict[int, list[str]] = {}
    for item in raw.get("ip_addrs") or []:
        idx = item.get("InterfaceIndex")
        addr = str(item.get("IPAddress") or "")
        fam = item.get("AddressFamily")
        if idx is None or not addr:
            continue
        if fam in (2, "IPv4"):
            v4_by_if.setdefault(int(idx), []).append(addr)
        elif fam in (23, "IPv6") and not addr.startswith("fe80:"):
            v6_by_if.setdefault(int(idx), []).append(addr)

    dns_by_if: dict[int, list[str]] = {}
    all_dns: list[str] = []
    for item in raw.get("dns_all") or []:
        idx = item.get("InterfaceIndex")
        servers = item.get("ServerAddresses") or []
        if isinstance(servers, str):
            servers = [servers]
        if idx is None:
            continue
        for s in servers:
            s_str = str(s).strip()
            if s_str and not s_str.startswith("fec0:"):
                dns_by_if.setdefault(int(idx), []).append(s_str)

    mtu_by_if: dict[int, int] = {}
    for item in raw.get("ifaces") or []:
        idx = item.get("InterfaceIndex")
        mtu = item.get("NlMtu")
        if idx is not None and mtu is not None and int(idx) not in mtu_by_if:
            mtu_by_if[int(idx)] = int(mtu)

    vpn_if_indices: set[int] = set()
    up_if_indices: set[int] = set()
    for ad in raw.get("adapters") or []:
        name = str(ad.get("Name") or "")
        desc = str(ad.get("InterfaceDescription") or "")
        status = str(ad.get("Status") or "")
        idx = int(ad["ifIndex"]) if ad.get("ifIndex") is not None else None
        sig = _match_vpn_signature(name, desc)
        is_vpn = sig is not None
        is_up = status.lower() == "up"

        dns_list = sorted(set(dns_by_if.get(idx, []))) if idx is not None else []
        if is_up:
            if idx is not None:
                up_if_indices.add(idx)
            for d in dns_list:
                if d not in all_dns:
                    all_dns.append(d)
            if is_vpn:
                snap.active_vpn_adapters.append(f"{name} ({desc})" if desc else name)
                if idx is not None:
                    vpn_if_indices.add(idx)

        snap.adapters.append(
            OSAdapterInfo(
                name=name,
                description=desc,
                status=status,
                if_index=idx,
                mtu=mtu_by_if.get(idx) if idx is not None else None,
                ipv4_addresses=v4_by_if.get(idx, []) if idx is not None else [],
                ipv6_addresses=v6_by_if.get(idx, []) if idx is not None else [],
                dns_servers=dns_list,
                is_vpn_adapter=is_vpn,
                matched_signature=sig,
            )
        )

    snap.dns_servers = all_dns

    # Parse default routes
    def _parse_routes(items: list[dict[str, Any]], family: str) -> list[OSRouteEntry]:
        out: list[OSRouteEntry] = []
        for r in items or []:
            out.append(
                OSRouteEntry(
                    destination_prefix=str(r.get("DestinationPrefix") or ""),
                    next_hop=str(r.get("NextHop") or ""),
                    if_index=int(r["ifIndex"]) if r.get("ifIndex") is not None else None,
                    interface_alias=str(r.get("InterfaceAlias") or ""),
                    route_metric=int(r["RouteMetric"]) if r.get("RouteMetric") is not None else None,
                    address_family=family,
                )
            )
        out.sort(key=lambda x: (x.route_metric if x.route_metric is not None else 99999))
        return out

    snap.default_ipv4_routes = _parse_routes(raw.get("routes_v4") or [], "IPv4")
    snap.default_ipv6_routes = _parse_routes(raw.get("routes_v6") or [], "IPv6")

    # Split-tunnel & routing consistency analysis
    has_vpn_v4 = any(r.if_index in vpn_if_indices for r in snap.default_ipv4_routes)
    has_non_vpn_v4 = any(r.if_index not in vpn_if_indices and r.if_index in up_if_indices for r in snap.default_ipv4_routes)
    has_vpn_v6 = any(r.if_index in vpn_if_indices for r in snap.default_ipv6_routes)
    has_non_vpn_v6 = any(r.if_index not in vpn_if_indices and r.if_index in up_if_indices for r in snap.default_ipv6_routes)

    if snap.active_vpn_adapters:
        if not has_vpn_v4:
            snap.split_tunnel_suspected = True
            snap.split_tunnel_reasons.append(
                "Active VPN adapter detected, but no IPv4 default route (0.0.0.0/0 or /1) points through the VPN interface."
            )
        elif has_vpn_v4 and has_non_vpn_v4:
            best_v4 = snap.default_ipv4_routes[0]
            if best_v4.if_index not in vpn_if_indices and not any(
                r.destination_prefix in ("0.0.0.0/1", "128.0.0.0/1") and r.if_index in vpn_if_indices
                for r in snap.default_ipv4_routes
            ):
                snap.split_tunnel_suspected = True
                snap.split_tunnel_reasons.append(
                    f"Lowest-metric IPv4 default route goes via non-VPN interface '{best_v4.interface_alias}' (metric={best_v4.route_metric})."
                )
        if has_vpn_v4 and has_non_vpn_v6 and not has_vpn_v6:
            snap.split_tunnel_suspected = True
            snap.split_tunnel_reasons.append(
                "IPv4 default traffic routes through VPN, but IPv6 default route (::/0) exits via a non-VPN adapter (IPv6 leak risk)."
            )

    if snap.system_proxy_enabled and not snap.active_vpn_adapters:
        snap.split_tunnel_suspected = True
        snap.split_tunnel_reasons.append(
            f"Windows System Proxy is enabled ({snap.system_proxy_server}) without a full-tunnel TUN adapter — non-proxy apps/UDP traffic may bypass the proxy."
        )

    return snap


def _collect_macos() -> OSNetworkSnapshot:
    snap = OSNetworkSnapshot(
        collected=True,
        os_name=f"macOS {platform.mac_ver()[0] or platform.release()}",
        hostname=socket.gethostname(),
        env_proxies=_get_env_proxies(),
    )

    # 1. Interfaces via `ifconfig`
    vpn_ifaces: set[str] = set()
    up_ifaces: set[str] = set()
    try:
        proc = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=6)
        if proc.returncode == 0:
            cur_name: str | None = None
            cur_up = False
            cur_mtu: int | None = None
            cur_v4: list[str] = []
            cur_v6: list[str] = []

            def _flush() -> None:
                if not cur_name:
                    return
                sig = _match_vpn_signature(cur_name, "")
                is_vpn = sig is not None
                if cur_up:
                    up_ifaces.add(cur_name)
                    if is_vpn and (cur_v4 or cur_v6):
                        vpn_ifaces.add(cur_name)
                        snap.active_vpn_adapters.append(cur_name)
                snap.adapters.append(
                    OSAdapterInfo(
                        name=cur_name,
                        status="Up" if cur_up else "Down",
                        mtu=cur_mtu,
                        ipv4_addresses=list(cur_v4),
                        ipv6_addresses=list(cur_v6),
                        is_vpn_adapter=is_vpn,
                        matched_signature=sig,
                    )
                )

            for line in proc.stdout.splitlines():
                if not line.startswith(("\t", " ")) and ":" in line:
                    _flush()
                    cur_name = line.split(":", 1)[0].strip()
                    cur_up = "<UP" in line or ",UP" in line
                    cur_mtu = None
                    if "mtu " in line:
                        try:
                            cur_mtu = int(line.split("mtu ", 1)[1].split()[0])
                        except ValueError:
                            pass
                    cur_v4, cur_v6 = [], []
                elif cur_name:
                    s = line.strip()
                    if s.startswith("inet "):
                        parts = s.split()
                        if len(parts) >= 2 and not parts[1].startswith("127."):
                            cur_v4.append(parts[1])
                    elif s.startswith("inet6 "):
                        parts = s.split()
                        if len(parts) >= 2 and not parts[1].startswith(("fe80:", "::1")):
                            cur_v6.append(parts[1].split("%")[0])
            _flush()
    except Exception:
        pass

    # 2. Default IPv4 & IPv6 routes via `netstat -rn`
    for fam_flag, fam_name, target_list in (
        ("-f", "IPv4", snap.default_ipv4_routes),
        ("-f", "IPv6", snap.default_ipv6_routes),
    ):
        inet_arg = "inet" if fam_name == "IPv4" else "inet6"
        try:
            proc = subprocess.run(["netstat", "-rn", fam_flag, inet_arg], capture_output=True, text=True, timeout=6)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    toks = line.split()
                    if len(toks) >= 4 and toks[0] in ("default", "0/1", "128.0/1", "::/1", "8000::/1"):
                        target_list.append(
                            OSRouteEntry(
                                destination_prefix="0.0.0.0/0" if (toks[0] == "default" and fam_name == "IPv4") else ("::/0" if toks[0] == "default" else toks[0]),
                                next_hop=toks[1],
                                interface_alias=toks[3],
                                address_family=fam_name,
                            )
                        )
        except Exception:
            pass

    # 3. DNS via `scutil --dns`
    try:
        proc = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                s = line.strip()
                if s.startswith("nameserver[") and ":" in s:
                    ip = s.split(":", 1)[1].strip()
                    if ip and ip not in snap.dns_servers:
                        snap.dns_servers.append(ip)
    except Exception:
        pass

    # 4. System proxy via `scutil --proxy`
    try:
        proc = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            kv: dict[str, str] = {}
            for line in proc.stdout.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kv[k.strip()] = v.strip()
            if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy"):
                snap.system_proxy_enabled = True
                snap.system_proxy_server = f"http://{kv['HTTPProxy']}:{kv.get('HTTPPort', '80')}"
            elif kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy"):
                snap.system_proxy_enabled = True
                snap.system_proxy_server = f"http://{kv['HTTPSProxy']}:{kv.get('HTTPSPort', '443')}"
            elif kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy"):
                snap.system_proxy_enabled = True
                snap.system_proxy_server = f"socks5://{kv['SOCKSProxy']}:{kv.get('SOCKSPort', '1080')}"
    except Exception:
        pass

    _evaluate_posix_split_tunnel(snap, vpn_ifaces)
    return snap


def _evaluate_posix_split_tunnel(snap: OSNetworkSnapshot, vpn_ifaces: set[str]) -> None:
    has_vpn_v4 = any(r.interface_alias in vpn_ifaces for r in snap.default_ipv4_routes)
    has_vpn_v6 = any(r.interface_alias in vpn_ifaces for r in snap.default_ipv6_routes)
    has_non_vpn_v6 = any(r.interface_alias not in vpn_ifaces for r in snap.default_ipv6_routes)

    if snap.active_vpn_adapters:
        if snap.default_ipv4_routes and not has_vpn_v4:
            snap.split_tunnel_suspected = True
            snap.split_tunnel_reasons.append(
                "Active VPN interface detected, but no IPv4 default route points through the VPN interface."
            )
        if has_vpn_v4 and has_non_vpn_v6 and not has_vpn_v6:
            snap.split_tunnel_suspected = True
            snap.split_tunnel_reasons.append(
                "IPv4 default traffic routes through VPN, but IPv6 default route exits via a non-VPN interface (IPv6 leak risk)."
            )
    if snap.system_proxy_enabled and not snap.active_vpn_adapters:
        snap.split_tunnel_suspected = True
        snap.split_tunnel_reasons.append(
            f"OS System Proxy is enabled ({snap.system_proxy_server}) without a full-tunnel TUN adapter."
        )


def _collect_linux_or_android() -> OSNetworkSnapshot:
    is_android = bool(os.environ.get("ANDROID_ROOT") or os.path.exists("/system/build.prop"))
    os_label = f"Android ({platform.release()})" if is_android else f"{platform.system()} {platform.release()}"
    snap = OSNetworkSnapshot(
        collected=True,
        os_name=os_label,
        hostname=socket.gethostname(),
        env_proxies=_get_env_proxies(),
    )

    # DNS from /etc/resolv.conf (Linux) + Android getprop
    try:
        resolv = open("/etc/resolv.conf", encoding="utf-8", errors="ignore").read().splitlines()
        for line in resolv:
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2 and parts[1] not in snap.dns_servers:
                    snap.dns_servers.append(parts[1])
    except OSError:
        pass

    if is_android:
        for prop in ("net.dns1", "net.dns2", "net.dns3", "net.dns4"):
            try:
                p = subprocess.run(["getprop", prop], capture_output=True, text=True, timeout=3)
                ip = p.stdout.strip()
                if ip and ip not in snap.dns_servers:
                    snap.dns_servers.append(ip)
            except Exception:
                break

    # Interfaces via `ip -o link`
    vpn_ifaces: set[str] = set()
    try:
        proc = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split(":")
                if len(parts) >= 2:
                    name = parts[1].strip().split("@")[0]
                    sig = _match_vpn_signature(name, line)
                    is_up = "UP" in line
                    if sig and is_up:
                        vpn_ifaces.add(name)
                        snap.active_vpn_adapters.append(name)
                    snap.adapters.append(
                        OSAdapterInfo(name=name, status="Up" if is_up else "Down", is_vpn_adapter=sig is not None, matched_signature=sig)
                    )
    except Exception:
        pass

    # Default IPv4 & IPv6 routes via `ip -4/-6 route`
    for flag, fam, target_list in (
        ("-4", "IPv4", snap.default_ipv4_routes),
        ("-6", "IPv6", snap.default_ipv6_routes),
    ):
        try:
            proc = subprocess.run(["ip", flag, "route", "show"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    toks = line.split()
                    if not toks or toks[0] not in ("default", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"):
                        continue
                    dev = toks[toks.index("dev") + 1] if "dev" in toks and toks.index("dev") + 1 < len(toks) else ""
                    via = toks[toks.index("via") + 1] if "via" in toks and toks.index("via") + 1 < len(toks) else "0.0.0.0"
                    metric = None
                    if "metric" in toks and toks.index("metric") + 1 < len(toks):
                        try:
                            metric = int(toks[toks.index("metric") + 1])
                        except ValueError:
                            pass
                    target_list.append(
                        OSRouteEntry(
                            destination_prefix="0.0.0.0/0" if (toks[0] == "default" and fam == "IPv4") else ("::/0" if toks[0] == "default" else toks[0]),
                            next_hop=via,
                            interface_alias=dev,
                            route_metric=metric,
                            address_family=fam,
                        )
                    )
        except Exception:
            pass

    _evaluate_posix_split_tunnel(snap, vpn_ifaces)
    return snap


def collect_os_network() -> OSNetworkSnapshot:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return _collect_windows()
    if sys_name == "darwin":
        return _collect_macos()
    return _collect_linux_or_android()
