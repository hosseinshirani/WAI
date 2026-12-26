from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import platform
import sys
from typing import Optional


def _resolve_bundle_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parents[2]


def _resolve_data_dir() -> Path:
    env_dir = os.environ.get("WAI_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if getattr(sys, "frozen", False):
        sys_name = platform.system().lower()
        if sys_name == "windows":
            base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
            return base / "WAI"
        if sys_name == "darwin":
            return Path.home() / "Library" / "Application Support" / "WAI"
        xdg = os.environ.get("XDG_DATA_HOME", "").strip()
        return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "wai"
    return Path(__file__).resolve().parents[2] / "data"


PROJECT_ROOT = _resolve_bundle_root()
DATA_DIR = _resolve_data_dir()
WEB_DIR = PROJECT_ROOT / "web"

# Strictly allowlisted external probe endpoints (SSRF prevention — never accept arbitrary URLs!)
IPV4_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("ipify_v4", "https://api4.ipify.org?format=json"),
    ("cloudflare_v4", "https://1.1.1.1/cdn-cgi/trace"),
    ("ipinfo", "https://ipinfo.io/json"),
    ("ipwhois", "https://ipwho.is/"),
)

IPV6_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("ipify_v6", "https://api6.ipify.org?format=json"),
    ("cloudflare_v6", "https://[2606:4700:4700::1111]/cdn-cgi/trace"),
    ("ident_v6", "https://v6.ident.me/json"),
)

STUN_SERVERS: tuple[tuple[str, int], ...] = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
)

TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"
RIPESTAT_NETINFO_URL = "https://stat.ripe.net/data/network-info/data.json"
RIPESTAT_ASN_OVERVIEW_URL = "https://stat.ripe.net/data/as-overview/data.json"

# Known hosting / datacenter / commercial VPN ASN keywords (probabilistic signal, never sole verdict)
HOSTING_VPN_KEYWORDS: tuple[str, ...] = (
    "hetzner", "digitalocean", "ovh", "amazon", "aws", "google cloud", "microsoft azure",
    "linode", "akamai", "vultr", "contabo", "scaleway", "oracle cloud", "cloudflare",
    "mullvad", "proton", "nordvpn", "expressvpn", "surfshark", "m247", "datacamp",
    "tzulo", "leaseweb", "choopa", "frantech", "buyvm", "arvan", "hetzner online",
    "privax", "cyberghost", "pia", "private internet access", "ivpn", "windscribe",
    "fly.io", "upcloud", "ionos", "kamatera", "dedipath", "psychz", "quadranet",
    "zenlayer", "gcore", "g-core", "hostinger", "racknerd", "serverius", "nforce",
    "hosting", "datacenter", "data center", "colocation", "vps", "cloud",
    "server", "dedi", "baremetal", "bare metal", "3hcloud", "newserverlife",
    "stark industries", "equinix", "packet", "cogent", "hurricane electric",
    "hydra communications", "netcup", "strato", "bluehost", "godaddy", "namecheap",
    "hostwinds", "ramnode", "interserver", "quadra", "melbikomas", "aeza", "pq hosting",
)

# Known Windows / Linux / macOS VPN & TUN adapter signature keywords
VPN_ADAPTER_KEYWORDS: tuple[str, ...] = (
    "wintun", "wireguard", "tap-windows", "openvpn", "sing-box", "singbox",
    "v2ray", "nekoray", "nekobox", "clash", "mihomo", "hiddify", "tailscale",
    "zerotier", "cisco anyconnect", "anyconnect", "fortinet", "fortissl",
    "globalprotect", "palo alto", "nordlynx", "mullvad", "proton", "cloudflare warp",
    "warp", "outline", "amnezia", "tun", "utun", "wg0", "ppp", "l2tp", "ikev2",
)


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


@dataclass
class WAIConfig:
    mode: str = "local"  # "local" (localhost + OS inspector) or "server" (central self-hosted service)
    host: str = "127.0.0.1"
    port: int = 8787
    api_token: str = ""
    trusted_proxies: list[str] = field(default_factory=list)

    dns_enabled: bool = False
    dns_bind: str = "0.0.0.0"
    dns_port: int = 53
    dns_domain: str = ""

    ipv4_echo_url: str = ""
    ipv6_echo_url: str = ""

    ipinfo_token: str = ""
    ipqs_key: str = ""

    probe_timeout: float = 6.5
    tor_cache_ttl_seconds: int = 6 * 3600

    @property
    def is_local(self) -> bool:
        return self.mode.lower() == "local"

    def trusted_proxy_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets = []
        for item in self.trusted_proxies:
            try:
                nets.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError:
                continue
        return nets

    @classmethod
    def from_env(cls) -> "WAIConfig":
        _load_dotenv(PROJECT_ROOT / ".env")
        mode = os.environ.get("WAI_MODE", "local").strip().lower()
        default_host = "127.0.0.1" if mode == "local" else "0.0.0.0"
        proxies_raw = os.environ.get("WAI_TRUSTED_PROXIES", "").strip()
        proxies = [p.strip() for p in proxies_raw.split(",") if p.strip()]
        return cls(
            mode=mode,
            host=os.environ.get("WAI_HOST", default_host).strip(),
            port=int(os.environ.get("WAI_PORT", "8787")),
            api_token=os.environ.get("WAI_API_TOKEN", "").strip(),
            trusted_proxies=proxies,
            dns_enabled=os.environ.get("WAI_DNS_ENABLED", "false").lower() in ("1", "true", "yes"),
            dns_bind=os.environ.get("WAI_DNS_BIND", "0.0.0.0").strip(),
            dns_port=int(os.environ.get("WAI_DNS_PORT", "53")),
            dns_domain=os.environ.get("WAI_DNS_DOMAIN", "").strip().lower().rstrip("."),
            ipv4_echo_url=os.environ.get("WAI_IPV4_ECHO_URL", "").strip(),
            ipv6_echo_url=os.environ.get("WAI_IPV6_ECHO_URL", "").strip(),
            ipinfo_token=os.environ.get("WAI_IPINFO_TOKEN", "").strip(),
            ipqs_key=os.environ.get("WAI_IPQS_KEY", "").strip(),
        )
