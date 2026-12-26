from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any, Optional

from pydantic import BaseModel, Field


class VerdictClass(str, Enum):
    VERIFIED = "Verified"
    CONSISTENT = "Consistent"
    INCONSISTENT = "Inconsistent"
    POTENTIAL_LEAK = "Potential Leak"
    VPN_PROXY_SUSPECTED = "VPN/Proxy Suspected"
    INSUFFICIENT_EVIDENCE = "Insufficient Evidence"


class ConfidenceLevel(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ClaimedVPN(BaseModel):
    """Optional expected VPN endpoint supplied by the user for strict verification."""
    expected_country: Optional[str] = Field(default=None, max_length=64, description="ISO-2 code or name, e.g. DE or Germany")
    expected_provider: Optional[str] = Field(default=None, max_length=128, description="Expected VPN/ISP/org keyword, e.g. Mullvad, Hetzner")
    expected_asn: Optional[str] = Field(default=None, max_length=32, description="Expected ASN, e.g. AS24940")
    expected_ip: Optional[str] = Field(default=None, max_length=64, description="Expected exit IP if static")


class BrowserSignals(BaseModel):
    """Signals collected in the user's browser (treated as untrusted until correlated)."""
    webrtc_ips: list[str] = Field(default_factory=list)
    webrtc_srflx_ips: list[str] = Field(default_factory=list)
    webrtc_host_ips: list[str] = Field(default_factory=list)
    webrtc_supported: bool = True
    webrtc_blocked_or_mdns_only: bool = False
    timezone: Optional[str] = None
    utc_offset_minutes: Optional[int] = None
    languages: list[str] = Field(default_factory=list)
    user_agent: Optional[str] = None
    platform: Optional[str] = None
    device_type: Optional[str] = None  # "Desktop", "Android", "iOS", "Tablet"
    webgl_renderer: Optional[str] = None
    screen_resolution: Optional[str] = None
    hardware_concurrency: Optional[int] = None
    client_ipv4_echo: Optional[str] = None
    client_ipv6_echo: Optional[str] = None
    dns_probe_token: Optional[str] = None


class ProviderIPObservation(BaseModel):
    provider: str
    path_type: str = "default"  # "default", "direct", "proxy", "ipv6", "server_peer"
    ip: Optional[str] = None
    ip_version: Optional[int] = None
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    timezone: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    isp: Optional[str] = None
    colo: Optional[str] = None
    rtt_ms: Optional[float] = None
    error: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)


class UDPStunResult(BaseModel):
    server: str
    public_ip: Optional[str] = None
    public_port: Optional[int] = None
    rtt_ms: Optional[float] = None
    error: Optional[str] = None


class IPIntelSummary(BaseModel):
    ip: str
    ip_version: int = 4
    asn: Optional[str] = None
    asn_holder: Optional[str] = None
    prefix: Optional[str] = None
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    timezone: Optional[str] = None
    is_tor_exit: bool = False
    is_hosting_or_datacenter: bool = False
    is_vpn_or_proxy_suspected: bool = False
    network_type: str = "Unknown"  # Residential/ISP, Hosting/Datacenter, Commercial VPN, Tor Exit, Private/CGNAT
    signals: list[str] = Field(default_factory=list)
    sources_consulted: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)


class OSAdapterInfo(BaseModel):
    name: str
    description: str = ""
    status: str = ""
    if_index: Optional[int] = None
    mtu: Optional[int] = None
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    dns_servers: list[str] = Field(default_factory=list)
    is_vpn_adapter: bool = False
    matched_signature: Optional[str] = None


class OSRouteEntry(BaseModel):
    destination_prefix: str
    next_hop: str
    if_index: Optional[int] = None
    interface_alias: str = ""
    route_metric: Optional[int] = None
    address_family: str = "IPv4"


class OSNetworkSnapshot(BaseModel):
    collected: bool = False
    os_name: str = ""
    hostname: str = ""
    adapters: list[OSAdapterInfo] = Field(default_factory=list)
    active_vpn_adapters: list[str] = Field(default_factory=list)
    default_ipv4_routes: list[OSRouteEntry] = Field(default_factory=list)
    default_ipv6_routes: list[OSRouteEntry] = Field(default_factory=list)
    split_tunnel_suspected: bool = False
    split_tunnel_reasons: list[str] = Field(default_factory=list)
    system_proxy_enabled: bool = False
    system_proxy_server: Optional[str] = None
    env_proxies: dict[str, str] = Field(default_factory=dict)
    dns_servers: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class DNSResolverObservation(BaseModel):
    ip: str
    source: str  # "os_config", "external_oracle", "self_hosted_dns"
    asn: Optional[str] = None
    org: Optional[str] = None
    country_code: Optional[str] = None
    is_private: bool = False
    is_public_resolver: bool = False


class DNSLeakReport(BaseModel):
    tested: bool = False
    method: str = "none"
    resolvers: list[DNSResolverObservation] = Field(default_factory=list)
    leak_suspected: bool = False
    reasons: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class ISPBaseline(BaseModel):
    """Saved 'VPN OFF' local ISP baseline for deterministic leak comparison."""
    saved_at: str
    ipv4: Optional[str] = None
    ipv4_prefix_24: Optional[str] = None
    ipv6: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    country_code: Optional[str] = None
    dns_servers: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    category: str  # "public_ip", "ipv6", "vpn_intel", "proxy_differential", "udp_stun", "dns", "webrtc", "os_routing", "baseline", "consistency"
    title: str
    status: VerdictClass
    confidence: ConfidenceLevel
    summary: str
    evidence: list[str] = Field(default_factory=list)


class ScorePenalty(BaseModel):
    category: str
    points: int  # negative integer e.g. -25
    reason: str
    fix_hint: str = ""
    severity: str = "warning"  # "critical", "warning", "info"


class ScanRequest(BaseModel):
    machine_label: Optional[str] = Field(default=None, max_length=64)
    claimed_vpn: Optional[ClaimedVPN] = None
    browser: Optional[BrowserSignals] = None
    baseline_override: Optional[ISPBaseline] = None
    include_os_inspection: bool = True
    include_udp_stun: bool = True
    include_dns_oracle: bool = True


class AgentUploadPayload(BaseModel):
    """Payload pushed by remote wai-agent CLI from any PC to a central WAI server."""
    machine_label: str = Field(max_length=64)
    claimed_vpn: Optional[ClaimedVPN] = None
    os_snapshot: OSNetworkSnapshot
    ip_observations: list[ProviderIPObservation] = Field(default_factory=list)
    udp_stun: list[UDPStunResult] = Field(default_factory=list)
    dns_report: Optional[DNSLeakReport] = None
    baseline: Optional[ISPBaseline] = None


class VerificationReport(BaseModel):
    report_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    mode: str = "local"  # "local", "web_client", "remote_agent"
    machine_label: str = "this-machine"
    overall_verdict: VerdictClass
    overall_confidence: ConfidenceLevel
    authenticity_score: int = 0  # Strict 0-100% score (100% = indistinguishable from a native home PC in VPN country)
    score_grade: str = "Unscored"
    score_breakdown: list[ScorePenalty] = Field(default_factory=list)
    device_type: str = "Desktop"
    summary: str

    primary_ipv4: Optional[str] = None
    primary_ipv6: Optional[str] = None
    server_peer_ip: Optional[str] = None
    direct_ipv4: Optional[str] = None
    proxy_ipv4: Optional[str] = None
    udp_public_ip: Optional[str] = None

    ipv4_intel: Optional[IPIntelSummary] = None
    ipv6_intel: Optional[IPIntelSummary] = None
    claimed_vpn: Optional[ClaimedVPN] = None
    baseline_used: Optional[ISPBaseline] = None

    ip_observations: list[ProviderIPObservation] = Field(default_factory=list)
    udp_stun: list[UDPStunResult] = Field(default_factory=list)
    os_snapshot: Optional[OSNetworkSnapshot] = None
    dns_report: Optional[DNSLeakReport] = None
    browser_signals: Optional[BrowserSignals] = None

    findings: list[Finding] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    evidence_sha256: str = ""

    def seal_integrity_hash(self) -> str:
        """Compute deterministic SHA-256 over the report content (excluding the hash field itself)."""
        data = self.model_dump(exclude={"evidence_sha256"})
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        self.evidence_sha256 = digest
        return digest
