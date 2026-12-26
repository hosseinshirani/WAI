from __future__ import annotations

import ipaddress
import uuid
from typing import Optional

from .models import (
    BrowserSignals,
    ClaimedVPN,
    ConfidenceLevel,
    DNSLeakReport,
    Finding,
    IPIntelSummary,
    ISPBaseline,
    OSNetworkSnapshot,
    ProviderIPObservation,
    ScorePenalty,
    UDPStunResult,
    VerdictClass,
    VerificationReport,
)


# Expected primary language prefixes per country for strict native-locale checks (common targets)
_COUNTRY_EXPECTED_LANGS: dict[str, set[str]] = {
    "US": {"en", "es"}, "CA": {"en", "fr"}, "GB": {"en"}, "UK": {"en"}, "AU": {"en"}, "NZ": {"en"}, "IE": {"en"},
    "DE": {"de", "en"}, "AT": {"de"}, "CH": {"de", "fr", "it"}, "NL": {"nl", "en"}, "BE": {"nl", "fr", "de"},
    "FR": {"fr"}, "ES": {"es"}, "IT": {"it"}, "PT": {"pt"}, "PL": {"pl", "en"}, "SE": {"sv", "en"},
    "NO": {"nb", "nn", "no", "en"}, "FI": {"fi", "sv", "en"}, "DK": {"da", "en"}, "TR": {"tr"},
    "AE": {"ar", "en"}, "SG": {"en", "zh", "ms", "ta"}, "JP": {"ja"}, "KR": {"ko"}, "BR": {"pt"},
    "IR": {"fa"}, "RU": {"ru"}, "UA": {"uk", "ru"}, "IN": {"en", "hi"},
}

_VM_GPU_KEYWORDS: tuple[str, ...] = (
    "microsoft basic render", "vmware svga", "llvmpipe", "swiftshader",
    "virtio", "parallels", "virtualbox", "qxl", "softpipe",
)


def _detect_device_type(os_snapshot: Optional[OSNetworkSnapshot], browser: Optional[BrowserSignals]) -> str:
    if browser and browser.device_type:
        return browser.device_type
    ua = (browser.user_agent or "").lower() if browser else ""
    if "iphone" in ua or "ipad" in ua or "ipod" in ua:
        return "iOS"
    if "android" in ua:
        return "Android"
    if os_snapshot and os_snapshot.os_name:
        o = os_snapshot.os_name.lower()
        if "android" in o:
            return "Android"
        if "mac" in o or "darwin" in o:
            return "macOS"
        if "windows" in o:
            return "Windows"
        if "linux" in o:
            return "Linux"
    return "Desktop"


def _compute_strict_authenticity_score(
    *,
    findings: list[Finding],
    ipv4_intel: Optional[IPIntelSummary],
    os_snapshot: Optional[OSNetworkSnapshot],
    dns_report: Optional[DNSLeakReport],
    browser_signals: Optional[BrowserSignals],
    udp_stun: list[UDPStunResult],
    baseline: Optional[ISPBaseline],
    ip_observations: list[ProviderIPObservation],
    primary_ipv4: Optional[str],
) -> tuple[int, str, list[ScorePenalty]]:
    """
    Ultra-strict 0-100% Native Country Authenticity Score.
    100% means EVERY observable network, OS, DNS, UDP, WebRTC, GPU, timezone,
    and language signal matches a genuine home/residential machine in the exit country
    with ZERO leaks and proven separation from the VPN-OFF baseline.
    """
    score = 100
    cap = 100
    penalties: list[ScorePenalty] = []

    def penalize(cat: str, pts: int, reason: str, fix_hint: str, severity: str = "warning", max_cap: int = 100) -> None:
        nonlocal score, cap
        score -= pts
        if max_cap < cap:
            cap = max_cap
        penalties.append(ScorePenalty(category=cat, points=-pts, reason=reason, fix_hint=fix_hint, severity=severity))

    finding_by_cat = {f.category: f for f in findings}

    # 1. Hard Leak Penalties (instant fail caps)
    if (f := finding_by_cat.get("proxy_differential")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "proxy_differential", 50,
            "Direct OS socket leaks different IP than system proxy.",
            "Switch from HTTP/SOCKS system proxy to a full-tunnel L2/L3 VPN (WireGuard/TUN) so all apps & sockets use the tunnel.",
            "critical", 25,
        )
    if (f := finding_by_cat.get("udp_stun")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "udp_stun", 45,
            "Raw UDP STUN leaks a different IP than HTTPS (WebRTC/QUIC/VoIP leak).",
            "Enable full UDP tunneling on your VPN (WireGuard/OpenVPN UDP) or block direct non-VPN UDP in OS firewall.",
            "critical", 25,
        )
    if (f := finding_by_cat.get("webrtc")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "webrtc", 45,
            "Browser WebRTC exposed a leaked public IP.",
            "Route the entire OS default gateway through the VPN at L2/L3 and set Chrome/Edge WebRtcIPHandlingPolicy to default_public_and_private_interfaces.",
            "critical", 25,
        )
    if (f := finding_by_cat.get("ipv6")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "ipv6", 45,
            "IPv6 leaks outside VPN tunnel (different ASN/country from IPv4).",
            "Disable IPv6 on non-VPN network adapters or enable full IPv6 tunneling inside your VPN.",
            "critical", 25,
        )
    if (f := finding_by_cat.get("dns")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "dns", 40,
            "DNS leak detected (resolver matches baseline ISP or wrong country).",
            "Force DNS through the VPN interface only, flush OS DNS cache, and disable browser DoH pointing to mismatched resolvers.",
            "critical", 30,
        )
    if (f := finding_by_cat.get("baseline")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "baseline", 50,
            "Active connection still exposes your saved VPN-OFF ISP IP/subnet!",
            "Verify your VPN is actually connected and enable a strict VPN Kill-Switch so traffic drops if the tunnel disconnects.",
            "critical", 20,
        )
    if (f := finding_by_cat.get("os_routing")) and f.status == VerdictClass.POTENTIAL_LEAK:
        penalize(
            "os_routing", 35,
            "OS routing table / split-tunnel configuration allows VPN bypass.",
            "Disable split-tunneling so 0.0.0.0/0 (or 0.0.0.0/1 + 128.0.0.0/1) routes strictly through the VPN adapter with lowest metric.",
            "critical", 35,
        )
    if (f := finding_by_cat.get("public_ip")) and f.status == VerdictClass.INCONSISTENT:
        penalize(
            "public_ip", 30,
            "Multiple IP providers saw conflicting public IPv4 addresses.",
            "Disable multi-WAN load balancing or proxy pac/split rules so all destinations exit via one consistent IP.",
            "critical", 40,
        )
    if (f := finding_by_cat.get("claimed_vpn")) and f.status == VerdictClass.INCONSISTENT:
        penalize(
            "claimed_vpn", 35,
            "Observed exit IP/country/ASN does not match claimed VPN target.",
            "Reconnect to the intended VPN gateway and re-verify exit IP and country.",
            "critical", 40,
        )

    # 2. Native-Country Authenticity Penalties (what websites use to tell VPN/VM from real home PC)
    if ipv4_intel:
        if ipv4_intel.is_tor_exit:
            penalize(
                "asn_reputation", 40,
                "Exit IP is a public Tor exit node (immediately flagged by websites).",
                "Use a dedicated residential/eyeball ISP tunnel instead of Tor for sensitive websites.",
                "critical", 40,
            )
        elif ipv4_intel.is_hosting_or_datacenter or ipv4_intel.is_vpn_or_proxy_suspected:
            penalize(
                "asn_reputation", 25,
                f"Exit IP belongs to Hosting/Datacenter/VPN ASN ({ipv4_intel.asn or '?'} {ipv4_intel.asn_holder or ''}) — distinguishable from a normal home ISP.",
                "Route egress through a genuine consumer/residential eyeball ISP in the target country (asn.type = 'isp').",
                "warning", 75,
            )
        if ipv4_intel.conflicts:
            penalize(
                "geoip_conflict", 8,
                "GeoIP/ASN providers disagree on this IP's location or ownership.",
                "Choose a clean residential IP block whose geolocation matches consistently across RIPE/MaxMind/IPinfo.",
                "warning", 92,
            )

    # 3. Browser / Fingerprint Native Alignment
    if browser_signals is not None:
        if browser_signals.timezone and ipv4_intel and ipv4_intel.timezone and browser_signals.timezone != ipv4_intel.timezone:
            penalize(
                "timezone", 15,
                f"System/Browser timezone ({browser_signals.timezone}) != Exit IP timezone ({ipv4_intel.timezone}).",
                f"Set your OS system timezone to '{ipv4_intel.timezone}' and restart your browser.",
                "warning", 85,
            )
        if browser_signals.webrtc_blocked_or_mdns_only or not browser_signals.webrtc_supported:
            penalize(
                "webrtc_natural", 10,
                "WebRTC is disabled or blocked (normal home PCs have WebRTC enabled & matching exit IP).",
                "Re-enable WebRTC in browser settings and rely on L2/L3 full-tunnel routing so STUN naturally returns the VPN IP.",
                "warning", 90,
            )
        exit_cc = (ipv4_intel.country_code or "").upper() if ipv4_intel else ""
        expected_langs = _COUNTRY_EXPECTED_LANGS.get(exit_cc)
        if expected_langs and browser_signals.languages:
            primary_lang = browser_signals.languages[0].split("-")[0].lower()
            if primary_lang and primary_lang not in expected_langs:
                penalize(
                    "locale_language", 8,
                    f"Browser primary language ({browser_signals.languages[0]}) does not match exit country ({exit_cc}).",
                    f"Set browser & OS preferred language to match target country ({exit_cc}).",
                    "warning", 92,
                )
        if browser_signals.webgl_renderer:
            ren_low = browser_signals.webgl_renderer.lower()
            if any(k in ren_low for k in _VM_GPU_KEYWORDS):
                penalize(
                    "webgl_gpu", 12,
                    f"Virtual/software GPU renderer exposed in WebGL ({browser_signals.webgl_renderer}) — VM/RDP giveaway.",
                    "Enable GPU/vGPU passthrough on the VM or browse from a physical machine with a real consumer GPU.",
                    "warning", 85,
                )
    else:
        penalize(
            "coverage_browser", 10,
            "Browser WebRTC, Timezone, Language & WebGL were not tested (CLI/agent-only).",
            "Run the test from the WAI Web UI in your browser to verify WebRTC, timezone, language, and WebGL.",
            "info", 90,
        )

    # 4. Honesty Coverage Caps (Cannot claim 100% if core checks were skipped or unavailable)
    if not baseline or not baseline.ipv4:
        penalize(
            "coverage_baseline", 10,
            "No VPN-OFF baseline saved — run Step 1 (VPN OFF) first to prove zero ISP overlap.",
            "Disconnect VPN, click 'Step 1: Test WITHOUT VPN (Save Baseline)', then reconnect VPN and re-test.",
            "info", 90,
        )
    if not (os_snapshot and os_snapshot.collected):
        penalize(
            "coverage_os", 10,
            "OS-level routing/adapter check unavailable (mobile/browser-only mode).",
            "Run the native WAI desktop executable (Windows/macOS/Linux) or Termux agent on Android for full OS routing checks.",
            "info", 90,
        )
    if not (dns_report and dns_report.tested and any(r.source in ("external_oracle", "self_hosted_dns") for r in dns_report.resolvers)):
        penalize(
            "coverage_dns", 10,
            "Live external/authoritative DNS leak oracle did not complete.",
            "Ensure DNS lookups are not blocked and re-run the scan (or enable self-hosted UDP:53 DNS mode).",
            "info", 90,
        )
    if not any(u.public_ip for u in udp_stun):
        penalize(
            "coverage_udp", 8,
            "Raw UDP STUN check did not return a public IP (skipped or UDP blocked).",
            "Verify UDP 3478/19302 is permitted through the VPN tunnel and run from the native WAI app/agent.",
            "info", 92,
        )

    final_score = max(0, min(score, cap))
    if final_score >= 95:
        grade = "NATIVE / INDISTINGUISHABLE"
    elif final_score >= 75:
        grade = "SECURE — DETECTABLE AS VPN / MINOR DIFFS"
    elif final_score >= 45:
        grade = "WEAK STEALTH / INCONSISTENT"
    else:
        grade = "COMPROMISED / LEAKING"

    return final_score, grade, penalties


def _is_public_ip(ip_str: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_reserved)
    except ValueError:
        return False


def _ipv4_prefix_24(ip_str: Optional[str]) -> Optional[str]:
    if not ip_str:
        return None
    try:
        obj = ipaddress.ip_address(ip_str.strip())
        if obj.version == 4:
            net = ipaddress.IPv4Network(f"{obj}/24", strict=False)
            return str(net)
    except ValueError:
        pass
    return None


def _pick_majority(values: list[str]) -> Optional[str]:
    clean = [v for v in values if v]
    if not clean:
        return None
    return max(set(clean), key=clean.count)


def correlate_report(
    mode: str,
    machine_label: str,
    ip_observations: list[ProviderIPObservation],
    ipv4_intel: Optional[IPIntelSummary] = None,
    ipv6_intel: Optional[IPIntelSummary] = None,
    server_peer_ip: Optional[str] = None,
    udp_stun: Optional[list[UDPStunResult]] = None,
    os_snapshot: Optional[OSNetworkSnapshot] = None,
    dns_report: Optional[DNSLeakReport] = None,
    browser_signals: Optional[BrowserSignals] = None,
    claimed_vpn: Optional[ClaimedVPN] = None,
    baseline: Optional[ISPBaseline] = None,
) -> VerificationReport:
    """
    Correlate all independent observations into an evidence-backed VerificationReport.
    Strictly distinguishes confirmed findings, suspected leaks, conflicts, and limitations.
    """
    udp_stun = udp_stun or []
    findings: list[Finding] = []
    conflicts: list[str] = []
    limitations: list[str] = []

    # ── 1. Resolve Primary IPv4, IPv6, Direct IP, Proxy IP ───────────────────
    default_v4_obs = [o for o in ip_observations if o.path_type == "default" and o.ip and o.ip_version == 4]
    direct_v4_obs = [o for o in ip_observations if o.path_type == "direct" and o.ip and o.ip_version == 4]
    proxy_v4_obs = [o for o in ip_observations if o.path_type == "proxy" and o.ip and o.ip_version == 4]
    v6_obs = [o for o in ip_observations if o.ip and o.ip_version == 6]

    direct_ipv4 = _pick_majority([o.ip for o in direct_v4_obs if o.ip])
    proxy_ipv4 = _pick_majority([o.ip for o in proxy_v4_obs if o.ip])

    # Primary IPv4: prefer proxy if active, else default observations, else direct, else server peer IP
    primary_ipv4 = (
        proxy_ipv4
        or _pick_majority([o.ip for o in default_v4_obs if o.ip])
        or direct_ipv4
        or (server_peer_ip if (server_peer_ip and _is_public_ip(server_peer_ip) and ":" not in server_peer_ip) else None)
    )
    primary_ipv6 = _pick_majority([o.ip for o in v6_obs if o.ip]) or (
        server_peer_ip if (server_peer_ip and _is_public_ip(server_peer_ip) and ":" in server_peer_ip) else None
    )

    # Check if we even have minimum evidence
    if not primary_ipv4 and not primary_ipv6:
        report = VerificationReport(
            report_id=uuid.uuid4().hex[:12],
            mode=mode,
            machine_label=machine_label,
            overall_verdict=VerdictClass.INSUFFICIENT_EVIDENCE,
            overall_confidence=ConfidenceLevel.LOW,
            summary="No external IPv4 or IPv6 probes succeeded. Check internet connectivity or firewall rules.",
            server_peer_ip=server_peer_ip,
            ip_observations=ip_observations,
            udp_stun=udp_stun,
            os_snapshot=os_snapshot,
            dns_report=dns_report,
            browser_signals=browser_signals,
            claimed_vpn=claimed_vpn,
            baseline_used=baseline,
            findings=[
                Finding(
                    category="public_ip",
                    title="Public IP Verification",
                    status=VerdictClass.INSUFFICIENT_EVIDENCE,
                    confidence=ConfidenceLevel.LOW,
                    summary="All external IP lookup providers failed or timed out.",
                    evidence=[f"{o.provider}: {o.error}" for o in ip_observations if o.error][:6],
                )
            ],
            limitations=["External IP lookup endpoints were unreachable."],
        )
        report.seal_integrity_hash()
        return report

    # ── 2. Public IPv4 Multi-Provider Consistency ────────────────────────────
    unique_default_v4 = sorted({o.ip for o in default_v4_obs if o.ip})
    cf_colos = sorted({o.colo for o in ip_observations if o.colo})
    if len(unique_default_v4) > 1:
        msg = f"Independent IPv4 providers saw conflicting public IPs: {', '.join(unique_default_v4)}"
        conflicts.append(msg)
        findings.append(
            Finding(
                category="public_ip",
                title="Public IPv4 Discrepancy",
                status=VerdictClass.INCONSISTENT,
                confidence=ConfidenceLevel.HIGH,
                summary="Different external IPv4 lookup providers observed different public IP addresses (strong indicator of split-tunneling, proxy routing rules, or load-balanced egress).",
                evidence=[f"{o.provider} ({o.path_type}) -> {o.ip} (RTT {o.rtt_ms}ms)" for o in default_v4_obs],
            )
        )
    else:
        ev = [f"{o.provider} ({o.path_type}) -> {o.ip} (RTT {o.rtt_ms}ms)" for o in default_v4_obs]
        if cf_colos:
            ev.append(f"Cloudflare Edge PoP(s): {', '.join(cf_colos)}")
        if server_peer_ip:
            ev.append(f"Server-observed TCP peer IP: {server_peer_ip}")
        findings.append(
            Finding(
                category="public_ip",
                title="Public IPv4 Consistency",
                status=VerdictClass.CONSISTENT,
                confidence=ConfidenceLevel.HIGH if len(default_v4_obs) >= 2 else ConfidenceLevel.MEDIUM,
                summary=f"Observed public IPv4 {primary_ipv4} consistently across {max(1, len(default_v4_obs))} source(s).",
                evidence=ev,
            )
        )

    # ── 3. Direct-vs-Proxy Differential Check ────────────────────────────────
    if proxy_ipv4 and direct_ipv4 and proxy_ipv4 != direct_ipv4:
        conflicts.append(f"Proxy IP ({proxy_ipv4}) differs from Direct OS Socket IP ({direct_ipv4}).")
        findings.append(
            Finding(
                category="proxy_differential",
                title="Direct vs. System Proxy Leak",
                status=VerdictClass.POTENTIAL_LEAK,
                confidence=ConfidenceLevel.HIGH,
                summary="System proxy routes traffic through a different IP than direct OS sockets. Any app, CLI tool, or UDP traffic ignoring Windows proxy settings bypasses the proxy directly through your ISP.",
                evidence=[
                    f"System proxy egress IPv4: {proxy_ipv4}",
                    f"Direct OS socket egress IPv4 (bypassing proxy): {direct_ipv4}",
                ],
            )
        )
    elif proxy_ipv4 and direct_ipv4 and proxy_ipv4 == direct_ipv4:
        findings.append(
            Finding(
                category="proxy_differential",
                title="Direct vs. System Proxy Match",
                status=VerdictClass.CONSISTENT,
                confidence=ConfidenceLevel.HIGH,
                summary=f"Both direct sockets and system proxy exit via {proxy_ipv4} (full tunnel or aligned routing).",
                evidence=[f"Direct={direct_ipv4}, Proxy={proxy_ipv4}"],
            )
        )

    # ── 4. Raw UDP STUN Egress Check ─────────────────────────────────────────
    udp_ips = sorted({u.public_ip for u in udp_stun if u.public_ip and _is_public_ip(u.public_ip)})
    udp_public_ip = udp_ips[0] if udp_ips else None
    if udp_public_ip and primary_ipv4:
        if udp_public_ip != primary_ipv4:
            conflicts.append(f"UDP STUN egress IP ({udp_public_ip}) differs from HTTPS IP ({primary_ipv4}).")
            findings.append(
                Finding(
                    category="udp_stun",
                    title="Raw UDP Egress Leak",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Raw UDP traffic exits via a different public IP than HTTPS traffic. Typical of TCP-only HTTP/SOCKS proxies or VPNs that do not tunnel UDP (QUIC, WebRTC, VoIP, games leak directly).",
                    evidence=[f"STUN {u.server} -> {u.public_ip}:{u.public_port} ({u.rtt_ms}ms)" for u in udp_stun if u.public_ip]
                    + [f"Primary HTTPS IPv4 -> {primary_ipv4}"],
                )
            )
        else:
            findings.append(
                Finding(
                    category="udp_stun",
                    title="Raw UDP Egress Consistency",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary=f"Raw UDP STUN egress matches HTTPS IPv4 ({udp_public_ip}).",
                    evidence=[f"STUN {u.server} -> {u.public_ip}:{u.public_port} ({u.rtt_ms}ms)" for u in udp_stun if u.public_ip],
                )
            )
    elif udp_stun:
        limitations.append("UDP STUN probes timed out or were blocked (common on strict corporate/VPN firewalls that block UDP 3478/19302).")

    # ── 5. VPN / Proxy / Tor IP Intelligence & OS Adapter Signals ────────────
    vpn_signals: list[str] = []
    if ipv4_intel:
        vpn_signals.extend(ipv4_intel.signals)
        conflicts.extend(ipv4_intel.conflicts)
    if os_snapshot and os_snapshot.collected:
        if os_snapshot.active_vpn_adapters:
            vpn_signals.append(f"Active OS VPN/TUN adapter(s): {', '.join(os_snapshot.active_vpn_adapters)}")
        if os_snapshot.system_proxy_enabled:
            vpn_signals.append(f"Windows System Proxy enabled: {os_snapshot.system_proxy_server}")
        if os_snapshot.env_proxies:
            vpn_signals.append(f"Environment proxy vars set: {', '.join(os_snapshot.env_proxies.keys())}")

    is_vpn_active_or_suspected = bool(
        (ipv4_intel and (ipv4_intel.is_vpn_or_proxy_suspected or ipv4_intel.is_tor_exit or ipv4_intel.is_hosting_or_datacenter))
        or (os_snapshot and (os_snapshot.active_vpn_adapters or os_snapshot.system_proxy_enabled))
    )

    if is_vpn_active_or_suspected:
        findings.append(
            Finding(
                category="vpn_intel",
                title="VPN / Proxy / Hosting Detection",
                status=VerdictClass.VPN_PROXY_SUSPECTED,
                confidence=ConfidenceLevel.HIGH if (os_snapshot and os_snapshot.active_vpn_adapters) or (ipv4_intel and ipv4_intel.is_tor_exit) else ConfidenceLevel.MEDIUM,
                summary=f"Connection shows VPN/proxy/datacenter indicators ({ipv4_intel.network_type if ipv4_intel else 'OS Tunnel/Proxy'}).",
                evidence=vpn_signals or [f"ASN: {ipv4_intel.asn if ipv4_intel else 'unknown'}"],
            )
        )
    else:
        findings.append(
            Finding(
                category="vpn_intel",
                title="VPN / Proxy / Hosting Detection",
                status=VerdictClass.CONSISTENT,
                confidence=ConfidenceLevel.MEDIUM,
                summary=f"Public IP appears to be {ipv4_intel.network_type if ipv4_intel else 'standard ISP/residential'} with no active OS VPN adapter detected.",
                evidence=[
                    f"ASN: {ipv4_intel.asn} ({ipv4_intel.asn_holder})" if ipv4_intel else "No ASN data",
                    f"Sources: {', '.join(ipv4_intel.sources_consulted)}" if ipv4_intel else "Limited sources",
                ],
            )
        )

    # ── 6. IPv6 Consistency / Leak Check ─────────────────────────────────────
    if primary_ipv6:
        v6_mismatch_reasons: list[str] = []
        if ipv4_intel and ipv6_intel:
            if ipv4_intel.country_code and ipv6_intel.country_code and ipv4_intel.country_code != ipv6_intel.country_code:
                v6_mismatch_reasons.append(
                    f"IPv4 country ({ipv4_intel.country_code}) != IPv6 country ({ipv6_intel.country_code})"
                )
            if ipv4_intel.asn and ipv6_intel.asn and ipv4_intel.asn != ipv6_intel.asn:
                v6_mismatch_reasons.append(
                    f"IPv4 ASN ({ipv4_intel.asn}) != IPv6 ASN ({ipv6_intel.asn})"
                )
        if v6_mismatch_reasons:
            conflicts.extend(v6_mismatch_reasons)
            findings.append(
                Finding(
                    category="ipv6",
                    title="IPv6 Leak Detected",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Public IPv6 exits via a different ASN/country than IPv4 — classic IPv4-only VPN leaking IPv6 directly through the ISP.",
                    evidence=[f"IPv4: {primary_ipv4}", f"IPv6: {primary_ipv6}"] + v6_mismatch_reasons,
                )
            )
        else:
            findings.append(
                Finding(
                    category="ipv6",
                    title="IPv6 Consistency",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary=f"IPv6 ({primary_ipv6}) matches IPv4 network ownership/region.",
                    evidence=[f"IPv6: {primary_ipv6} ({ipv6_intel.asn if ipv6_intel else 'n/a'})"],
                )
            )
    else:
        findings.append(
            Finding(
                category="ipv6",
                title="IPv6 Connectivity",
                status=VerdictClass.CONSISTENT,
                confidence=ConfidenceLevel.HIGH,
                summary="No external IPv6 connectivity detected (no IPv6 leak exposure).",
                evidence=["All IPv6 probes returned no route/timeout."],
            )
        )

    # ── 7. DNS Leak Analysis ─────────────────────────────────────────────────
    if dns_report and dns_report.tested:
        dns_reasons: list[str] = []
        exit_cc = ipv4_intel.country_code if ipv4_intel else None
        exit_asn = ipv4_intel.asn if ipv4_intel else None

        external_resolvers = [r for r in dns_report.resolvers if r.source in ("external_oracle", "self_hosted_dns") and not r.is_private]
        os_public_resolvers = [r for r in dns_report.resolvers if r.source == "os_config" and not r.is_private]

        for r in external_resolvers:
            # Baseline ISP ASN match while VPN active = confirmed DNS leak!
            if baseline and baseline.asn and r.asn and r.asn == baseline.asn and is_vpn_active_or_suspected:
                dns_reasons.append(f"Live DNS resolver {r.ip} ({r.asn} / {r.org}) matches your saved ISP baseline ASN!")
            elif is_vpn_active_or_suspected and exit_cc and r.country_code and r.country_code != exit_cc and not r.is_public_resolver:
                dns_reasons.append(
                    f"Live DNS resolver {r.ip} ({r.country_code}, {r.org or r.asn}) is in a different country than VPN exit ({exit_cc})."
                )

        # Also flag non-public OS DNS servers matching baseline ISP when VPN is active
        for r in os_public_resolvers:
            if baseline and baseline.asn and r.asn and r.asn == baseline.asn and is_vpn_active_or_suspected:
                dns_reasons.append(f"Windows OS DNS config still points to baseline ISP resolver {r.ip} ({r.asn}).")

        dns_report.leak_suspected = bool(dns_reasons)
        dns_report.reasons = dns_reasons

        if dns_reasons:
            conflicts.extend(dns_reasons)
            findings.append(
                Finding(
                    category="dns",
                    title="DNS Leak Suspected",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH if any("baseline" in x.lower() for x in dns_reasons) else ConfidenceLevel.MEDIUM,
                    summary="One or more DNS resolvers do not align with the active VPN exit (potential ISP DNS leak).",
                    evidence=dns_reasons + [f"[{r.source}] {r.ip} ({r.country_code or '?'} / {r.asn or '?'} / {r.org or 'n/a'})" for r in dns_report.resolvers],
                )
            )
        else:
            findings.append(
                Finding(
                    category="dns",
                    title="DNS Verification",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH if external_resolvers else ConfidenceLevel.MEDIUM,
                    summary=f"DNS resolvers checked via {dns_report.method}; no ISP DNS leak detected.",
                    evidence=[f"[{r.source}] {r.ip} ({r.country_code or '?'} / {r.asn or '?'} / {r.org or 'n/a'})" for r in dns_report.resolvers[:8]],
                )
            )
    else:
        limitations.append("Live DNS leak verification did not return resolver data (browser-only mode without self-hosted UDP:53 DNS or external oracle blocked).")

    # ── 8. Browser WebRTC & Timezone Verification ────────────────────────────
    if browser_signals is not None:
        public_webrtc_ips = sorted({ip for ip in (browser_signals.webrtc_srflx_ips + browser_signals.webrtc_ips) if _is_public_ip(ip)})
        leaked_webrtc = [ip for ip in public_webrtc_ips if ip not in {primary_ipv4, primary_ipv6}]

        if leaked_webrtc:
            msg = f"Browser WebRTC exposed public IP(s) different from primary egress: {', '.join(leaked_webrtc)}"
            conflicts.append(msg)
            findings.append(
                Finding(
                    category="webrtc",
                    title="WebRTC Public IP Leak",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Browser WebRTC ICE gathering exposed a public IP address that does not match your VPN exit IP.",
                    evidence=[f"Exposed WebRTC public IP(s): {', '.join(leaked_webrtc)}", f"Primary IPv4: {primary_ipv4}"],
                )
            )
        elif browser_signals.webrtc_blocked_or_mdns_only or not browser_signals.webrtc_supported:
            findings.append(
                Finding(
                    category="webrtc",
                    title="WebRTC Exposure",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Browser blocked WebRTC IP exposure or masked local candidates via mDNS (.local) — no public IP leak.",
                    evidence=["No public srflx IP leaked via RTCPeerConnection."],
                )
            )
        elif public_webrtc_ips:
            findings.append(
                Finding(
                    category="webrtc",
                    title="WebRTC Consistency",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary=f"WebRTC public IP matches primary egress ({', '.join(public_webrtc_ips)}).",
                    evidence=[f"WebRTC srflx IP(s): {', '.join(public_webrtc_ips)}"],
                )
            )

        # Timezone mismatch note (not a network IP leak, but useful consistency signal)
        if browser_signals.timezone and ipv4_intel and ipv4_intel.timezone and browser_signals.timezone != ipv4_intel.timezone:
            findings.append(
                Finding(
                    category="browser_consistency",
                    title="Browser Timezone vs. GeoIP Mismatch",
                    status=VerdictClass.INCONSISTENT,
                    confidence=ConfidenceLevel.LOW,
                    summary=f"Browser timezone ({browser_signals.timezone}) differs from IP GeoIP timezone ({ipv4_intel.timezone}). Not an IP leak, but websites can notice the mismatch.",
                    evidence=[f"Browser TZ: {browser_signals.timezone}", f"GeoIP TZ: {ipv4_intel.timezone}"],
                )
            )
    else:
        limitations.append("Browser WebRTC check was not run (CLI/agent-only scan). Open the Web UI to test browser WebRTC.")

    # ── 9. OS Routing & Split-Tunnel Verification ────────────────────────────
    if os_snapshot and os_snapshot.collected:
        if os_snapshot.split_tunnel_suspected:
            conflicts.extend(os_snapshot.split_tunnel_reasons)
            findings.append(
                Finding(
                    category="os_routing",
                    title="OS Routing / Split-Tunnel Warning",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Operating-system routing table or proxy configuration indicates split-tunneling or traffic bypassing the VPN adapter.",
                    evidence=os_snapshot.split_tunnel_reasons,
                )
            )
        else:
            ev = []
            if os_snapshot.active_vpn_adapters:
                ev.append(f"VPN adapters UP: {', '.join(os_snapshot.active_vpn_adapters)}")
            if os_snapshot.default_ipv4_routes:
                r0 = os_snapshot.default_ipv4_routes[0]
                ev.append(f"Primary IPv4 route: {r0.destination_prefix} via {r0.interface_alias} (metric {r0.route_metric})")
            findings.append(
                Finding(
                    category="os_routing",
                    title="OS Routing & Tunnel Verification",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary="OS default routes and active network interfaces appear consistent with no split-tunnel bypass detected.",
                    evidence=ev or ["No conflicting default routes found."],
                )
            )
    else:
        limitations.append("OS-level adapter, routing table, and system proxy inspection unavailable in browser-only remote mode. Run WAI locally or via wai-agent for OS verification.")

    # ── 10. Saved ISP Baseline Diff ──────────────────────────────────────────
    if baseline and baseline.ipv4:
        base_matches: list[str] = []
        if primary_ipv4 and primary_ipv4 == baseline.ipv4:
            base_matches.append(f"Primary IPv4 ({primary_ipv4}) matches your saved VPN-OFF baseline IP!")
        elif primary_ipv4 and baseline.ipv4_prefix_24 and _ipv4_prefix_24(primary_ipv4) == baseline.ipv4_prefix_24:
            base_matches.append(f"Primary IPv4 ({primary_ipv4}) is in your saved baseline ISP /24 ({baseline.ipv4_prefix_24})!")
        if udp_public_ip and (udp_public_ip == baseline.ipv4 or (baseline.ipv4_prefix_24 and _ipv4_prefix_24(udp_public_ip) == baseline.ipv4_prefix_24)):
            base_matches.append(f"Raw UDP STUN IP ({udp_public_ip}) matches your saved baseline ISP!")
        if direct_ipv4 and proxy_ipv4 and direct_ipv4 == baseline.ipv4 and proxy_ipv4 != baseline.ipv4:
            base_matches.append(f"Direct OS socket ({direct_ipv4}) still exposes your saved baseline ISP IP!")

        if base_matches and (is_vpn_active_or_suspected or claimed_vpn):
            conflicts.extend(base_matches)
            findings.append(
                Finding(
                    category="baseline",
                    title="Baseline ISP Exposure Detected",
                    status=VerdictClass.POTENTIAL_LEAK,
                    confidence=ConfidenceLevel.HIGH,
                    summary="One or more observed network paths match your saved 'VPN OFF' residential ISP baseline.",
                    evidence=base_matches,
                )
            )
        elif not base_matches:
            findings.append(
                Finding(
                    category="baseline",
                    title="Baseline ISP Separation",
                    status=VerdictClass.CONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary=f"Observed public IPs do not match your saved ISP baseline ({baseline.ipv4} / {baseline.asn or 'unknown ASN'}).",
                    evidence=[f"Saved baseline: {baseline.ipv4} ({baseline.asn}, {baseline.country_code})", f"Current IPv4: {primary_ipv4}"],
                )
            )

    # ── 11. Claimed VPN Endpoint Verification ────────────────────────────────
    claim_verified = False
    if claimed_vpn and any([claimed_vpn.expected_country, claimed_vpn.expected_provider, claimed_vpn.expected_asn, claimed_vpn.expected_ip]):
        mismatches: list[str] = []
        matches: list[str] = []

        if claimed_vpn.expected_ip:
            if primary_ipv4 == claimed_vpn.expected_ip.strip() or primary_ipv6 == claimed_vpn.expected_ip.strip():
                matches.append(f"IP matched expected {claimed_vpn.expected_ip}")
            else:
                mismatches.append(f"Expected IP {claimed_vpn.expected_ip}, observed IPv4={primary_ipv4}")

        if claimed_vpn.expected_country:
            exp_c = claimed_vpn.expected_country.strip().upper()
            obs_cc = (ipv4_intel.country_code or "").upper() if ipv4_intel else ""
            obs_cn = (ipv4_intel.country_name or "").upper() if ipv4_intel else ""
            if exp_c in (obs_cc, obs_cn) or (obs_cn and exp_c in obs_cn):
                matches.append(f"Country matched ({obs_cc} / {obs_cn})")
            else:
                mismatches.append(f"Expected country '{claimed_vpn.expected_country}', observed '{obs_cc} / {obs_cn}'")

        if claimed_vpn.expected_asn:
            exp_asn = claimed_vpn.expected_asn.strip().upper()
            if not exp_asn.startswith("AS"):
                exp_asn = f"AS{exp_asn}"
            obs_asn = (ipv4_intel.asn or "").upper() if ipv4_intel else ""
            if obs_asn == exp_asn:
                matches.append(f"ASN matched ({obs_asn})")
            else:
                mismatches.append(f"Expected ASN {exp_asn}, observed {obs_asn or 'unknown'}")

        if claimed_vpn.expected_provider:
            exp_p = claimed_vpn.expected_provider.strip().lower()
            haystack = " ".join([
                ipv4_intel.asn_holder or "" if ipv4_intel else "",
                " ".join(o.org or "" for o in default_v4_obs),
                " ".join(o.isp or "" for o in default_v4_obs),
            ]).lower()
            if exp_p in haystack:
                matches.append(f"Provider/Org matched '{claimed_vpn.expected_provider}'")
            else:
                mismatches.append(f"Expected provider '{claimed_vpn.expected_provider}', observed '{ipv4_intel.asn_holder if ipv4_intel else 'unknown'}'")

        if mismatches:
            conflicts.extend(mismatches)
            findings.append(
                Finding(
                    category="claimed_vpn",
                    title="Claimed VPN Endpoint Mismatch",
                    status=VerdictClass.INCONSISTENT,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Observed external network does NOT match the claimed VPN endpoint configuration.",
                    evidence=mismatches + matches,
                )
            )
        else:
            claim_verified = True
            findings.append(
                Finding(
                    category="claimed_vpn",
                    title="Claimed VPN Endpoint Verified",
                    status=VerdictClass.VERIFIED,
                    confidence=ConfidenceLevel.HIGH,
                    summary="Observed public IP, ASN, and geolocation match your claimed VPN endpoint.",
                    evidence=matches,
                )
            )

    # ── 12. Compute Honest Overall Verdict & Confidence ──────────────────────
    has_leak = any(f.status == VerdictClass.POTENTIAL_LEAK for f in findings)
    has_hard_inconsistency = any(
        f.status == VerdictClass.INCONSISTENT and f.category != "browser_consistency" for f in findings
    )

    if has_leak:
        overall_verdict = VerdictClass.POTENTIAL_LEAK
        overall_conf = ConfidenceLevel.HIGH
        summary = "Potential IP, DNS, UDP, WebRTC, or split-tunnel leak detected. Inspect highlighted findings below."
    elif has_hard_inconsistency:
        overall_verdict = VerdictClass.INCONSISTENT
        overall_conf = ConfidenceLevel.HIGH
        summary = "Conflicting network evidence or mismatch against claimed VPN configuration."
    elif claim_verified:
        overall_verdict = VerdictClass.VERIFIED
        overall_conf = ConfidenceLevel.HIGH if (os_snapshot and os_snapshot.collected) else ConfidenceLevel.MEDIUM
        summary = f"Connection verified against claimed VPN target ({primary_ipv4}) with no detected leaks."
    elif is_vpn_active_or_suspected:
        overall_verdict = VerdictClass.VPN_PROXY_SUSPECTED
        overall_conf = ConfidenceLevel.HIGH if (os_snapshot and os_snapshot.active_vpn_adapters) else ConfidenceLevel.MEDIUM
        summary = f"VPN/proxy/datacenter exit detected ({primary_ipv4} / {ipv4_intel.country_code if ipv4_intel else '?'}). No leaks detected across tested vectors."
    else:
        overall_verdict = VerdictClass.CONSISTENT
        overall_conf = ConfidenceLevel.HIGH if len(default_v4_obs) >= 2 else ConfidenceLevel.MEDIUM
        summary = f"All tested network signals are consistent ({primary_ipv4} / {ipv4_intel.asn_holder if ipv4_intel else 'ISP'}). No VPN active."

    # Always state honest scope limitation (never claim 100% guarantee!)
    limitations.append(
        "WAI verifies observable network behavior at scan time — it cannot audit a VPN provider's internal server-side logging policies."
    )

    auth_score, score_grade, score_breakdown = _compute_strict_authenticity_score(
        findings=findings,
        ipv4_intel=ipv4_intel,
        os_snapshot=os_snapshot,
        dns_report=dns_report,
        browser_signals=browser_signals,
        udp_stun=udp_stun,
        baseline=baseline,
        ip_observations=ip_observations,
        primary_ipv4=primary_ipv4,
    )
    device_type = _detect_device_type(os_snapshot, browser_signals)

    report = VerificationReport(
        report_id=uuid.uuid4().hex[:12],
        mode=mode,
        machine_label=machine_label,
        overall_verdict=overall_verdict,
        overall_confidence=overall_conf,
        authenticity_score=auth_score,
        score_grade=score_grade,
        score_breakdown=score_breakdown,
        device_type=device_type,
        summary=summary,
        primary_ipv4=primary_ipv4,
        primary_ipv6=primary_ipv6,
        server_peer_ip=server_peer_ip,
        direct_ipv4=direct_ipv4,
        proxy_ipv4=proxy_ipv4,
        udp_public_ip=udp_public_ip,
        ipv4_intel=ipv4_intel,
        ipv6_intel=ipv6_intel,
        claimed_vpn=claimed_vpn,
        baseline_used=baseline,
        ip_observations=ip_observations,
        udp_stun=udp_stun,
        os_snapshot=os_snapshot,
        dns_report=dns_report,
        browser_signals=browser_signals,
        findings=findings,
        conflicts=conflicts,
        limitations=limitations,
    )
    report.seal_integrity_hash()
    return report
