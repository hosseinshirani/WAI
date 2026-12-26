from __future__ import annotations

from typing import Any

from .correlator import correlate_report
from .models import (
    BrowserSignals,
    ClaimedVPN,
    DNSLeakReport,
    DNSResolverObservation,
    IPIntelSummary,
    ISPBaseline,
    OSNetworkSnapshot,
    ProviderIPObservation,
    UDPStunResult,
    VerdictClass,
)


def run_self_test() -> dict[str, Any]:
    """
    Runs 8 deterministic ground-truth scenarios through correlate_report()
    to verify leak detection, conflict handling, baseline matching, and scoring.
    """
    baseline = ISPBaseline(
        saved_at="2026-01-01T00:00:00Z",
        ipv4="84.112.44.10",
        ipv4_prefix_24="84.112.44.0/24",
        asn="AS64512",
        org="Example Residential ISP",
        country_code="US",
        dns_servers=["84.112.0.1"],
    )
    vpn_intel = IPIntelSummary(
        ip="49.12.10.20", asn="AS24940", asn_holder="Hetzner Online GmbH",
        country_code="DE", country_name="Germany", timezone="Europe/Berlin",
        is_hosting_or_datacenter=True, is_vpn_or_proxy_suspected=True,
        network_type="Hosting / Datacenter / VPN", sources_consulted=["ripestat", "ipinfo"],
    )
    isp_intel = IPIntelSummary(
        ip="84.112.44.10", asn="AS64512", asn_holder="Example Residential ISP",
        country_code="US", country_name="United States", timezone="America/New_York",
        network_type="Residential / ISP / Enterprise", sources_consulted=["ripestat", "ipinfo"],
    )

    cases: list[tuple[str, VerdictClass, Any]] = [
        (
            "clean_residential_isp",
            VerdictClass.CONSISTENT,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[
                    ProviderIPObservation(provider="ipify_v4", ip="84.112.44.10", ip_version=4),
                    ProviderIPObservation(provider="ipinfo", ip="84.112.44.10", ip_version=4),
                ],
                ipv4_intel=isp_intel,
                os_snapshot=OSNetworkSnapshot(collected=True, os_name="Windows 11"),
            ),
        ),
        (
            "verified_full_tunnel_vpn",
            VerdictClass.VERIFIED,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[
                    ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4),
                    ProviderIPObservation(provider="cloudflare_v4", ip="49.12.10.20", ip_version=4, colo="FRA"),
                ],
                ipv4_intel=vpn_intel,
                udp_stun=[UDPStunResult(server="stun.cloudflare.com:3478", public_ip="49.12.10.20", public_port=51000)],
                os_snapshot=OSNetworkSnapshot(collected=True, os_name="Windows 11", active_vpn_adapters=["WireGuard (wg0)"]),
                dns_report=DNSLeakReport(
                    tested=True, method="external_dns_oracle",
                    resolvers=[DNSResolverObservation(ip="1.1.1.1", source="external_oracle", country_code="DE", is_public_resolver=True)],
                ),
                browser_signals=BrowserSignals(webrtc_srflx_ips=["49.12.10.20"], timezone="Europe/Berlin"),
                claimed_vpn=ClaimedVPN(expected_country="DE", expected_provider="Hetzner", expected_asn="AS24940"),
                baseline=baseline,
            ),
        ),
        (
            "ipv6_leak_through_isp",
            VerdictClass.POTENTIAL_LEAK,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[
                    ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4),
                    ProviderIPObservation(provider="ipify_v6", path_type="ipv6", ip="2001:470:1::1", ip_version=6),
                ],
                ipv4_intel=vpn_intel,
                ipv6_intel=IPIntelSummary(ip="2001:470:1::1", ip_version=6, asn="AS64512", country_code="US"),
            ),
        ),
        (
            "dns_leak_matching_baseline_isp",
            VerdictClass.POTENTIAL_LEAK,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
                ipv4_intel=vpn_intel,
                dns_report=DNSLeakReport(
                    tested=True, method="external_dns_oracle",
                    resolvers=[DNSResolverObservation(ip="84.112.0.1", source="external_oracle", asn="AS64512", org="Example Residential ISP", country_code="US")],
                ),
                baseline=baseline,
            ),
        ),
        (
            "raw_udp_stun_leak_tcp_proxy",
            VerdictClass.POTENTIAL_LEAK,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
                ipv4_intel=vpn_intel,
                udp_stun=[UDPStunResult(server="stun.cloudflare.com:3478", public_ip="84.112.44.10", public_port=40000)],
                baseline=baseline,
            ),
        ),
        (
            "direct_vs_system_proxy_bypass",
            VerdictClass.POTENTIAL_LEAK,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[
                    ProviderIPObservation(provider="ipify_v4", path_type="proxy", ip="49.12.10.20", ip_version=4),
                    ProviderIPObservation(provider="ipify_v4", path_type="direct", ip="84.112.44.10", ip_version=4),
                ],
                ipv4_intel=vpn_intel,
                baseline=baseline,
            ),
        ),
        (
            "webrtc_public_ip_leak",
            VerdictClass.POTENTIAL_LEAK,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
                ipv4_intel=vpn_intel,
                browser_signals=BrowserSignals(webrtc_srflx_ips=["84.112.44.10"]),
            ),
        ),
        (
            "conflicting_providers_and_insufficient",
            VerdictClass.INCONSISTENT,
            correlate_report(
                mode="self_test", machine_label="test",
                ip_observations=[
                    ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4),
                    ProviderIPObservation(provider="ipinfo", ip="185.10.20.30", ip_version=4),
                ],
                ipv4_intel=vpn_intel,
            ),
        ),
    ]

    results = []
    passed = 0
    for name, expected, rep in cases:
        ok = rep.overall_verdict == expected and bool(rep.evidence_sha256)
        if ok:
            passed += 1
        results.append({
            "case": name,
            "expected": expected.value,
            "observed": rep.overall_verdict.value,
            "passed": ok,
            "sha256": rep.evidence_sha256[:16],
        })

    return {
        "all_passed": passed == len(cases),
        "passed": passed,
        "total": len(cases),
        "cases": results,
    }
