from __future__ import annotations

import ipaddress
from pathlib import Path
import struct
import sys
import tempfile
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fastapi.testclient import TestClient  # noqa: E402

from wai.collectors.udp_stun import _STUN_MAGIC_COOKIE, _build_binding_request, _parse_binding_response  # noqa: E402
from wai.config import WAIConfig  # noqa: E402
from wai.correlator import correlate_report  # noqa: E402
from wai.dns_server import AuthoritativeDNSLeakStore, _build_nxdomain_reply, _extract_qname  # noqa: E402
from wai.models import (  # noqa: E402
    AgentUploadPayload,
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
from wai.self_test import run_self_test  # noqa: E402
from wai.server import create_app, extract_verified_peer_ip  # noqa: E402
from wai.storage import WAIStorage  # noqa: E402


class _FakeClientAddr:
    def __init__(self, host: str) -> None:
        self.host = host


class _FakeRequest:
    def __init__(self, peer: str, headers: dict[str, str] | None = None) -> None:
        self.client = _FakeClientAddr(peer)
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}


class TestWAISystem(unittest.TestCase):
    def test_builtin_self_test_all_8_scenarios_pass(self) -> None:
        res = run_self_test()
        self.assertTrue(res["all_passed"], f"Self-test failed: {res}")
        self.assertEqual(res["passed"], 8)

    def test_insufficient_evidence_when_all_probes_fail(self) -> None:
        rep = correlate_report(
            mode="local",
            machine_label="offline-pc",
            ip_observations=[ProviderIPObservation(provider="ipify_v4", error="TimeoutError")],
        )
        self.assertEqual(rep.overall_verdict, VerdictClass.INSUFFICIENT_EVIDENCE)
        self.assertTrue(len(rep.evidence_sha256) == 64)

    def test_claimed_vpn_country_mismatch_returns_inconsistent(self) -> None:
        rep = correlate_report(
            mode="local",
            machine_label="pc",
            ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
            ipv4_intel=IPIntelSummary(ip="49.12.10.20", asn="AS24940", country_code="DE", country_name="Germany"),
            claimed_vpn=ClaimedVPN(expected_country="NL"),
        )
        self.assertEqual(rep.overall_verdict, VerdictClass.INCONSISTENT)
        self.assertTrue(any("Expected country 'NL'" in c for c in rep.conflicts))

    def test_anti_spoofing_peer_ip_ignores_forged_xff_by_default(self) -> None:
        cfg_strict = WAIConfig(mode="server", trusted_proxies=[])
        req = _FakeRequest("203.0.113.5", {"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(extract_verified_peer_ip(req, cfg_strict), "203.0.113.5")

        cfg_proxy = WAIConfig(mode="server", trusted_proxies=["10.0.0.0/8", "127.0.0.1/32"])
        req_from_nginx = _FakeRequest("10.0.0.2", {"X-Forwarded-For": "198.51.100.42, 10.0.0.2"})
        self.assertEqual(extract_verified_peer_ip(req_from_nginx, cfg_proxy), "198.51.100.42")

        # Forged XFF from untrusted public peer is STILL ignored even when trusted_proxies is set!
        self.assertEqual(extract_verified_peer_ip(req, cfg_proxy), "203.0.113.5")

    def test_udp_stun_xor_mapped_address_roundtrip(self) -> None:
        req, tx = _build_binding_request()
        self.assertEqual(len(req), 20)
        # Synthesize RFC 5389 Binding Success Response with XOR-MAPPED-ADDRESS for 198.51.100.77:54321
        ip_int = int(ipaddress.IPv4Address("198.51.100.77")) ^ _STUN_MAGIC_COOKIE
        xport = 54321 ^ (_STUN_MAGIC_COOKIE >> 16)
        attr_val = struct.pack("!BBHI", 0, 0x01, xport, ip_int)
        attr = struct.pack("!HH", 0x0020, len(attr_val)) + attr_val
        resp = struct.pack("!HHI12s", 0x0101, len(attr), _STUN_MAGIC_COOKIE, tx) + attr

        ip, port = _parse_binding_response(resp, tx)
        self.assertEqual(ip, "198.51.100.77")
        self.assertEqual(port, 54321)

    def test_authoritative_dns_parser_and_store(self) -> None:
        # Build minimal DNS query for "1.abc12345.dns.wai.test"
        labels = [b"1", b"abc12345", b"dns", b"wai", b"test"]
        qname_bytes = b"".join(bytes([len(l)]) + l for l in labels) + b"\x00"
        packet = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0) + qname_bytes + struct.pack("!HH", 1, 1)
        self.assertEqual(_extract_qname(packet), "1.abc12345.dns.wai.test")
        reply = _build_nxdomain_reply(packet)
        self.assertEqual(reply[:2], b"\xbe\xef")

        store = AuthoritativeDNSLeakStore()
        store.record("abc12345", "1.1.1.1")
        store.record("abc12345", "8.8.8.8")
        self.assertEqual(store.get_resolvers("abc12345"), ["1.1.1.1", "8.8.8.8"])

    def test_storage_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = WAIStorage(Path(tmp))
            rep = correlate_report(
                mode="local",
                machine_label="lab-pc",
                ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="1.2.3.4", ip_version=4)],
            )
            store.save_report(rep)
            loaded = store.get_report(rep.report_id)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.evidence_sha256, rep.evidence_sha256)
            self.assertEqual(len(store.list_reports(machine_label="lab-pc")), 1)

    def test_fastapi_csrf_guard_and_agent_submission(self) -> None:
        cfg = WAIConfig(mode="local", api_token="secret-token")
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(cfg, data_dir=Path(tmp))
            with TestClient(app) as client:
                r_home = client.get("/")
                self.assertEqual(r_home.status_code, 200)
                self.assertIn("WAI — Where Am I?", r_home.text)

                r_manifest = client.get("/manifest.json")
                self.assertEqual(r_manifest.status_code, 200)
                self.assertEqual(r_manifest.json()["short_name"], "WAI Verifier")

                r_health = client.get("/api/health")
                self.assertEqual(r_health.status_code, 200)
                self.assertEqual(r_health.json()["status"], "ok")

                r_st = client.get("/api/self-test")
                self.assertEqual(r_st.status_code, 200)
                self.assertTrue(r_st.json()["all_passed"])

                # Without token/CSRF, POST /api/scan must be rejected (401/403)
                r_unauth = client.post("/api/scan", json={})
                self.assertIn(r_unauth.status_code, (401, 403))

                # Authenticated remote agent upload succeeds and persists to isolated temp DB
                payload = AgentUploadPayload(
                    machine_label="Remote-Test-PC",
                    os_snapshot=OSNetworkSnapshot(collected=True, os_name="Windows 11", hostname="Remote-Test-PC"),
                    ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="127.0.0.1", ip_version=4)],
                )
                r_sub = client.post(
                    "/api/agent/submit",
                    content=payload.model_dump_json(),
                    headers={"Authorization": "Bearer secret-token", "Content-Type": "application/json"},
                )
                self.assertEqual(r_sub.status_code, 200)
                body = r_sub.json()
                self.assertEqual(body["machine_label"], "Remote-Test-PC")
                self.assertEqual(body["mode"], "remote_agent")
                self.assertIn("authenticity_score", body)

                # Verify Windows, Linux, and standalone wai_agent.py download endpoints
                r_agent = client.get("/api/download/agent")
                self.assertEqual(r_agent.status_code, 200)
                self.assertIn("wai_agent.py", r_agent.headers.get("content-disposition", ""))
                self.assertNotIn("__WAI_DEFAULT_SERVER__", r_agent.text)
                compile(r_agent.text, "wai_agent.py", "exec")  # guaranteed valid Python!

                r_win = client.get("/api/download/launcher/windows")
                self.assertEqual(r_win.status_code, 200)
                self.assertIn("run_wai_windows.ps1", r_win.headers.get("content-disposition", ""))
                self.assertIn("/api/download/agent", r_win.text)

                r_lin = client.get("/api/download/launcher/linux")
                self.assertEqual(r_lin.status_code, 200)
                self.assertIn("run_wai_linux.sh", r_lin.headers.get("content-disposition", ""))
                self.assertIn("/api/download/agent", r_lin.text)

    def test_strict_authenticity_score_100_vs_datacenter_vs_leak(self) -> None:
        baseline = ISPBaseline(
            saved_at="2026-01-01T00:00:00Z",
            ipv4="84.112.44.10",
            ipv4_prefix_24="84.112.44.0/24",
            asn="AS64512",
            org="Example Residential ISP",
            country_code="US",
        )
        # 1. Truly native residential Canada exit + matching TZ/lang/WebRTC/UDP/DNS/OS + separated baseline -> 100%!
        ca_res_intel = IPIntelSummary(
            ip="99.240.10.20", asn="AS812", asn_holder="Rogers Communications Canada Inc.",
            country_code="CA", country_name="Canada", timezone="America/Toronto",
            network_type="Residential / ISP / Enterprise", sources_consulted=["ripestat", "ipinfo"],
        )
        rep_100 = correlate_report(
            mode="local",
            machine_label="ca-home",
            ip_observations=[
                ProviderIPObservation(provider="ipify_v4", ip="99.240.10.20", ip_version=4),
                ProviderIPObservation(provider="ipinfo", ip="99.240.10.20", ip_version=4),
            ],
            ipv4_intel=ca_res_intel,
            udp_stun=[UDPStunResult(server="stun.cloudflare.com:3478", public_ip="99.240.10.20", public_port=50000)],
            os_snapshot=OSNetworkSnapshot(collected=True, os_name="Windows 11"),
            dns_report=DNSLeakReport(
                tested=True, method="external_dns_oracle",
                resolvers=[DNSResolverObservation(ip="99.240.0.1", source="external_oracle", asn="AS812", country_code="CA")],
            ),
            browser_signals=BrowserSignals(
                webrtc_srflx_ips=["99.240.10.20"],
                timezone="America/Toronto",
                languages=["en-CA", "en"],
                webgl_renderer="ANGLE (NVIDIA GeForce RTX 4060 Direct3D11)",
            ),
            baseline=baseline,
        )
        self.assertEqual(rep_100.authenticity_score, 100, f"Expected 100%, got {rep_100.authenticity_score}: {rep_100.score_breakdown}")
        self.assertEqual(rep_100.score_grade, "NATIVE / INDISTINGUISHABLE")

        # 2. Clean Datacenter VPN (zero leaks, matching TZ) MUST be capped <= 75% (not native home PC!)
        dc_intel = IPIntelSummary(
            ip="49.12.10.20", asn="AS24940", asn_holder="Hetzner Online GmbH",
            country_code="DE", country_name="Germany", timezone="Europe/Berlin",
            is_hosting_or_datacenter=True, is_vpn_or_proxy_suspected=True,
            network_type="Hosting / Datacenter / VPN",
        )
        rep_dc = correlate_report(
            mode="local",
            machine_label="de-vpn",
            ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
            ipv4_intel=dc_intel,
            udp_stun=[UDPStunResult(server="stun.cloudflare.com:3478", public_ip="49.12.10.20", public_port=50000)],
            os_snapshot=OSNetworkSnapshot(collected=True, os_name="Windows 11", active_vpn_adapters=["WireGuard"]),
            dns_report=DNSLeakReport(
                tested=True, method="external_dns_oracle",
                resolvers=[DNSResolverObservation(ip="1.1.1.1", source="external_oracle", country_code="DE", is_public_resolver=True)],
            ),
            browser_signals=BrowserSignals(webrtc_srflx_ips=["49.12.10.20"], timezone="Europe/Berlin", languages=["de-DE"]),
            baseline=baseline,
        )
        self.assertLessEqual(rep_dc.authenticity_score, 75)

        # 3. Any WebRTC / UDP / Baseline leak MUST be <= 25% (COMPROMISED)
        rep_leak = correlate_report(
            mode="local",
            machine_label="leaking-pc",
            ip_observations=[ProviderIPObservation(provider="ipify_v4", ip="49.12.10.20", ip_version=4)],
            ipv4_intel=dc_intel,
            udp_stun=[UDPStunResult(server="stun.cloudflare.com:3478", public_ip="84.112.44.10", public_port=40000)],
            baseline=baseline,
        )
        self.assertLessEqual(rep_leak.authenticity_score, 25)
        self.assertEqual(rep_leak.score_grade, "COMPROMISED / LEAKING")


if __name__ == "__main__":
    unittest.main()
