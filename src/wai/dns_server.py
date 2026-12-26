from __future__ import annotations

import asyncio
import logging
import struct
import time
from typing import Optional


logger = logging.getLogger("wai.dns")


def _extract_qname(packet: bytes) -> Optional[str]:
    """Minimal RFC 1035 DNS question name parser."""
    if len(packet) < 13:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(packet):
        length = packet[idx]
        if length == 0:
            break
        if length & 0xC0:
            return None  # compressed qname not expected in question
        idx += 1
        if idx + length > len(packet):
            return None
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    return ".".join(labels).lower() if labels else None


def _build_nxdomain_reply(query: bytes) -> bytes:
    """Return a clean minimal NXDOMAIN response so resolvers don't retry endlessly."""
    if len(query) < 12:
        return b""
    tx_id = query[:2]
    # QR=1 (response), AA=1 (authoritative), RD copied, RCODE=3 (NXDOMAIN)
    rd = query[2] & 0x01
    flags = 0x8403 | (rd << 8)
    header = tx_id + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
    # Echo question section
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    q_end = min(len(query), idx + 5)
    return header + query[12:q_end]


class AuthoritativeDNSLeakStore:
    """Thread/async-safe TTL store mapping nonce probe tokens -> recursive resolver IPs."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = ttl_seconds
        self._hits: dict[str, tuple[float, set[str]]] = {}

    def record(self, token: str, resolver_ip: str) -> None:
        now = time.time()
        self._prune(now)
        _, ips = self._hits.get(token, (now, set()))
        ips.add(resolver_ip)
        self._hits[token] = (now, ips)

    def get_resolvers(self, token: str) -> list[str]:
        self._prune(time.time())
        entry = self._hits.get(token)
        return sorted(entry[1]) if entry else []

    def _prune(self, now: float) -> None:
        expired = [k for k, (ts, _) in self._hits.items() if now - ts > self.ttl_seconds]
        for k in expired:
            del self._hits[k]


class _DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, domain: str, store: AuthoritativeDNSLeakStore) -> None:
        self.domain = domain.lower().rstrip(".")
        self.store = store
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        qname = _extract_qname(data)
        if qname and self.domain and qname.endswith(f".{self.domain}"):
            prefix = qname[: -(len(self.domain) + 1)]
            # Expected format: <seq>.<token> or <token>
            parts = prefix.split(".")
            token = parts[-1] if parts else ""
            if token and len(token) >= 6:
                self.store.record(token, addr[0])
                logger.debug("[DNS-53] token=%s resolver=%s qname=%s", token, addr[0], qname)
        if self.transport:
            reply = _build_nxdomain_reply(data)
            if reply:
                self.transport.sendto(reply, addr)


async def start_dns_leak_server(
    bind: str,
    port: int,
    domain: str,
    store: AuthoritativeDNSLeakStore,
) -> Optional[asyncio.DatagramTransport]:
    loop = asyncio.get_running_loop()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DNSProtocol(domain=domain, store=store),
            local_addr=(bind, port),
        )
        logger.info("Authoritative DNS leak listener active on %s:%d for *.%s", bind, port, domain)
        return transport  # type: ignore
    except OSError as e:
        logger.warning("Could not bind UDP DNS listener on %s:%d (%s) — continuing without built-in DNS.", bind, port, e)
        return None
