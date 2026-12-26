from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
import time

from ..config import STUN_SERVERS
from ..models import UDPStunResult


_STUN_MAGIC_COOKIE = 0x2112A442
_ATTR_MAPPED_ADDRESS = 0x0001
_ATTR_XOR_MAPPED_ADDRESS = 0x0020


def _build_binding_request() -> tuple[bytes, bytes]:
    tx_id = os.urandom(12)
    header = struct.pack("!HHI12s", 0x0001, 0, _STUN_MAGIC_COOKIE, tx_id)
    return header, tx_id


def _parse_binding_response(data: bytes, expected_tx: bytes) -> tuple[str | None, int | None]:
    if len(data) < 20:
        return None, None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != 0x0101 or cookie != _STUN_MAGIC_COOKIE or tx_id != expected_tx:
        return None, None

    offset = 20
    end = min(len(data), 20 + msg_len)
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        val = data[offset : offset + attr_len]
        offset += (attr_len + 3) & ~3  # 4-byte aligned

        if attr_type == _ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0] ^ (_STUN_MAGIC_COOKIE >> 16)
            if family == 0x01 and len(val) >= 8:
                xip = struct.unpack("!I", val[4:8])[0] ^ _STUN_MAGIC_COOKIE
                return str(ipaddress.IPv4Address(xip)), xport
            if family == 0x02 and len(val) >= 20:
                mask = struct.pack("!I12s", _STUN_MAGIC_COOKIE, expected_tx)
                raw_ip = bytes(a ^ b for a, b in zip(val[4:20], mask))
                return str(ipaddress.IPv6Address(raw_ip)), xport

        if attr_type == _ATTR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if family == 0x01:
                return str(ipaddress.IPv4Address(val[4:8])), port
            if family == 0x02 and len(val) >= 20:
                return str(ipaddress.IPv6Address(val[4:20])), port

    return None, None


def _stun_sync(host: str, port: int, timeout: float = 3.5) -> UDPStunResult:
    label = f"{host}:{port}"
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        req, tx = _build_binding_request()
        sock.sendto(req, (host, port))
        resp, _ = sock.recvfrom(2048)
        rtt = round((time.perf_counter() - t0) * 1000.0, 1)
        ip, mapped_port = _parse_binding_response(resp, tx)
        if not ip:
            return UDPStunResult(server=label, rtt_ms=rtt, error="No mapped address in STUN response")
        return UDPStunResult(server=label, public_ip=ip, public_port=mapped_port, rtt_ms=rtt)
    except Exception as e:
        return UDPStunResult(
            server=label,
            rtt_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            error=f"{type(e).__name__}: {str(e)[:100]}",
        )
    finally:
        sock.close()


async def probe_udp_stun(timeout: float = 3.5) -> list[UDPStunResult]:
    """Send real RFC 5389 raw UDP STUN probes to expose UDP egress IP (catches TCP-only proxy leaks!)."""
    loop = asyncio.get_running_loop()
    tasks = [
        loop.run_in_executor(None, _stun_sync, host, port, timeout)
        for host, port in STUN_SERVERS
    ]
    return list(await asyncio.gather(*tasks))
