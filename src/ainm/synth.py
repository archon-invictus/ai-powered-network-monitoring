"""Build synthetic packet captures.

Used by the test suite and the evaluation corpus. Building frames by hand keeps
the tests honest: they exercise the real parser and the real detectors over bytes,
rather than injecting pre-decoded objects.

Checksums are left as zero — the parser does not verify them, and computing them
would add noise without testing anything.
"""

from __future__ import annotations

import struct
from pathlib import Path

__all__ = [
    "ethernet",
    "ipv4",
    "tcp",
    "udp",
    "dns_query",
    "tcp_frame",
    "udp_frame",
    "dns_frame",
    "write_pcap",
]

_SRC_MAC = b"\x02\x00\x00\x00\x00\x01"
_DST_MAC = b"\x02\x00\x00\x00\x00\x02"

_PROTO_TCP = 6
_PROTO_UDP = 17


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return _DST_MAC + _SRC_MAC + struct.pack(">H", ethertype) + payload


def ipv4(src: str, dst: str, protocol: int, payload: bytes, ttl: int = 64) -> bytes:
    total_length = 20 + len(payload)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        0,
        0,
        ttl,
        protocol,
        0,
        _pack_ip(src),
        _pack_ip(dst),
    )
    return header + payload


def tcp(src_port: int, dst_port: int, payload: bytes = b"", flags: int = 0x18) -> bytes:
    return (
        struct.pack(">HHIIBBHHH", src_port, dst_port, 0, 0, 0x50, flags, 65535, 0, 0) + payload
    )


def udp(src_port: int, dst_port: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def dns_query(name: str) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return header + question + b"\x00" + struct.pack(">HH", 1, 1)


def tcp_frame(src: str, dst: str, src_port: int, dst_port: int, size: int) -> bytes:
    """A TCP frame padded so the on-wire length is ``size`` bytes."""
    overhead = 14 + 20 + 20
    payload = b"\x00" * max(0, size - overhead)
    return ethernet(ipv4(src, dst, _PROTO_TCP, tcp(src_port, dst_port, payload)))


def udp_frame(src: str, dst: str, src_port: int, dst_port: int, payload: bytes = b"") -> bytes:
    return ethernet(ipv4(src, dst, _PROTO_UDP, udp(src_port, dst_port, payload)))


def dns_frame(src: str, resolver: str, name: str, src_port: int = 40000) -> bytes:
    return udp_frame(src, resolver, src_port, 53, dns_query(name))


def write_pcap(path: str | Path, packets: list[tuple[float, bytes]]) -> Path:
    """Write frames as a classic little-endian pcap with microsecond stamps."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    with destination.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, frame in packets:
            seconds = int(timestamp)
            micros = int(round((timestamp - seconds) * 1_000_000))
            handle.write(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
            handle.write(frame)

    return destination


def _pack_ip(address: str) -> bytes:
    return bytes(int(part) for part in address.split("."))
