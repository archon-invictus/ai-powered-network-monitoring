"""Minimal pcap reader, standard library only.

Supports classic ``.pcap`` with Ethernet, raw-IP and Linux-cooked link types,
both byte orders, and microsecond or nanosecond timestamps. ``.pcapng`` is
detected and rejected with a clear message rather than parsed incorrectly.

Writing this rather than depending on a library has two benefits: the tool stays
dependency-free, and the decoding is auditable — which matters for a detection
tool whose output people are meant to trust.
"""

from __future__ import annotations

import socket
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from packetlens.models import Packet

__all__ = [
    "PcapError",
    "read_pcap",
    "read_pcap_stream",
    "decode_frame",
    "dns_qname",
    "packet_count",
    "LINKTYPE_ETHERNET",
]

_MAGIC_US = 0xA1B2C3D4
_MAGIC_NS = 0xA1B23C4D
_MAGIC_PCAPNG = b"\x0a\x0d\x0d\x0a"

LINKTYPE_ETHERNET = 1
_LINK_RAW = 101
_LINK_LINUX_SLL = 113

_ETH_IPV4 = 0x0800
_ETH_IPV6 = 0x86DD
_ETH_VLAN = 0x8100

_PROTO_ICMP = 1
_PROTO_TCP = 6
_PROTO_UDP = 17

_PROTOCOL_NAMES = {_PROTO_ICMP: "ICMP", _PROTO_TCP: "TCP", _PROTO_UDP: "UDP"}


class PcapError(ValueError):
    """Raised when a capture cannot be read."""


def read_pcap(path: str | Path) -> Iterator[Packet]:
    """Yield packets from a classic pcap file."""
    with open(path, "rb") as handle:
        yield from read_pcap_stream(handle)


def read_pcap_stream(handle: BinaryIO) -> Iterator[Packet]:
    """Yield packets from an open pcap stream.

    Takes a file object rather than a path so the same parser serves
    ``tcpdump -w - | packetlens monitor --stdin``.
    """
    header = handle.read(24)
    if len(header) < 24:
        raise PcapError("stream too short to be a pcap capture")

    magic = header[:4]
    if magic == _MAGIC_PCAPNG:
        raise PcapError(
            "pcapng is not supported. Convert first:\n"
            "  editcap -F pcap in.pcapng out.pcap"
        )

    if struct.unpack("<I", magic)[0] in (_MAGIC_US, _MAGIC_NS):
        endian, nano = "<", struct.unpack("<I", magic)[0] == _MAGIC_NS
    elif struct.unpack(">I", magic)[0] in (_MAGIC_US, _MAGIC_NS):
        endian, nano = ">", struct.unpack(">I", magic)[0] == _MAGIC_NS
    else:
        raise PcapError(f"unrecognised pcap magic {magic.hex()}")

    linktype = struct.unpack(endian + "I", header[20:24])[0]
    divisor = 1_000_000_000 if nano else 1_000_000

    while True:
        record = handle.read(16)
        if len(record) < 16:
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", record)
        data = handle.read(incl_len)
        if len(data) < incl_len:
            break

        timestamp = ts_sec + ts_frac / divisor
        packet = decode_frame(data, timestamp, linktype, max(orig_len, incl_len))
        if packet is not None:
            yield packet


def packet_count(path: str | Path) -> int:
    return sum(1 for _ in read_pcap(path))


def decode_frame(
    data: bytes, timestamp: float, linktype: int, length: int
) -> Packet | None:
    """Decode one link-layer frame. Shared by file, stdin and live capture."""
    try:
        if linktype == LINKTYPE_ETHERNET:
            return _from_ethernet(data, timestamp, length)
        if linktype == _LINK_RAW:
            return _from_ip(data, 0, timestamp, length)
        if linktype == _LINK_LINUX_SLL:
            if len(data) < 16:
                return None
            ethertype = struct.unpack(">H", data[14:16])[0]
            return _from_ethertype(data, 16, ethertype, timestamp, length)
    except (struct.error, IndexError, ValueError):
        return None
    return None


def _from_ethernet(data: bytes, timestamp: float, length: int) -> Packet | None:
    if len(data) < 14:
        return None
    ethertype = struct.unpack(">H", data[12:14])[0]
    offset = 14

    # Unwrap a single 802.1Q VLAN tag.
    if ethertype == _ETH_VLAN and len(data) >= 18:
        ethertype = struct.unpack(">H", data[16:18])[0]
        offset = 18

    return _from_ethertype(data, offset, ethertype, timestamp, length)


def _from_ethertype(
    data: bytes, offset: int, ethertype: int, timestamp: float, length: int
) -> Packet | None:
    if ethertype == _ETH_IPV4:
        return _from_ip(data, offset, timestamp, length)
    if ethertype == _ETH_IPV6:
        return _from_ipv6(data, offset, timestamp, length)
    return None


def _from_ip(data: bytes, offset: int, timestamp: float, length: int) -> Packet | None:
    if len(data) < offset + 20:
        return None

    version_ihl = data[offset]
    if version_ihl >> 4 != 4:
        return None

    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < offset + ihl:
        return None

    protocol = data[offset + 9]
    src_ip = socket.inet_ntoa(data[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(data[offset + 16 : offset + 20])

    return _transport(
        data, offset + ihl, protocol, src_ip, dst_ip, timestamp, length
    )


def _from_ipv6(data: bytes, offset: int, timestamp: float, length: int) -> Packet | None:
    if len(data) < offset + 40:
        return None
    # Extension headers are not walked; only a directly-following TCP/UDP is decoded.
    next_header = data[offset + 6]
    src_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : offset + 40])
    return _transport(data, offset + 40, next_header, src_ip, dst_ip, timestamp, length)


def _transport(
    data: bytes,
    offset: int,
    protocol: int,
    src_ip: str,
    dst_ip: str,
    timestamp: float,
    length: int,
) -> Packet | None:
    name = _PROTOCOL_NAMES.get(protocol)
    if name is None:
        return None

    src_port = dst_port = 0
    payload = b""

    if name == "TCP":
        if len(data) < offset + 20:
            return None
        src_port, dst_port = struct.unpack(">HH", data[offset : offset + 4])
        header_len = (data[offset + 12] >> 4) * 4
        payload = data[offset + header_len :]
    elif name == "UDP":
        if len(data) < offset + 8:
            return None
        src_port, dst_port = struct.unpack(">HH", data[offset : offset + 4])
        payload = data[offset + 8 :]

    return Packet(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=name,
        length=length,
        payload=payload,
    )


def dns_qname(payload: bytes) -> str | None:
    """Extract the first question name from a DNS payload."""
    if len(payload) < 12:
        return None
    qdcount = struct.unpack(">H", payload[4:6])[0]
    if qdcount < 1:
        return None

    labels: list[str] = []
    index = 12
    while index < len(payload):
        length = payload[index]
        if length == 0:
            break
        if length & 0xC0:  # compression pointer — not valid in the question section
            break
        label = payload[index + 1 : index + 1 + length]
        if len(label) != length:
            break
        labels.append(label.decode("latin-1"))
        index += 1 + length

    return ".".join(labels) if labels else None
