"""Packet sources: where packets come from.

One decoder, four inputs. Keeping this behind an interface means the monitor does
not care whether it is reading a file, a pipe or a live interface — which is also
what makes the monitor testable without root or a network.

Live capture uses ``AF_PACKET`` on Linux and therefore needs ``CAP_NET_RAW``
(root, or ``setcap cap_net_raw+ep`` on the interpreter). That requirement is
surfaced as a clear error rather than a stack trace.
"""

from __future__ import annotations

import socket
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Protocol

from packetlens.models import Packet
from packetlens.pcap import LINKTYPE_ETHERNET, decode_frame, read_pcap, read_pcap_stream

__all__ = [
    "CaptureError",
    "PacketSource",
    "PcapFileSource",
    "StdinPcapSource",
    "ReplaySource",
    "LiveCaptureSource",
]


class CaptureError(RuntimeError):
    """Raised when a capture source cannot start."""


class PacketSource(Protocol):
    """Anything that can yield packets."""

    def packets(self) -> Iterator[Packet]: ...


class PcapFileSource:
    """Read a capture as fast as possible."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def packets(self) -> Iterator[Packet]:
        yield from read_pcap(self.path)

    def __repr__(self) -> str:
        return f"PcapFileSource({self.path})"


class StdinPcapSource:
    """Read a pcap stream from a pipe.

    Usage: ``tcpdump -i eth0 -w - | packetlens monitor --stdin``
    """

    def __init__(self, stream: BinaryIO | None = None) -> None:
        self._stream = stream

    def packets(self) -> Iterator[Packet]:
        stream = self._stream or sys.stdin.buffer
        yield from read_pcap_stream(stream)

    def __repr__(self) -> str:
        return "StdinPcapSource()"


class ReplaySource:
    """Replay a capture with its original timing.

    ``speed`` multiplies the rate: 1.0 is real time, 100.0 is a hundred times
    faster. Used for demos and for exercising the monitor's windowing logic.
    """

    def __init__(self, path: str | Path, *, speed: float = 1.0) -> None:
        if speed <= 0:
            raise ValueError("speed must be positive")
        self.path = Path(path)
        self.speed = speed

    def packets(self) -> Iterator[Packet]:
        previous: float | None = None
        for packet in read_pcap(self.path):
            if previous is not None:
                gap = (packet.timestamp - previous) / self.speed
                if gap > 0:
                    time.sleep(min(gap, 5.0))
            previous = packet.timestamp
            yield packet

    def __repr__(self) -> str:
        return f"ReplaySource({self.path}, speed={self.speed})"


class LiveCaptureSource:
    """Capture from a live interface using AF_PACKET (Linux only)."""

    def __init__(self, interface: str, *, read_timeout: float = 1.0) -> None:
        self.interface = interface
        self.read_timeout = read_timeout
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True

    def packets(self) -> Iterator[Packet]:
        try:
            handle = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        except AttributeError as exc:
            raise CaptureError(
                "live capture requires AF_PACKET, which is Linux-only. "
                "Use --file or --stdin on other platforms."
            ) from exc
        except PermissionError as exc:
            raise CaptureError(self._permission_message()) from exc

        try:
            handle.bind((self.interface, 0))
        except OSError as exc:
            handle.close()
            raise CaptureError(
                f"cannot bind to interface {self.interface!r}: {exc}. "
                "Check the name with `ip link`."
            ) from exc

        handle.settimeout(self.read_timeout)
        try:
            while not self._stopped:
                try:
                    data, _ = handle.recvfrom(65535)
                except TimeoutError:
                    continue
                except OSError:
                    break

                packet = decode_frame(data, time.time(), LINKTYPE_ETHERNET, len(data))
                if packet is not None:
                    yield packet
        finally:
            handle.close()

    def _permission_message(self) -> str:
        return (
            "live capture needs CAP_NET_RAW.\n"
            "Either run as root, or grant the capability to your interpreter:\n"
            "  sudo setcap cap_net_raw+ep $(readlink -f $(which python3))\n"
            "You can also pipe a capture instead:\n"
            f"  sudo tcpdump -i {self.interface} -w - | packetlens monitor --stdin"
        )

    def __repr__(self) -> str:
        return f"LiveCaptureSource({self.interface})"
