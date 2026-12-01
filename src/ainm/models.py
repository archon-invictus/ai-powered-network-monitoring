"""Core data model for packet analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

__all__ = ["Finding", "Flow", "Packet", "Report", "Severity", "flow_key"]


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc


@dataclass(frozen=True, slots=True)
class Packet:
    """One decoded packet."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    payload: bytes = b""

    @property
    def is_dns(self) -> bool:
        return self.protocol == "UDP" and 53 in (self.src_port, self.dst_port)


def flow_key(packet: Packet, *, bidirectional: bool = True) -> tuple:
    """5-tuple, optionally normalised so both directions share a key."""
    endpoints = ((packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port))
    if bidirectional:
        endpoints = tuple(sorted(endpoints))
    return (endpoints[0], endpoints[1], packet.protocol)


@dataclass
class Flow:
    """Packets sharing a 5-tuple, plus derived statistics."""

    key: tuple
    packets: list[Packet] = field(default_factory=list)

    @property
    def start(self) -> float:
        return self.packets[0].timestamp if self.packets else 0.0

    @property
    def end(self) -> float:
        return self.packets[-1].timestamp if self.packets else 0.0

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def byte_count(self) -> int:
        return sum(p.length for p in self.packets)

    @property
    def src(self) -> tuple[str, int]:
        return (self.packets[0].src_ip, self.packets[0].src_port) if self.packets else ("", 0)

    @property
    def dst(self) -> tuple[str, int]:
        return (self.packets[0].dst_ip, self.packets[0].dst_port) if self.packets else ("", 0)

    @property
    def protocol(self) -> str:
        return self.packets[0].protocol if self.packets else ""

    def inter_arrival_times(self) -> list[float]:
        times = [p.timestamp for p in self.packets]
        return [b - a for a, b in zip(times, times[1:], strict=False)]

    def bytes_by_direction(self) -> tuple[int, int]:
        """Return ``(outbound, inbound)`` bytes.

        "Outbound" means sent by whichever endpoint spoke first. Note this is a
        pair, not ``(outbound, total)`` — callers that need a ratio must add them.
        """
        origin = self.src
        out = sum(p.length for p in self.packets if (p.src_ip, p.src_port) == origin)
        return out, self.byte_count - out

    def label(self) -> str:
        (s_ip, s_port), (d_ip, d_port) = self.key[0], self.key[1]
        return f"{s_ip}:{s_port} -> {d_ip}:{d_port} ({self.protocol})"


@dataclass(frozen=True)
class Finding:
    """One detection."""

    detector_id: str
    severity: Severity
    title: str
    description: str
    evidence: str
    source: str = ""
    destination: str = ""
    score: float = 0.0

    def sort_key(self) -> tuple[int, str]:
        return (-int(self.severity), self.detector_id)


@dataclass
class Report:
    """Aggregate analysis result."""

    source: str
    packets: int = 0
    flows: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())

    def counts_by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def count_at_or_above(self, threshold: Severity) -> int:
        return sum(1 for f in self.findings if f.severity >= threshold)
