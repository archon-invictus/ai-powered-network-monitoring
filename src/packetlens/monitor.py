"""Continuous monitoring over a live packet stream.

The offline path analyses a finished capture; this path analyses a *moving
window* of traffic and emits alerts as it goes. Three things make that different
from just calling ``analyse`` in a loop:

* **A flow table with idle expiry.** A live capture never ends, so flows have to
  be retired or memory grows without bound.
* **Windowed analysis.** Detectors run over the flows seen in the last window,
  not over everything since start-up, so a beacon that stopped is not reported
  forever.
* **Alert suppression.** The same beacon will be detected in every window. Without
  de-duplication the console becomes unreadable within a minute, which is the
  fastest way to get a monitor turned off.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from packetlens.detectors import ALL_DETECTORS, Detector
from packetlens.detectors.base import DetectorContext
from packetlens.models import Finding, Flow, Packet, Report, flow_key

__all__ = ["Monitor", "MonitorConfig", "FlowTable"]

_ANOMALY_DETECTOR = "NET105"


@dataclass
class MonitorConfig:
    """Tunables for continuous monitoring."""

    window_seconds: float = 30.0
    idle_timeout: float = 60.0
    suppress_seconds: float = 300.0
    detectors: tuple[Detector, ...] = ALL_DETECTORS
    host_filter: str | None = None
    port_filter: int | None = None
    # The unsupervised detector is far noisier on a 30-second window than on a
    # full capture: with fewer flows, more of them look unusual. In live mode it
    # therefore needs a higher bar and a per-window cap, or it drowns the rules.
    anomaly_threshold: float = 0.80
    max_anomalies_per_window: int = 3


class FlowTable:
    """Bidirectional flows with idle expiry."""

    def __init__(self, idle_timeout: float = 60.0) -> None:
        self.idle_timeout = idle_timeout
        self._flows: dict[tuple, Flow] = {}
        self._last_seen: dict[tuple, float] = {}

    def add(self, packet: Packet) -> None:
        key = flow_key(packet, bidirectional=True)
        flow = self._flows.get(key)
        if flow is None:
            flow = Flow(key=key)
            self._flows[key] = flow
        flow.packets.append(packet)
        self._last_seen[key] = packet.timestamp

    def flows(self) -> list[Flow]:
        return list(self._flows.values())

    def expire(self, now: float) -> int:
        """Drop flows idle longer than the timeout. Returns how many were dropped."""
        stale = [
            key for key, seen in self._last_seen.items() if now - seen > self.idle_timeout
        ]
        for key in stale:
            self._flows.pop(key, None)
            self._last_seen.pop(key, None)
        return len(stale)

    def __len__(self) -> int:
        return len(self._flows)


@dataclass
class MonitorStats:
    packets: int = 0
    windows: int = 0
    alerts: int = 0
    suppressed: int = 0
    expired_flows: int = 0


class Monitor:
    """Feed packets in, get findings out."""

    def __init__(
        self,
        config: MonitorConfig | None = None,
        *,
        emit: Callable[[Finding], None] | None = None,
    ) -> None:
        self.config = config or MonitorConfig()
        self._emit = emit
        self.table = FlowTable(self.config.idle_timeout)
        self.stats = MonitorStats()

        self._window_start: float | None = None
        self._last_timestamp: float | None = None
        self._last_emit: dict[tuple[str, str, str], float] = {}

    # -- public API ---------------------------------------------------------

    def feed(self, packet: Packet) -> list[Finding]:
        """Add one packet; returns findings if a window boundary was crossed."""
        if not self._accepts(packet):
            return []

        if self._window_start is None:
            self._window_start = packet.timestamp

        self.table.add(packet)
        self.stats.packets += 1
        self._last_timestamp = packet.timestamp

        if packet.timestamp - self._window_start < self.config.window_seconds:
            return []

        return self._run_window(packet.timestamp)

    def flush(self) -> list[Finding]:
        """Analyse whatever is left — call once at shutdown.

        Uses the last packet's timestamp as "now". Using ``window_start + window``
        instead would put the clock in the future and expire every flow before it
        could be analysed.
        """
        if self._window_start is None:
            return []
        return self._run_window(self._last_timestamp or self._window_start, final=True)

    # -- internals ----------------------------------------------------------

    def _accepts(self, packet: Packet) -> bool:
        host = self.config.host_filter
        if host and host not in (packet.src_ip, packet.dst_ip):
            return False
        port = self.config.port_filter
        return not (port and port not in (packet.src_port, packet.dst_port))

    def _run_window(self, now: float, *, final: bool = False) -> list[Finding]:
        self.stats.windows += 1
        self.stats.expired_flows += self.table.expire(now)

        flows = self.table.flows()
        self._window_start = None if final else now

        if not flows:
            return []

        report = Report(source="live", packets=self.stats.packets, flows=len(flows))
        ctx = DetectorContext(flows=flows, report=report)

        fresh: list[Finding] = []
        for detector in self.config.detectors:
            try:
                found = detector.run(ctx)
            except Exception:  # noqa: BLE001 - a live monitor must not die on one detector
                continue

            if detector.id == _ANOMALY_DETECTOR:
                found = [f for f in found if f.score >= self.config.anomaly_threshold][
                    : self.config.max_anomalies_per_window
                ]

            for finding in found:
                report.add(finding)
                if self._is_new(finding, now):
                    fresh.append(finding)
                    self.stats.alerts += 1
                    if self._emit is not None:
                        self._emit(finding)
                else:
                    self.stats.suppressed += 1

        return fresh

    def _is_new(self, finding: Finding, now: float) -> bool:
        key = (finding.detector_id, finding.source, finding.destination)
        previous = self._last_emit.get(key)
        if previous is not None and now - previous < self.config.suppress_seconds:
            return False
        self._last_emit[key] = now
        return True
