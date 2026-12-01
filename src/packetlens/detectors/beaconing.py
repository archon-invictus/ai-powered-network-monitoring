"""Beaconing detection.

Command-and-control implants check in on a timer. Human and application traffic
is bursty; a beacon is periodic. The coefficient of variation (standard deviation
over mean) of inter-arrival times captures that directly: ordinary traffic sits
well above 0.5, a jittered beacon sits near 0.1, a naive one near 0.0.

This is a rule, not a model, on purpose — the evidence is a number an analyst can
check by hand.
"""

from __future__ import annotations

import statistics

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.models import Finding, Flow, Severity

__all__ = ["BeaconingDetector"]

MIN_PACKETS = 8
MIN_DURATION = 20.0
CV_SUSPICIOUS = 0.20
CV_STRONG = 0.10
MIN_INTERVAL = 0.5
MAX_INTERVAL = 3600.0


class BeaconingDetector(Detector):
    id = "NET101"
    name = "Periodic beaconing"
    description = "Regular inter-arrival times consistent with C2 check-in"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []

        for flow in ctx.flows:
            if flow.packet_count < MIN_PACKETS or flow.duration < MIN_DURATION:
                continue

            iats = [dt for dt in flow.inter_arrival_times() if dt > 0]
            if len(iats) < MIN_PACKETS - 1:
                continue

            mean_iat = statistics.fmean(iats)
            if not (MIN_INTERVAL <= mean_iat <= MAX_INTERVAL):
                continue

            cv = statistics.pstdev(iats) / mean_iat
            if cv > CV_SUSPICIOUS:
                continue

            severity = Severity.HIGH if cv <= CV_STRONG else Severity.MEDIUM
            findings.append(
                Finding(
                    detector_id=self.id,
                    severity=severity,
                    title="Periodic beaconing detected",
                    description=(
                        f"Flow shows {flow.packet_count} packets at a near-constant "
                        f"interval of {mean_iat:.1f}s (CV {cv:.3f}). Periodic check-ins "
                        "are characteristic of command-and-control, though some polling "
                        "clients and health checks look similar."
                    ),
                    evidence=(
                        f"cv={cv:.3f} mean_interval={mean_iat:.2f}s "
                        f"packets={flow.packet_count} duration={flow.duration:.1f}s"
                    ),
                    source=f"{flow.src[0]}:{flow.src[1]}",
                    destination=f"{flow.dst[0]}:{flow.dst[1]}",
                    score=round(1.0 - min(cv / CV_SUSPICIOUS, 1.0), 3),
                )
            )

        return findings


def is_beacon(flow: Flow) -> bool:
    """Convenience predicate used by tests and the evaluation harness."""
    return bool(BeaconingDetector().run(_single(flow)))


def _single(flow: Flow):  # noqa: ANN001
    from packetlens.models import Report

    return DetectorContext(flows=[flow], report=Report(source="memory"))
