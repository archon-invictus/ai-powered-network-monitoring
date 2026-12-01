"""Large outbound-dominant flows.

Exfiltration looks like an upload: bytes leave and almost nothing comes back. It
is a weak signal on its own — backups and legitimate uploads look identical — so
the thresholds are deliberately high and the finding says so.
"""

from __future__ import annotations

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.models import Finding, Severity

__all__ = ["ExfiltrationDetector"]

MIN_OUT_BYTES = 1_000_000
MIN_DURATION = 30.0
OUT_RATIO = 0.90


class ExfiltrationDetector(Detector):
    id = "NET104"
    name = "Outbound data transfer"
    description = "Large, one-directional outbound flows"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []

        for flow in ctx.flows:
            if flow.duration < MIN_DURATION:
                continue

            out_bytes, in_bytes = flow.bytes_by_direction()
            total = out_bytes + in_bytes
            if total == 0 or out_bytes < MIN_OUT_BYTES:
                continue

            ratio = out_bytes / total
            if ratio < OUT_RATIO:
                continue

            findings.append(
                Finding(
                    detector_id=self.id,
                    severity=Severity.MEDIUM,
                    title="Large one-way outbound transfer",
                    description=(
                        f"{out_bytes / 1_000_000:.1f} MB left {flow.src[0]} over "
                        f"{flow.duration:.0f}s with only {100 * (1 - ratio):.1f}% returning. "
                        "This matches exfiltration, but also backups and uploads — confirm "
                        "the destination is expected."
                    ),
                    evidence=(
                        f"out={out_bytes}B total={total}B ratio={ratio:.3f} "
                        f"duration={flow.duration:.0f}s"
                    ),
                    source=f"{flow.src[0]}:{flow.src[1]}",
                    destination=f"{flow.dst[0]}:{flow.dst[1]}",
                    score=round(ratio, 3),
                )
            )

        return findings
