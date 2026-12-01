"""Port scan detection.

A scan is not one flow — it is many short flows from one host to many
destinations. Detecting it needs a cross-flow view, which is why this detector
groups by source rather than looking at flows in isolation.
"""

from __future__ import annotations

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.models import Finding, Severity

__all__ = ["PortScanDetector"]

MEDIUM_THRESHOLD = 20
HIGH_THRESHOLD = 100
SHORT_FLOW_PACKETS = 4


class PortScanDetector(Detector):
    id = "NET102"
    name = "Port scanning"
    description = "Many distinct destination ports contacted by one source"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        per_source: dict[str, list] = {}
        for flow in ctx.flows:
            per_source.setdefault(flow.src[0], []).append(flow)

        findings: list[Finding] = []

        for source, flows in per_source.items():
            targets = {(f.dst[0], f.dst[1]) for f in flows}
            if len(targets) < MEDIUM_THRESHOLD:
                continue

            hosts = {host for host, _ in targets}
            short = sum(1 for f in flows if f.packet_count <= SHORT_FLOW_PACKETS)
            short_ratio = short / len(flows) if flows else 0.0

            severity = Severity.HIGH if len(targets) >= HIGH_THRESHOLD else Severity.MEDIUM
            findings.append(
                Finding(
                    detector_id=self.id,
                    severity=severity,
                    title="Port scan pattern",
                    description=(
                        f"{source} contacted {len(targets)} distinct host/port pairs across "
                        f"{len(hosts)} host(s), and {short_ratio:.0%} of those flows carried "
                        f"{SHORT_FLOW_PACKETS} packets or fewer — the signature of scanning "
                        "rather than normal service use."
                    ),
                    evidence=(
                        f"distinct_targets={len(targets)} hosts={len(hosts)} "
                        f"short_flows={short}/{len(flows)}"
                    ),
                    source=source,
                    destination=", ".join(sorted(hosts)[:5])
                    + (" ..." if len(hosts) > 5 else ""),
                    score=round(min(len(targets) / HIGH_THRESHOLD, 1.0), 3),
                )
            )

        return findings
