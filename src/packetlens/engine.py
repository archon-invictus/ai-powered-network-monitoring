"""Analysis orchestration.

Reads the capture once, reconstructs flows, then runs every detector over the
same flow set. A detector that raises is recorded and skipped: one broken
detector must not cost the analyst every other finding.
"""

from __future__ import annotations

from pathlib import Path

from packetlens.detectors import ALL_DETECTORS, Detector, DetectorContext
from packetlens.flows import build_flows
from packetlens.models import Report
from packetlens.pcap import PcapError, read_pcap

__all__ = ["analyse", "analyse_packets"]


def analyse(
    pcap_path: str | Path,
    *,
    detectors: tuple[Detector, ...] = ALL_DETECTORS,
    max_packets: int | None = None,
) -> Report:
    """Analyse a pcap file and return a report."""
    report = Report(source=str(pcap_path))
    packets = []

    try:
        for packet in read_pcap(pcap_path):
            packets.append(packet)
            if max_packets is not None and len(packets) >= max_packets:
                break
    except PcapError as exc:
        report.errors.append(str(exc))
        return report
    except OSError as exc:
        report.errors.append(f"{pcap_path}: {exc}")
        return report

    return analyse_packets(packets, report, detectors=detectors)


def analyse_packets(
    packets: list,
    report: Report,
    *,
    detectors: tuple[Detector, ...] = ALL_DETECTORS,
) -> Report:
    """Analyse an in-memory packet list (used by tests and the evaluator)."""
    report.packets = len(packets)

    if not packets:
        report.errors.append("capture contains no decodable packets")
        return report

    timestamps = [p.timestamp for p in packets]
    report.duration_seconds = max(timestamps) - min(timestamps)

    flows = build_flows(packets)
    report.flows = len(flows)
    ctx = DetectorContext(flows=flows, report=report)

    for detector in detectors:
        try:
            findings = detector.run(ctx)
        except Exception as exc:  # noqa: BLE001 - one detector must not stop the rest
            report.errors.append(f"{detector.id} failed: {exc.__class__.__name__}: {exc}")
            continue
        for finding in findings:
            report.add(finding)

    return report
