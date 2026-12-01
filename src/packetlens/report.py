"""Report renderers: text, Markdown and JSON."""

from __future__ import annotations

import json
from typing import Any

from packetlens import __version__
from packetlens.models import Report, Severity

__all__ = ["render_text", "render_markdown", "render_json", "RENDERERS"]


def render_text(report: Report) -> str:
    lines: list[str] = []
    lines.append("packetlens analysis")
    lines.append(f"source    : {report.source}")
    lines.append(f"packets   : {report.packets}")
    lines.append(f"flows     : {report.flows}")
    lines.append(f"duration  : {report.duration_seconds:.1f}s")
    lines.append("")

    if not report.findings:
        lines.append("no anomalies detected")
    else:
        for finding in report.sorted_findings():
            lines.append(f"[{finding.severity.label:<8}] {finding.detector_id}  {finding.title}")
            lines.append(f"           {finding.description}")
            lines.append(f"           evidence: {finding.evidence}")
            if finding.source or finding.destination:
                lines.append(f"           flow: {finding.source} -> {finding.destination}")
            lines.append("")

    counts = report.counts_by_severity()
    summary = "  ".join(
        f"{sev.label}:{counts[sev]}" for sev in sorted(Severity, reverse=True) if counts[sev]
    )
    lines.append("-" * 72)
    lines.append(
        f"{len(report.findings)} finding(s)" + (f"  [{summary}]" if summary else "")
    )
    for error in report.errors[:5]:
        lines.append(f"  ! {error}")
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    lines: list[str] = []
    add = lines.append

    add("# Network Anomaly Report")
    add("")
    add("| Field | Value |")
    add("|---|---|")
    add(f"| Source | `{report.source}` |")
    add(f"| Packets | {report.packets} |")
    add(f"| Flows | {report.flows} |")
    add(f"| Capture duration | {report.duration_seconds:.1f}s |")
    add("")

    counts = report.counts_by_severity()
    add("## Summary")
    add("")
    add("| Severity | Count |")
    add("|---|---|")
    for severity in sorted(Severity, reverse=True):
        add(f"| {severity.label} | {counts[severity]} |")
    add(f"| **Total** | **{len(report.findings)}** |")
    add("")

    add("## Findings")
    add("")
    if not report.findings:
        add("No anomalies were detected in this capture.")
        add("")
    else:
        for severity in sorted(Severity, reverse=True):
            group = [f for f in report.sorted_findings() if f.severity is severity]
            if not group:
                continue
            add(f"### {severity.label} ({len(group)})")
            add("")
            for finding in group:
                add(f"#### [{finding.detector_id}] {finding.title}")
                add("")
                add(finding.description)
                add("")
                add(f"- **Evidence:** `{finding.evidence}`")
                if finding.source:
                    add(f"- **Source:** `{finding.source}`")
                if finding.destination:
                    add(f"- **Destination:** `{finding.destination}`")
                add(f"- **Score:** {finding.score}")
                add("")

    if report.errors:
        add("## Errors")
        add("")
        for error in report.errors:
            add(f"- {error}")
        add("")

    add("---")
    add("")
    add(
        "Detections are produced by deterministic rules and an unsupervised "
        "Isolation Forest. Every finding states its evidence so it can be checked "
        "by hand; none of them is a verdict."
    )
    add("")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    payload: dict[str, Any] = {
        "tool": {"name": "packetlens", "version": __version__},
        "source": report.source,
        "packets": report.packets,
        "flows": report.flows,
        "duration_seconds": round(report.duration_seconds, 3),
        "summary": {
            severity.label: count
            for severity, count in report.counts_by_severity().items()
            if count
        },
        "findings": [
            {
                "detector_id": f.detector_id,
                "severity": f.severity.label,
                "title": f.title,
                "description": f.description,
                "evidence": f.evidence,
                "source": f.source,
                "destination": f.destination,
                "score": f.score,
            }
            for f in report.sorted_findings()
        ],
        "errors": report.errors,
    }
    return json.dumps(payload, indent=2)


RENDERERS = {
    "text": render_text,
    "md": render_markdown,
    "json": render_json,
}
