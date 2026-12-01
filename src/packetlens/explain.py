"""Turn findings into a narrative an analyst can read.

Two implementations, and the distinction matters:

* ``TemplateExplainer`` — deterministic, offline, no model. It composes a summary
  from the findings that already exist.
* ``LlmExplainer`` — takes an injected callable, so the model is a *writer*, not a
  detector. It is given findings and asked to phrase them. It never sees raw
  packets and never decides what is anomalous.

That split is deliberate. An LLM judging traffic is both unauditable and
prompt-injectable; an LLM summarising finished findings is neither.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Protocol

from packetlens.models import Report, Severity

__all__ = ["Explainer", "TemplateExplainer", "LlmExplainer", "build_prompt"]


class Explainer(Protocol):
    def explain(self, report: Report) -> str: ...


class TemplateExplainer:
    """Deterministic narrative with no external calls."""

    def explain(self, report: Report) -> str:
        if not report.findings:
            return (
                f"No anomalies were detected across {report.flows} flows "
                f"({report.packets} packets, {report.duration_seconds:.0f}s of capture)."
            )

        counts = report.counts_by_severity()
        highest = max(f.severity for f in report.findings)
        parts: list[str] = [
            f"Analysis of {report.flows} flows ({report.packets} packets over "
            f"{report.duration_seconds:.0f}s) produced {len(report.findings)} finding(s), "
            f"the most severe being {highest.label}."
        ]

        by_detector: dict[str, list] = {}
        for finding in report.findings:
            by_detector.setdefault(finding.detector_id, []).append(finding)

        for detector_id, findings in sorted(by_detector.items()):
            sources = {f.source for f in findings if f.source}
            parts.append(
                f"{detector_id} ({findings[0].title}) fired {len(findings)} time(s)"
                + (f" involving {', '.join(sorted(sources)[:3])}" if sources else "")
                + "."
            )

        if counts[Severity.CRITICAL] or counts[Severity.HIGH]:
            parts.append(
                "Start with the highest-severity findings and confirm each against the "
                "raw flows before acting; the evidence line contains the numbers to check."
            )
        else:
            parts.append(
                "Nothing reached HIGH severity. Treat these as leads to review rather "
                "than incidents."
            )

        return " ".join(parts)


class LlmExplainer:
    """Narrative written by an injected model callable.

    ``client`` receives a prompt string and returns text. Injecting it keeps this
    testable offline and avoids baking an API dependency into the tool.
    """

    def __init__(self, client: Callable[[str], str]) -> None:
        self._client = client

    def explain(self, report: Report) -> str:
        return self._client(build_prompt(report))


def build_prompt(report: Report) -> str:
    findings = [
        {
            "detector": f.detector_id,
            "severity": f.severity.label,
            "title": f.title,
            "evidence": f.evidence,
            "source": f.source,
            "destination": f.destination,
        }
        for f in report.sorted_findings()
    ]
    return (
        "You are writing an incident summary for a network analyst.\n"
        "Below are findings that a deterministic detector already produced. Do not "
        "invent findings, do not re-score them, and do not claim anything the evidence "
        "does not support. Write three short paragraphs: what was seen, why it matters, "
        "and what to check next.\n\n"
        f"Capture: {report.packets} packets, {report.flows} flows, "
        f"{report.duration_seconds:.0f}s.\n"
        f"Findings JSON:\n{json.dumps(findings, indent=2)}\n"
    )
