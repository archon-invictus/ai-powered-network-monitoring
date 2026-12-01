"""Evaluation harness.

A detection tool that cannot state its own precision and recall is asking to be
trusted on vibes. This module runs the detectors over a small labelled corpus and
reports per-detector true/false positives and negatives.

The corpus is synthetic, and the numbers say so. Synthetic traffic is easier than
the real thing — it has clean periodicity and no encryption — so the results here
are an upper bound, not a claim about performance on a production network.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from packetlens.detectors import ALL_DETECTORS, Detector
from packetlens.engine import analyse

__all__ = ["DetectorScore", "EvaluationResult", "evaluate_corpus", "render_evaluation"]


@dataclass
class DetectorScore:
    detector_id: str
    name: str = ""
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denominator = self.tp + self.fp
        return self.tp / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.tp + self.fn
        return self.tp / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    def add(self, other: DetectorScore) -> None:
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn


@dataclass
class EvaluationResult:
    corpus: str
    files: int = 0
    scores: dict[str, DetectorScore] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def overall(self) -> DetectorScore:
        total = DetectorScore(detector_id="overall", name="all detectors")
        for score in self.scores.values():
            total.add(score)
        return total


def evaluate_corpus(
    corpus: str | Path, detectors: tuple[Detector, ...] = ALL_DETECTORS
) -> EvaluationResult:
    """Run detectors over a labelled corpus and score them."""
    root = Path(corpus)
    labels_path = root / "labels.json"

    result = EvaluationResult(corpus=str(root))
    if not labels_path.exists():
        result.errors.append(f"{labels_path} not found")
        return result

    labels = json.loads(labels_path.read_text(encoding="utf-8")).get("files", {})
    if not labels:
        result.errors.append("labels.json contains no files")
        return result

    by_id = {detector.id: detector for detector in detectors}
    result.scores = {
        detector.id: DetectorScore(detector_id=detector.id, name=detector.name)
        for detector in detectors
    }

    for filename, expected in sorted(labels.items()):
        pcap_path = root / filename
        if not pcap_path.exists():
            result.errors.append(f"{filename}: missing")
            continue

        report = analyse(pcap_path, detectors=detectors)
        result.files += 1
        result.errors.extend(report.errors)

        fired = {finding.detector_id for finding in report.findings}
        expected_set = set(expected)

        for detector_id in by_id:
            score = result.scores[detector_id]
            if detector_id in fired and detector_id in expected_set:
                score.tp += 1
            elif detector_id in fired:
                score.fp += 1
            elif detector_id in expected_set:
                score.fn += 1

    return result


def render_evaluation(result: EvaluationResult) -> str:
    lines: list[str] = []
    lines.append(f"corpus: {result.corpus}  ({result.files} capture(s))")
    lines.append("")
    lines.append(f"{'detector':<10}{'name':<32}{'TP':>4}{'FP':>4}{'FN':>4}{'P':>8}{'R':>8}{'F1':>8}")
    lines.append("-" * 82)

    for score in result.scores.values():
        lines.append(
            f"{score.detector_id:<10}{score.name[:30]:<32}"
            f"{score.tp:>4}{score.fp:>4}{score.fn:>4}"
            f"{score.precision:>8.2f}{score.recall:>8.2f}{score.f1:>8.2f}"
        )

    overall = result.overall()
    lines.append("-" * 82)
    lines.append(
        f"{'overall':<10}{'all detectors':<32}"
        f"{overall.tp:>4}{overall.fp:>4}{overall.fn:>4}"
        f"{overall.precision:>8.2f}{overall.recall:>8.2f}{overall.f1:>8.2f}"
    )
    lines.append("")
    lines.append(
        "Note: this corpus is synthetic. Clean periodicity and no encryption make it "
        "easier than a real network, so these figures are an upper bound."
    )

    for error in result.errors[:5]:
        lines.append(f"  ! {error}")

    return "\n".join(lines)
