"""Isolation Forest, implemented from scratch.

The algorithm: build many random binary trees that split on a random feature at a
random value. Anomalies are few and different, so they get isolated in fewer
splits. Average path length across trees becomes the anomaly score.

Implemented here rather than imported so the tool has no dependencies and the
scoring is auditable. It is also a deliberate choice to keep this unsupervised:
there is no labelled attack data at detection time, so a supervised model would
be training on assumptions the network may not share.

Reference: Liu, Ting & Zhou, "Isolation Forest" (ICDM 2008).
"""

from __future__ import annotations

import math
import random

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.features import FEATURE_NAMES, flow_features
from packetlens.models import Finding, Severity

__all__ = ["IsolationForest", "IsolationDetector"]

_EULER_GAMMA = 0.5772156649


def _average_path_length(n: int) -> float:
    """c(n): expected path length of an unsuccessful BST search over n points."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + _EULER_GAMMA) - (2.0 * (n - 1) / n)


class _Node:
    __slots__ = ("feature", "threshold", "left", "right", "size")

    def __init__(
        self,
        feature: int | None = None,
        threshold: float = 0.0,
        left: _Node | None = None,
        right: _Node | None = None,
        size: int = 0,
    ) -> None:
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right
        self.size = size

    @property
    def is_leaf(self) -> bool:
        return self.feature is None


class IsolationForest:
    """Unsupervised anomaly detector over numeric feature vectors."""

    def __init__(self, n_trees: int = 100, sample_size: int = 256, seed: int = 42) -> None:
        if n_trees < 1:
            raise ValueError("n_trees must be positive")
        if sample_size < 1:
            raise ValueError("sample_size must be positive")
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.seed = seed
        self._trees: list[_Node] = []
        self._normaliser = 1.0

    def fit(self, data: list[list[float]]) -> IsolationForest:
        if not data:
            raise ValueError("cannot fit on an empty dataset")

        n = len(data)
        effective = min(self.sample_size, n)
        height_limit = max(1, math.ceil(math.log2(effective))) if effective > 1 else 1
        rng = random.Random(self.seed)

        self._trees = []
        for _ in range(self.n_trees):
            indices = (
                rng.sample(range(n), effective) if n > effective else list(range(n))
            )
            self._trees.append(self._build(data, indices, 0, height_limit, rng))

        self._normaliser = _average_path_length(effective) or 1.0
        return self

    def _build(
        self,
        data: list[list[float]],
        indices: list[int],
        depth: int,
        height_limit: int,
        rng: random.Random,
    ) -> _Node:
        if depth >= height_limit or len(indices) <= 1:
            return _Node(size=len(indices))

        dimensions = len(data[0])
        splittable = [
            f
            for f in range(dimensions)
            if max(data[i][f] for i in indices) > min(data[i][f] for i in indices)
        ]
        if not splittable:
            return _Node(size=len(indices))

        feature = rng.choice(splittable)
        low = min(data[i][feature] for i in indices)
        high = max(data[i][feature] for i in indices)
        threshold = rng.uniform(low, high)

        left = [i for i in indices if data[i][feature] < threshold]
        right = [i for i in indices if data[i][feature] >= threshold]
        if not left or not right:
            return _Node(size=len(indices))

        return _Node(
            feature=feature,
            threshold=threshold,
            left=self._build(data, left, depth + 1, height_limit, rng),
            right=self._build(data, right, depth + 1, height_limit, rng),
            size=len(indices),
        )

    def _path_length(self, node: _Node, point: list[float], depth: int = 0) -> float:
        if node.is_leaf:
            return depth + _average_path_length(node.size)
        branch = node.left if point[node.feature] < node.threshold else node.right
        return self._path_length(branch, point, depth + 1)

    def score(self, point: list[float]) -> float:
        """Anomaly score in (0, 1). Above ~0.6 is unusual, above ~0.7 is strong."""
        if not self._trees:
            raise RuntimeError("model is not fitted")
        mean_depth = sum(self._path_length(tree, point) for tree in self._trees) / len(
            self._trees
        )
        return 2.0 ** (-mean_depth / self._normaliser)


class IsolationDetector(Detector):
    id = "NET105"
    name = "Unsupervised flow anomaly"
    description = "Flows that the Isolation Forest isolates as unlike the rest"

    MIN_FLOWS = 20
    # Measured on the bundled corpus: benign captures peak around 0.63, genuine
    # flow-level anomalies reach 0.78-0.82. 0.70 sits in that gap. It is a
    # heuristic default, not a calibrated constant for your network.
    SCORE_THRESHOLD = 0.70
    MAX_FINDINGS = 10

    def run(self, ctx: DetectorContext) -> list[Finding]:
        if len(ctx.flows) < self.MIN_FLOWS:
            return []

        vectors = [flow_features(flow) for flow in ctx.flows]
        model = IsolationForest().fit(vectors)

        scored = [(model.score(vector), index) for index, vector in enumerate(vectors)]
        scored.sort(reverse=True)

        findings: list[Finding] = []
        for score, index in scored:
            if score < self.SCORE_THRESHOLD or len(findings) >= self.MAX_FINDINGS:
                break

            flow = ctx.flows[index]
            driver = _top_driver(vectors[index], vectors)
            findings.append(
                Finding(
                    detector_id=self.id,
                    severity=Severity.MEDIUM,
                    title="Flow unlike the rest of the capture",
                    description=(
                        f"Isolation Forest score {score:.3f} for this flow. The feature that "
                        f"deviates most is {driver}. This is unsupervised — it means the flow "
                        "is unusual, not that it is malicious; confirm before acting."
                    ),
                    evidence=(
                        f"score={score:.3f} packets={flow.packet_count} "
                        f"bytes={flow.byte_count} duration={flow.duration:.1f}s"
                    ),
                    source=f"{flow.src[0]}:{flow.src[1]}",
                    destination=f"{flow.dst[0]}:{flow.dst[1]}",
                    score=round(score, 3),
                )
            )

        return findings


def _top_driver(vector: list[float], population: list[list[float]]) -> str:
    """Feature whose value is furthest from the population mean, in stdev units."""
    best_name, best_z = FEATURE_NAMES[0], 0.0

    for position, name in enumerate(FEATURE_NAMES):
        values = [row[position] for row in population]
        avg = sum(values) / len(values)
        variance = sum((v - avg) ** 2 for v in values) / len(values)
        std = math.sqrt(variance)
        if std == 0:
            continue
        z = abs(vector[position] - avg) / std
        if z > best_z:
            best_name, best_z = name, z

    return f"{best_name} ({best_z:.1f} sigma from mean)"
