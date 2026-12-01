"""Isolation Forest implementation and its detector wrapper."""

import random

import pytest

from packetlens.detectors import IsolationDetector, IsolationForest
from packetlens.detectors.base import DetectorContext
from packetlens.engine import analyse
from packetlens.models import Report

# Isolation Forest needs a population to be meaningful: with a handful of points
# the trees are only a couple of levels deep and every path length is identical.
_rng = random.Random(0)
NORMAL = [[_rng.gauss(1.0, 0.15) for _ in range(10)] for _ in range(60)]
OUTLIER = [[9.0] * 10]


def test_fit_rejects_empty_data():
    with pytest.raises(ValueError):
        IsolationForest().fit([])


def test_invalid_parameters_rejected():
    with pytest.raises(ValueError):
        IsolationForest(n_trees=0)
    with pytest.raises(ValueError):
        IsolationForest(sample_size=0)


def test_score_before_fit_raises():
    with pytest.raises(RuntimeError):
        IsolationForest().score([1.0, 2.0])


def test_scores_are_in_unit_interval():
    model = IsolationForest().fit(NORMAL)
    for point in NORMAL + OUTLIER:
        assert 0.0 < model.score(point) < 1.0


def test_outlier_scores_higher_than_normal_points():
    model = IsolationForest().fit(NORMAL)
    normal_scores = [model.score(point) for point in NORMAL]
    assert model.score(OUTLIER[0]) > max(normal_scores)


def test_model_is_deterministic_with_fixed_seed():
    first = IsolationForest(seed=7).fit(NORMAL).score(OUTLIER[0])
    second = IsolationForest(seed=7).fit(NORMAL).score(OUTLIER[0])
    assert first == second


def test_single_row_dataset_does_not_crash():
    model = IsolationForest().fit([[1.0, 2.0]])
    assert 0.0 <= model.score([1.0, 2.0]) <= 1.0


def test_detector_skips_captures_below_minimum_flows():
    detector = IsolationDetector()
    ctx = DetectorContext(flows=[], report=Report(source="x"))
    assert detector.run(ctx) == []


def test_detector_fires_on_flow_level_anomaly(beacon_pcap):
    findings = analyse(beacon_pcap, detectors=(IsolationDetector(),)).findings
    assert findings
    assert findings[0].detector_id == "NET105"


def test_detector_does_not_fire_on_benign(benign_pcap):
    findings = analyse(benign_pcap, detectors=(IsolationDetector(),)).findings
    assert findings == []


def test_detector_caps_number_of_findings(corpus):
    findings = analyse(corpus / "mixed.pcap", detectors=(IsolationDetector(),)).findings
    assert len(findings) <= IsolationDetector.MAX_FINDINGS
