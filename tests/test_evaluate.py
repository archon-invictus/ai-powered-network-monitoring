"""Evaluation harness."""

import json

from packetlens.evaluate import evaluate_corpus, render_evaluation


def test_evaluation_runs_over_the_corpus(corpus):
    result = evaluate_corpus(corpus)
    assert result.files == 8
    assert not result.errors


def test_every_detector_is_scored(corpus):
    result = evaluate_corpus(corpus)
    assert set(result.scores) == {"NET101", "NET102", "NET103", "NET104", "NET105"}


def test_beaconing_has_perfect_precision(corpus):
    score = evaluate_corpus(corpus).scores["NET101"]
    assert score.precision == 1.0


def test_beaconing_recall_reflects_the_evasion_case(corpus):
    """The jittered beacon is expected to be missed, so recall must be < 1."""
    score = evaluate_corpus(corpus).scores["NET101"]
    assert score.recall < 1.0
    assert score.fn == 1


def test_port_scan_recall_reflects_the_slow_scan(corpus):
    score = evaluate_corpus(corpus).scores["NET102"]
    assert score.fn == 1


def test_dns_and_exfil_are_perfect_on_this_corpus(corpus):
    scores = evaluate_corpus(corpus).scores
    assert scores["NET103"].f1 == 1.0
    assert scores["NET104"].f1 == 1.0


def test_overall_aggregates_all_detectors(corpus):
    result = evaluate_corpus(corpus)
    overall = result.overall()
    assert overall.tp == sum(s.tp for s in result.scores.values())
    assert overall.fp == sum(s.fp for s in result.scores.values())
    assert 0.0 <= overall.f1 <= 1.0


def test_metrics_are_consistent(corpus):
    for score in evaluate_corpus(corpus).scores.values():
        assert 0.0 <= score.precision <= 1.0
        assert 0.0 <= score.recall <= 1.0
        assert 0.0 <= score.f1 <= 1.0


def test_missing_labels_is_reported(tmp_path):
    result = evaluate_corpus(tmp_path)
    assert result.errors
    assert "labels.json" in result.errors[0]


def test_empty_labels_is_reported(tmp_path):
    (tmp_path / "labels.json").write_text(json.dumps({"files": {}}), encoding="utf-8")
    result = evaluate_corpus(tmp_path)
    assert result.errors


def test_missing_capture_is_reported(tmp_path):
    (tmp_path / "labels.json").write_text(
        json.dumps({"files": {"nope.pcap": ["NET101"]}}), encoding="utf-8"
    )
    result = evaluate_corpus(tmp_path)
    assert any("missing" in error for error in result.errors)


def test_render_contains_table_and_caveat(corpus):
    text = render_evaluation(evaluate_corpus(corpus))
    assert "NET101" in text
    assert "synthetic" in text
    assert "upper bound" in text
