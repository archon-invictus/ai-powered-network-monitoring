"""CLI contract."""

import json
from pathlib import Path

import pytest

from packetlens.cli import main


def test_analyse_benign_exits_zero(benign_pcap, capsys):
    assert main(["analyse", str(benign_pcap), "--fail-on", "high"]) == 0
    assert "no anomalies" in capsys.readouterr().out


def test_analyse_beacon_exits_one(beacon_pcap):
    assert main(["analyse", str(beacon_pcap), "--fail-on", "high"]) == 1


def test_fail_on_threshold_is_respected(benign_pcap):
    assert main(["analyse", str(benign_pcap), "--fail-on", "critical"]) == 0


def test_markdown_report_is_written(beacon_pcap, tmp_path: Path):
    main(["analyse", str(beacon_pcap), "--format", "md", "--out", str(tmp_path)])
    reports = list(tmp_path.glob("*.md"))
    assert len(reports) == 1
    assert "# Network Anomaly Report" in reports[0].read_text()


def test_json_report_is_valid(beacon_pcap, tmp_path: Path):
    main(["analyse", str(beacon_pcap), "--format", "json", "--out", str(tmp_path)])
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert payload["tool"]["name"] == "packetlens"
    assert payload["findings"]


def test_explain_prints_summary(beacon_pcap, capsys):
    main(["analyse", str(beacon_pcap), "--explain"])
    out = capsys.readouterr().out
    assert "--- summary ---" in out
    assert "NET101" in out


def test_detectors_command_lists_all(capsys):
    assert main(["detectors"]) == 0
    out = capsys.readouterr().out
    for detector_id in ("NET101", "NET102", "NET103", "NET104", "NET105"):
        assert detector_id in out


def test_evaluate_command_runs(corpus, capsys):
    assert main(["evaluate", str(corpus)]) == 0
    assert "overall" in capsys.readouterr().out


def test_missing_capture_exits_two(tmp_path):
    assert main(["analyse", str(tmp_path / "nope.pcap")]) == 2


def test_unknown_format_exits_two(beacon_pcap):
    assert main(["analyse", str(beacon_pcap), "--format", "docx"]) == 2


def test_max_packets_limits_analysis(beacon_pcap, capsys):
    assert main(["analyse", str(beacon_pcap), "--max-packets", "10", "--fail-on", "high"]) == 0
    assert "packets" in capsys.readouterr().out


def test_corrupt_capture_exits_two(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap at all")
    assert main(["analyse", str(bad)]) == 2


# --- monitor -----------------------------------------------------------------


def test_monitor_replay_emits_alerts(beacon_pcap, capsys):
    code = main(
        [
            "monitor", "--file", str(beacon_pcap),
            "--speed", "100000", "--window", "50", "--duration", "10",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "NET101" in captured.out
    assert "packets=" in captured.err


def test_monitor_jsonl_output(beacon_pcap, tmp_path: Path):
    out = tmp_path / "alerts.jsonl"
    main(
        [
            "monitor", "--file", str(beacon_pcap), "--speed", "100000",
            "--window", "50", "--format", "jsonl", "--out", str(out), "--duration", "10",
        ]
    )
    lines = [line for line in out.read_text().splitlines() if line.strip()]
    assert lines
    assert json.loads(lines[0])["detector"] == "NET101"


def test_monitor_missing_file_exits_two(tmp_path):
    assert main(["monitor", "--file", str(tmp_path / "nope.pcap")]) == 2


def test_monitor_requires_a_source():
    with pytest.raises(SystemExit):
        main(["monitor"])


def test_monitor_reports_stats(beacon_pcap, capsys):
    main(
        [
            "monitor", "--file", str(beacon_pcap), "--speed", "100000",
            "--window", "50", "--duration", "10",
        ]
    )
    err = capsys.readouterr().err
    assert "windows=" in err
    assert "suppressed=" in err
