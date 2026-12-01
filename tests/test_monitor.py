"""Continuous monitoring: windowing, expiry and alert suppression."""

from packetlens.detectors import BeaconingDetector
from packetlens.models import Finding, Packet
from packetlens.monitor import FlowTable, Monitor, MonitorConfig


def _beacon(count: int = 20, interval: float = 10.0) -> list[Packet]:
    return [
        Packet(
            timestamp=index * interval,
            src_ip="10.0.0.5",
            dst_ip="203.0.113.9",
            src_port=1234,
            dst_port=443,
            protocol="TCP",
            length=100,
        )
        for index in range(count)
    ]


def _monitor(**kwargs) -> tuple[Monitor, list[Finding]]:
    alerts: list[Finding] = []
    config = MonitorConfig(detectors=(BeaconingDetector(),), **kwargs)
    return Monitor(config, emit=alerts.append), alerts


# --- flow table --------------------------------------------------------------


def test_flow_table_groups_bidirectional():
    table = FlowTable(idle_timeout=60)
    table.add(_beacon(1)[0])
    table.add(
        Packet(
            timestamp=1.0,
            src_ip="203.0.113.9",
            dst_ip="10.0.0.5",
            src_port=443,
            dst_port=1234,
            protocol="TCP",
            length=80,
        )
    )
    assert len(table) == 1


def test_flow_table_expires_idle_flows():
    table = FlowTable(idle_timeout=60)
    for packet in _beacon(3):
        table.add(packet)
    assert table.expire(200.0) == 1
    assert len(table) == 0


def test_flow_table_keeps_active_flows():
    table = FlowTable(idle_timeout=60)
    for packet in _beacon(3):
        table.add(packet)
    assert table.expire(25.0) == 0
    assert len(table) == 1


# --- monitor -----------------------------------------------------------------


def test_window_boundary_triggers_analysis():
    monitor, alerts = _monitor(window_seconds=50)
    for packet in _beacon(20):
        monitor.feed(packet)
    assert monitor.stats.windows >= 1
    assert alerts
    assert alerts[0].detector_id == "NET101"


def test_no_alert_before_first_window_closes():
    monitor, alerts = _monitor(window_seconds=500)
    for packet in _beacon(20):
        monitor.feed(packet)
    assert monitor.stats.windows == 0
    assert alerts == []


def test_flush_analyses_remaining_traffic():
    monitor, alerts = _monitor(window_seconds=500)
    for packet in _beacon(20):
        monitor.feed(packet)
    fresh = monitor.flush()
    assert fresh
    assert alerts


def test_repeated_detection_is_suppressed():
    monitor, alerts = _monitor(window_seconds=50, suppress_seconds=300)
    for packet in _beacon(40):
        monitor.feed(packet)
    assert len(alerts) == 1
    assert monitor.stats.suppressed >= 1


def test_suppression_can_be_disabled():
    monitor, alerts = _monitor(window_seconds=50, suppress_seconds=0)
    for packet in _beacon(40):
        monitor.feed(packet)
    assert len(alerts) > 1


def test_host_filter_ignores_other_traffic():
    monitor, alerts = _monitor(window_seconds=50, host_filter="192.0.2.1")
    for packet in _beacon(20):
        monitor.feed(packet)
    assert monitor.stats.packets == 0
    assert alerts == []


def test_port_filter_matches_either_direction():
    monitor, _ = _monitor(window_seconds=50, port_filter=443)
    for packet in _beacon(5):
        monitor.feed(packet)
    assert monitor.stats.packets == 5


def test_port_filter_rejects_other_ports():
    monitor, _ = _monitor(window_seconds=50, port_filter=22)
    for packet in _beacon(5):
        monitor.feed(packet)
    assert monitor.stats.packets == 0


def test_emit_callback_is_called_once_per_alert():
    calls: list[Finding] = []
    monitor = Monitor(
        MonitorConfig(window_seconds=50, detectors=(BeaconingDetector(),)),
        emit=calls.append,
    )
    for packet in _beacon(20):
        monitor.feed(packet)
    assert len(calls) == monitor.stats.alerts


def test_stats_track_packets_and_windows():
    monitor, _ = _monitor(window_seconds=50)
    for packet in _beacon(20):
        monitor.feed(packet)
    assert monitor.stats.packets == 20
    assert monitor.stats.windows >= 1


def test_empty_flush_is_safe():
    monitor, _ = _monitor()
    assert monitor.flush() == []


# --- anomaly noise control ---------------------------------------------------


def test_anomaly_threshold_filters_low_scores():
    from packetlens.detectors import IsolationDetector

    alerts: list[Finding] = []
    monitor = Monitor(
        MonitorConfig(
            window_seconds=50,
            detectors=(IsolationDetector(),),
            anomaly_threshold=0.99,
        ),
        emit=alerts.append,
    )
    for packet in _beacon(20):
        monitor.feed(packet)
    monitor.flush()
    assert alerts == []


def test_anomalies_per_window_are_capped():
    from packetlens.detectors import IsolationDetector

    alerts: list[Finding] = []
    monitor = Monitor(
        MonitorConfig(
            window_seconds=50,
            detectors=(IsolationDetector(),),
            anomaly_threshold=0.0,
            max_anomalies_per_window=2,
        ),
        emit=alerts.append,
    )
    for packet in _beacon(20):
        monitor.feed(packet)
    monitor.flush()
    assert len(alerts) <= 2
