"""Flow reconstruction and feature extraction."""

import pytest

from packetlens.features import FEATURE_NAMES, flow_features
from packetlens.flows import build_flows
from packetlens.models import Flow, Packet


def _packet(ts, src, dst, sport, dport, size=100, proto="TCP"):
    return Packet(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=proto,
        length=size,
    )


def test_bidirectional_flows_merge_directions():
    packets = [
        _packet(1.0, "10.0.0.1", "10.0.0.2", 1234, 80),
        _packet(1.5, "10.0.0.2", "10.0.0.1", 80, 1234),
    ]
    flows = build_flows(packets)
    assert len(flows) == 1
    assert flows[0].packet_count == 2


def test_unidirectional_keeps_directions_separate():
    packets = [
        _packet(1.0, "10.0.0.1", "10.0.0.2", 1234, 80),
        _packet(1.5, "10.0.0.2", "10.0.0.1", 80, 1234),
    ]
    flows = build_flows(packets, bidirectional=False)
    assert len(flows) == 2


def test_duration_and_inter_arrival():
    packets = [_packet(t, "10.0.0.1", "10.0.0.2", 1234, 80) for t in (10.0, 12.0, 15.0)]
    flow = build_flows(packets)[0]
    assert flow.duration == 5.0
    assert flow.inter_arrival_times() == [2.0, 3.0]


def test_bytes_by_direction_returns_out_and_in():
    packets = [
        _packet(1.0, "10.0.0.1", "10.0.0.2", 1234, 80, size=1000),
        _packet(1.1, "10.0.0.1", "10.0.0.2", 1234, 80, size=1000),
        _packet(1.2, "10.0.0.2", "10.0.0.1", 80, 1234, size=200),
    ]
    out, inbound = build_flows(packets)[0].bytes_by_direction()
    assert out == 2000
    assert inbound == 200


def test_single_direction_flow_has_zero_inbound():
    packets = [_packet(1.0, "10.0.0.1", "10.0.0.2", 1234, 80, size=500)]
    out, inbound = build_flows(packets)[0].bytes_by_direction()
    assert (out, inbound) == (500, 0)


def test_feature_vector_length_matches_names():
    packets = [_packet(t, "10.0.0.1", "10.0.0.2", 1234, 80) for t in (1.0, 2.0, 4.0)]
    vector = flow_features(build_flows(packets)[0])
    assert len(vector) == len(FEATURE_NAMES)


def test_features_of_empty_flow_do_not_crash():
    vector = flow_features(Flow(key=(("a", 1), ("b", 2), "TCP")))
    assert len(vector) == len(FEATURE_NAMES)


def test_cv_iat_is_low_for_regular_timing():
    packets = [_packet(10.0 * i, "10.0.0.1", "10.0.0.2", 1234, 80) for i in range(10)]
    vector = flow_features(build_flows(packets)[0])
    cv = vector[FEATURE_NAMES.index("cv_iat")]
    assert cv == pytest.approx(0.0, abs=1e-9)


def test_cv_iat_is_higher_for_irregular_timing():
    irregular = [0.0, 0.1, 5.0, 5.2, 12.0, 12.1, 20.0]
    packets = [_packet(t, "10.0.0.1", "10.0.0.2", 1234, 80) for t in irregular]
    vector = flow_features(build_flows(packets)[0])
    assert vector[FEATURE_NAMES.index("cv_iat")] > 0.3
