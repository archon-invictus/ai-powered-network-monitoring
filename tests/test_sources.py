"""Packet sources."""

import io
import os
from pathlib import Path

import pytest

from packetlens.pcap import PcapError
from packetlens.sources import (
    CaptureError,
    LiveCaptureSource,
    PcapFileSource,
    ReplaySource,
    StdinPcapSource,
)


def test_pcap_file_source_yields_packets(benign_pcap):
    packets = list(PcapFileSource(benign_pcap).packets())
    assert packets
    assert all(packet.src_ip for packet in packets)


def test_replay_source_yields_same_packets(beacon_pcap):
    direct = list(PcapFileSource(beacon_pcap).packets())
    replayed = list(ReplaySource(beacon_pcap, speed=100_000).packets())
    assert len(direct) == len(replayed)
    assert [p.timestamp for p in direct] == [p.timestamp for p in replayed]


def test_replay_rejects_non_positive_speed(beacon_pcap):
    with pytest.raises(ValueError):
        ReplaySource(beacon_pcap, speed=0)


def test_stdin_source_reads_a_stream(beacon_pcap):
    data = Path(beacon_pcap).read_bytes()
    source = StdinPcapSource(io.BytesIO(data))
    assert list(source.packets())


def test_stdin_source_rejects_garbage():
    with pytest.raises(PcapError):
        list(StdinPcapSource(io.BytesIO(b"not a pcap")).packets())


def test_live_source_reports_missing_interface_permission():
    """Without CAP_NET_RAW the source must explain itself, not crash."""
    if os.geteuid() == 0:
        pytest.skip("running as root: permission failure cannot be simulated")

    source = LiveCaptureSource("lo")
    with pytest.raises(CaptureError) as excinfo:
        next(iter(source.packets()))
    assert "CAP_NET_RAW" in str(excinfo.value)


def test_live_source_stop_is_idempotent():
    source = LiveCaptureSource("lo")
    source.stop()
    source.stop()


def test_source_repr_is_useful(benign_pcap):
    assert "PcapFileSource" in repr(PcapFileSource(benign_pcap))
    assert "ReplaySource" in repr(ReplaySource(benign_pcap))
    assert "LiveCaptureSource" in repr(LiveCaptureSource("eth0"))
