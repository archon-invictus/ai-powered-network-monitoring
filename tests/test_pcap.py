"""pcap parsing."""

import struct

import pytest

from packetlens.pcap import PcapError, dns_qname, packet_count, read_pcap
from packetlens.synth import dns_query, tcp_frame, write_pcap


def test_reads_generated_capture(benign_pcap):
    packets = list(read_pcap(benign_pcap))
    assert packets
    assert all(p.protocol in ("TCP", "UDP", "ICMP") for p in packets)
    assert all(p.src_ip and p.dst_ip for p in packets)


def test_packet_count_matches_iteration(benign_pcap):
    assert packet_count(benign_pcap) == len(list(read_pcap(benign_pcap)))


def test_tcp_ports_decoded(beacon_pcap):
    packets = list(read_pcap(beacon_pcap))
    beacon = [p for p in packets if p.dst_port == 443 and p.src_ip == "10.0.0.50"]
    assert beacon
    assert beacon[0].src_port == 49152


def test_udp_and_dns_detected(dns_pcap):
    packets = list(read_pcap(dns_pcap))
    dns = [p for p in packets if p.is_dns]
    assert dns
    assert dns_qname(dns[0].payload) is not None


def test_dns_qname_parses_labels():
    assert dns_qname(dns_query("a.b.example.com")) == "a.b.example.com"


def test_dns_qname_rejects_short_payload():
    assert dns_qname(b"\x00\x01") is None


def test_dns_qname_handles_zero_questions():
    assert dns_qname(b"\x00" * 12) is None


def test_timestamps_are_ordered(beacon_pcap):
    timestamps = [p.timestamp for p in read_pcap(beacon_pcap)]
    assert timestamps == sorted(timestamps)


def test_pcapng_is_rejected(tmp_path):
    path = tmp_path / "x.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    with pytest.raises(PcapError, match="pcapng"):
        list(read_pcap(path))


def test_bad_magic_is_rejected(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"\xde\xad\xbe\xef" + b"\x00" * 40)
    with pytest.raises(PcapError, match="magic"):
        list(read_pcap(path))


def test_truncated_file_is_rejected(tmp_path):
    path = tmp_path / "short.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1")
    with pytest.raises(PcapError, match="too short"):
        list(read_pcap(path))


def test_big_endian_capture_is_supported(tmp_path):
    path = tmp_path / "be.pcap"
    frame = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, 100)
    with path.open("wb") as handle:
        handle.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        handle.write(struct.pack(">IIII", 1, 0, len(frame), len(frame)))
        handle.write(frame)
    packets = list(read_pcap(path))
    assert len(packets) == 1
    assert packets[0].dst_port == 80


def test_unknown_link_type_yields_nothing(tmp_path):
    path = tmp_path / "x.pcap"
    write_pcap(path, [(1.0, b"\x00" * 60)])
    data = bytearray(path.read_bytes())
    data[20:24] = struct.pack("<I", 999)  # unsupported linktype
    path.write_bytes(bytes(data))
    assert list(read_pcap(path)) == []
