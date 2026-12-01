"""Synthetic, labelled capture corpus.

Used by the evaluation harness and the test suite. Every scenario is built to be
detectable but not trivial: benign traffic has irregular timing, and each
anomalous capture also contains ordinary flows so a detector cannot win by
flagging everything.

Two captures are deliberately *below* threshold (``evasion_beacon`` and
``evasion_scan``). They exist so the evaluation reports honest false negatives
instead of a suspicious 1.00 across the board.
"""

from __future__ import annotations

import json
import random
import string
from pathlib import Path

from packetlens.synth import dns_frame, tcp_frame, write_pcap

__all__ = [
    "BENIGN_HOSTS",
    "build_corpus",
    "benign_traffic",
    "benign_dns",
    "beacon_traffic",
    "scan_traffic",
    "dns_tunnel_traffic",
    "exfil_traffic",
    "jittered_beacon_traffic",
    "slow_scan_traffic",
]

BENIGN_HOSTS = [f"10.0.0.{n}" for n in range(2, 22)]
EXTERNAL_HOSTS = [f"93.184.216.{n}" for n in range(1, 40)]


def benign_traffic(start: float, count: int = 40, seed: int = 1) -> list[tuple[float, bytes]]:
    """Ordinary sessions with deliberately irregular inter-packet timing."""
    rng = random.Random(seed)
    packets: list[tuple[float, bytes]] = []

    for _ in range(count):
        src = rng.choice(BENIGN_HOSTS)
        dst = rng.choice(EXTERNAL_HOSTS)
        sport = rng.randint(30000, 60000)
        dport = rng.choice([80, 443, 8080])
        begin = start + rng.uniform(0, 120)
        for step in range(rng.randint(3, 14)):
            offset = begin + sum(rng.uniform(0.02, 4.0) for _ in range(step + 1))
            packets.append((offset, tcp_frame(src, dst, sport, dport, rng.randint(180, 1400))))

    return packets


def beacon_traffic(
    start: float, interval: float = 10.0, count: int = 20
) -> list[tuple[float, bytes]]:
    """A metronome: exact interval, tiny jitter, small packets."""
    packets: list[tuple[float, bytes]] = []
    for index in range(count):
        timestamp = start + index * interval + random.Random(index).uniform(-0.05, 0.05)
        packets.append((timestamp, tcp_frame("10.0.0.50", "203.0.113.9", 49152, 443, 120)))
    return packets


def scan_traffic(start: float, ports: int = 120) -> list[tuple[float, bytes]]:
    """One host touching many ports on many hosts, one packet each."""
    packets: list[tuple[float, bytes]] = []
    for index in range(ports):
        host = f"10.0.1.{1 + index // 40}"
        port = 1 + index
        packets.append((start + index * 0.05, tcp_frame("10.0.0.99", host, 55555, port, 60)))
    return packets


def dns_tunnel_traffic(start: float, queries: int = 50) -> list[tuple[float, bytes]]:
    """Long, high-entropy labels under one domain — the shape of DNS exfiltration."""
    rng = random.Random(7)
    alphabet = string.ascii_lowercase + string.digits
    packets: list[tuple[float, bytes]] = []

    for index in range(queries):
        label = "".join(rng.choice(alphabet) for _ in range(60))
        name = f"{label}.exfil.evil.test"
        packets.append(
            (start + index * 0.4, dns_frame("10.0.0.60", "8.8.8.8", name, 40000 + index))
        )

    return packets


def exfil_traffic(start: float, megabytes: float = 2.0) -> list[tuple[float, bytes]]:
    """A long, one-directional upload with almost nothing coming back."""
    packets: list[tuple[float, bytes]] = []
    total_bytes = int(megabytes * 1_000_000)
    chunk = 1400
    packets_needed = total_bytes // chunk

    for index in range(packets_needed):
        packets.append(
            (start + index * 0.1, tcp_frame("10.0.0.70", "45.33.32.156", 51000, 443, chunk))
        )

    return packets


def benign_dns(start: float, count: int = 15) -> list[tuple[float, bytes]]:
    """Short, dictionary-like DNS queries."""
    rng = random.Random(3)
    words = ["www", "api", "cdn", "mail", "static", "docs", "status", "blog"]
    packets: list[tuple[float, bytes]] = []
    for index in range(count):
        name = f"{rng.choice(words)}.example.com"
        packets.append(
            (
                start + rng.uniform(0, 100),
                dns_frame("10.0.0.5", "8.8.8.8", name, 40000 + index),
            )
        )
    return packets


def jittered_beacon_traffic(
    start: float, interval: float = 10.0, count: int = 20
) -> list[tuple[float, bytes]]:
    """A beacon that hides its periodicity behind heavy jitter.

    Included so the evaluation is honest: this is below the CV threshold and is
    expected to be *missed*.
    """
    rng = random.Random(11)
    packets: list[tuple[float, bytes]] = []
    for index in range(count):
        timestamp = start + index * interval + rng.uniform(-5.0, 5.0)
        packets.append((timestamp, tcp_frame("10.0.0.51", "203.0.113.10", 49153, 443, 120)))
    return packets


def slow_scan_traffic(start: float, ports: int = 15) -> list[tuple[float, bytes]]:
    """A low-and-slow scan: fewer ports than the detection threshold.

    Also expected to be missed — it demonstrates where the boundary sits.
    """
    packets: list[tuple[float, bytes]] = []
    for index in range(ports):
        packets.append(
            (start + index * 4.0, tcp_frame("10.0.0.98", "10.0.2.5", 55556, 20 + index, 60))
        )
    return packets


def build_corpus(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    base = 1_700_000_000.0

    write_pcap(out / "benign.pcap", sorted(benign_traffic(base) + benign_dns(base)))
    write_pcap(out / "beacon.pcap", sorted(benign_traffic(base, seed=2) + beacon_traffic(base)))
    write_pcap(out / "scan.pcap", sorted(benign_traffic(base, seed=3) + scan_traffic(base)))
    write_pcap(
        out / "dns_tunnel.pcap", sorted(benign_traffic(base, seed=4) + dns_tunnel_traffic(base))
    )
    write_pcap(out / "exfil.pcap", sorted(benign_traffic(base, seed=5) + exfil_traffic(base)))
    write_pcap(
        out / "mixed.pcap",
        sorted(benign_traffic(base, seed=6) + beacon_traffic(base) + scan_traffic(base)),
    )
    write_pcap(
        out / "evasion_beacon.pcap",
        sorted(benign_traffic(base, seed=8) + jittered_beacon_traffic(base)),
    )
    write_pcap(
        out / "evasion_scan.pcap",
        sorted(benign_traffic(base, seed=9) + slow_scan_traffic(base)),
    )

    # NET105 is only expected where the anomaly is visible at flow level. A scan
    # and a DNS tunnel are cross-flow patterns — each individual flow looks
    # ordinary — which is precisely why those need rule detectors.
    labels = {
        "files": {
            "benign.pcap": [],
            "beacon.pcap": ["NET101", "NET105"],
            "scan.pcap": ["NET102"],
            "dns_tunnel.pcap": ["NET103"],
            "exfil.pcap": ["NET104", "NET105"],
            "mixed.pcap": ["NET101", "NET102", "NET105"],
            # Deliberately below threshold — these should be missed.
            "evasion_beacon.pcap": ["NET101"],
            "evasion_scan.pcap": ["NET102"],
        }
    }
    (out / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
    return labels
