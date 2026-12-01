"""Numeric features per flow, for the anomaly model.

Features are chosen to describe *shape* rather than volume, because volume alone
mostly detects busy hosts. Timing regularity, direction asymmetry and per-packet
size are what separate command-and-control traffic from ordinary sessions.
"""

from __future__ import annotations

import math
import statistics

from packetlens.models import Flow

__all__ = ["FEATURE_NAMES", "flow_features", "mean", "stdev"]

FEATURE_NAMES: tuple[str, ...] = (
    "log_duration",
    "log_packets",
    "log_bytes",
    "mean_iat",
    "stdev_iat",
    "cv_iat",
    "out_ratio",
    "packets_per_second",
    "mean_packet_len",
    "distinct_dst_ports",
)


def flow_features(flow: Flow) -> list[float]:
    """Return the feature vector for one flow, in ``FEATURE_NAMES`` order."""
    iats = flow.inter_arrival_times()
    out_bytes, in_bytes = flow.bytes_by_direction()
    total_bytes = out_bytes + in_bytes

    mean_iat = statistics.fmean(iats) if iats else 0.0
    stdev_iat = statistics.pstdev(iats) if len(iats) > 1 else 0.0
    cv_iat = (stdev_iat / mean_iat) if mean_iat > 0 else 0.0

    duration = flow.duration
    return [
        math.log1p(duration),
        math.log1p(flow.packet_count),
        math.log1p(flow.byte_count),
        mean_iat,
        stdev_iat,
        cv_iat,
        (out_bytes / total_bytes) if total_bytes else 0.0,
        (flow.packet_count / duration) if duration > 0 else 0.0,
        (flow.byte_count / flow.packet_count) if flow.packet_count else 0.0,
        float(len({p.dst_port for p in flow.packets})),
    ]


def mean(values: list[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def stdev(values: list[float]) -> float:
    return statistics.pstdev(values) if len(values) > 1 else 0.0
