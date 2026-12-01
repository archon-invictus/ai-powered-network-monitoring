"""Aggregate packets into flows.

Bidirectional by default: client and server packets of the same conversation
share a flow, which is what makes byte-ratio and beaconing analysis meaningful.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from packetlens.models import Flow, Packet, flow_key

__all__ = ["build_flows", "FlowsBySource"]


def build_flows(
    packets: Iterable[Packet], *, bidirectional: bool = True
) -> list[Flow]:
    """Group packets into flows, preserving arrival order within each."""
    flows: dict[tuple, Flow] = {}

    for packet in packets:
        key = flow_key(packet, bidirectional=bidirectional)
        flow = flows.get(key)
        if flow is None:
            flow = Flow(key=key)
            flows[key] = flow
        flow.packets.append(packet)

    return list(flows.values())


@dataclass
class FlowsBySource:
    """Flows grouped by originating host — the unit for scan detection."""

    flows: list[Flow]

    def groups(self) -> dict[str, list[Flow]]:
        grouped: dict[str, list[Flow]] = {}
        for flow in self.flows:
            grouped.setdefault(flow.src[0], []).append(flow)
        return grouped
