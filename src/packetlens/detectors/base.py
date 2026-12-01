"""Detector interface.

Detectors receive every flow at once rather than one at a time, because the most
useful signals are cross-flow: a scan is many flows from one host, and DNS
tunnelling is many queries to one domain.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from packetlens.models import Finding, Flow, Report

__all__ = ["Detector", "DetectorContext"]


@dataclass
class DetectorContext:
    """Inputs available to a detector."""

    flows: list[Flow]
    report: Report


class Detector(ABC):
    """Base class for a detection strategy."""

    id: str = ""
    name: str = ""
    description: str = ""

    @abstractmethod
    def run(self, ctx: DetectorContext) -> list[Finding]:
        """Return findings. Must not raise on malformed input."""
