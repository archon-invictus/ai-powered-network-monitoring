"""Detector registry."""

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.detectors.beaconing import BeaconingDetector
from packetlens.detectors.dnstunnel import DnsTunnelDetector
from packetlens.detectors.exfil import ExfiltrationDetector
from packetlens.detectors.isolation import IsolationDetector, IsolationForest
from packetlens.detectors.portscan import PortScanDetector

ALL_DETECTORS: tuple[Detector, ...] = (
    BeaconingDetector(),
    PortScanDetector(),
    DnsTunnelDetector(),
    ExfiltrationDetector(),
    IsolationDetector(),
)

__all__ = [
    "ALL_DETECTORS",
    "BeaconingDetector",
    "Detector",
    "DetectorContext",
    "DnsTunnelDetector",
    "ExfiltrationDetector",
    "IsolationDetector",
    "IsolationForest",
    "PortScanDetector",
]
