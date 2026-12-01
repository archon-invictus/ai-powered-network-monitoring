"""Detector registry."""

from ainm.detectors.base import Detector, DetectorContext
from ainm.detectors.beaconing import BeaconingDetector
from ainm.detectors.dnstunnel import DnsTunnelDetector
from ainm.detectors.exfil import ExfiltrationDetector
from ainm.detectors.isolation import IsolationDetector, IsolationForest
from ainm.detectors.portscan import PortScanDetector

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
