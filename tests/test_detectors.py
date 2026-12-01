"""Rule detectors against real synthetic captures."""

import pytest

from packetlens.detectors import (
    BeaconingDetector,
    DnsTunnelDetector,
    ExfiltrationDetector,
    PortScanDetector,
)
from packetlens.detectors.dnstunnel import base_domain, shannon_entropy
from packetlens.engine import analyse
from packetlens.models import Severity


def _fire(pcap, detector) -> list:
    return analyse(pcap, detectors=(detector,)).findings


def test_beaconing_detected(beacon_pcap):
    findings = _fire(beacon_pcap, BeaconingDetector())
    assert findings
    assert findings[0].detector_id == "NET101"
    assert findings[0].severity >= Severity.MEDIUM


def test_beaconing_not_raised_on_benign(benign_pcap):
    assert _fire(benign_pcap, BeaconingDetector()) == []


def test_jittered_beacon_is_missed(corpus):
    """Documented limitation: heavy jitter pushes CV above the threshold."""
    assert _fire(corpus / "evasion_beacon.pcap", BeaconingDetector()) == []


def test_port_scan_detected(scan_pcap):
    findings = _fire(scan_pcap, PortScanDetector())
    assert findings
    assert findings[0].detector_id == "NET102"
    assert findings[0].severity is Severity.HIGH


def test_port_scan_not_raised_on_benign(benign_pcap):
    assert _fire(benign_pcap, PortScanDetector()) == []


def test_slow_scan_is_missed(corpus):
    assert _fire(corpus / "evasion_scan.pcap", PortScanDetector()) == []


def test_dns_tunnel_detected(dns_pcap):
    findings = _fire(dns_pcap, DnsTunnelDetector())
    assert findings
    assert findings[0].detector_id == "NET103"
    assert findings[0].severity is Severity.HIGH


def test_dns_tunnel_not_raised_on_benign(benign_pcap):
    assert _fire(benign_pcap, DnsTunnelDetector()) == []


def test_exfiltration_detected(exfil_pcap):
    findings = _fire(exfil_pcap, ExfiltrationDetector())
    assert findings
    assert findings[0].detector_id == "NET104"


def test_exfiltration_not_raised_on_benign(benign_pcap):
    assert _fire(benign_pcap, ExfiltrationDetector()) == []


def test_evidence_is_present_and_numeric(beacon_pcap):
    finding = _fire(beacon_pcap, BeaconingDetector())[0]
    assert "cv=" in finding.evidence
    assert finding.score >= 0


def test_shannon_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_base_domain_extraction():
    assert base_domain("a.b.evil.test") == "evil.test"
    assert base_domain("example.com") == "example.com"
    assert base_domain("localhost") == "localhost"
