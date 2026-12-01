"""Shared fixtures: a generated corpus of labelled captures."""

from __future__ import annotations

import pytest

from packetlens.corpus import build_corpus


@pytest.fixture(scope="session")
def corpus(tmp_path_factory) -> object:
    out = tmp_path_factory.mktemp("corpus")
    build_corpus(out)
    return out


@pytest.fixture(scope="session")
def benign_pcap(corpus):
    return corpus / "benign.pcap"


@pytest.fixture(scope="session")
def beacon_pcap(corpus):
    return corpus / "beacon.pcap"


@pytest.fixture(scope="session")
def scan_pcap(corpus):
    return corpus / "scan.pcap"


@pytest.fixture(scope="session")
def dns_pcap(corpus):
    return corpus / "dns_tunnel.pcap"


@pytest.fixture(scope="session")
def exfil_pcap(corpus):
    return corpus / "exfil.pcap"
