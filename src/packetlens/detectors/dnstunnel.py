"""DNS tunnelling detection.

Exfiltration over DNS encodes data in query names, so the signal is structural:
abnormally long labels, high character entropy, and a high query rate against one
base domain. Normal DNS queries are short, dictionary-like and varied in
subdomain but not in encoding.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict

from packetlens.detectors.base import Detector, DetectorContext
from packetlens.models import Finding, Severity
from packetlens.pcap import dns_qname

__all__ = ["DnsTunnelDetector", "shannon_entropy", "base_domain"]

LONG_LABEL = 40
HIGH_ENTROPY = 3.6
MIN_QUERIES = 10


class DnsTunnelDetector(Detector):
    id = "NET103"
    name = "DNS tunnelling"
    description = "High-entropy or over-long DNS labels, or query floods to one domain"

    def run(self, ctx: DetectorContext) -> list[Finding]:
        queries: dict[str, list[str]] = defaultdict(list)
        sources: dict[str, str] = {}

        for flow in ctx.flows:
            for packet in flow.packets:
                if not packet.is_dns or packet.dst_port != 53:
                    continue
                name = dns_qname(packet.payload)
                if not name:
                    continue
                domain = base_domain(name)
                queries[domain].append(name)
                sources.setdefault(domain, packet.src_ip)

        findings: list[Finding] = []

        for domain, names in queries.items():
            if len(names) < MIN_QUERIES:
                continue

            longest = max(len(label) for name in names for label in name.split("."))
            entropies = [shannon_entropy(label) for name in names for label in name.split(".")]
            avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0

            if longest < LONG_LABEL and avg_entropy < HIGH_ENTROPY:
                continue

            findings.append(
                Finding(
                    detector_id=self.id,
                    severity=Severity.HIGH,
                    title="DNS tunnelling pattern",
                    description=(
                        f"{len(names)} queries to {domain} with a longest label of "
                        f"{longest} characters and mean label entropy {avg_entropy:.2f}. "
                        "Long, high-entropy labels are how data is encoded into DNS "
                        "queries; legitimate subdomains are usually short and word-like."
                    ),
                    evidence=(
                        f"queries={len(names)} longest_label={longest} "
                        f"entropy={avg_entropy:.2f} sample={names[0][:80]}"
                    ),
                    source=sources.get(domain, ""),
                    destination=domain,
                    score=round(min(max(longest / LONG_LABEL, avg_entropy / HIGH_ENTROPY), 1.0), 3),
                )
            )

        return findings


def shannon_entropy(text: str) -> float:
    """Per-character Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def base_domain(name: str) -> str:
    """Last two labels, e.g. ``a1b2.evil.test`` -> ``evil.test``."""
    labels = [label for label in name.split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else name
