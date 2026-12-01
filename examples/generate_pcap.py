#!/usr/bin/env python3
"""Generate the labelled pcap corpus used for evaluation and demos.

The scenarios live in ``ainm.corpus`` so the test suite and the evaluator
use exactly the same generator.

Usage:
    python examples/generate_pcap.py --out corpus
    ainm evaluate corpus
"""

from __future__ import annotations

import argparse
from pathlib import Path

from ainm.corpus import build_corpus


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a labelled pcap corpus.")
    parser.add_argument("--out", default="corpus", help="output directory")
    args = parser.parse_args()

    labels = build_corpus(Path(args.out))
    print(f"wrote {len(labels['files'])} captures to {args.out}/")
    for name, expected in labels["files"].items():
        print(f"  {name:<22} expected: {', '.join(expected) or 'none'}")
    print(f"\nrun: ainm evaluate {args.out}")


if __name__ == "__main__":
    main()
