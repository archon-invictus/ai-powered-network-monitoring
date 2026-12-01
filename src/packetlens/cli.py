"""Command line interface.

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage error or unreadable capture
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from packetlens import __version__
from packetlens.detectors import ALL_DETECTORS
from packetlens.engine import analyse
from packetlens.evaluate import evaluate_corpus, render_evaluation
from packetlens.explain import TemplateExplainer
from packetlens.models import Report, Severity
from packetlens.report import RENDERERS

_FORMATS = ("text", "md", "json")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packetlens",
        description="Network anomaly detection over packet captures.",
    )
    parser.add_argument("--version", action="version", version=f"packetlens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    analyse_cmd = sub.add_parser("analyse", help="analyse a pcap capture")
    analyse_cmd.add_argument("pcap", help="path to a .pcap file")
    analyse_cmd.add_argument(
        "--format", default="text", help=f"comma-separated formats from {_FORMATS}"
    )
    analyse_cmd.add_argument("--out", default="reports", help="output directory for files")
    analyse_cmd.add_argument("--max-packets", type=int, default=None, help="stop after N packets")
    analyse_cmd.add_argument("--explain", action="store_true", help="print a written summary")
    analyse_cmd.add_argument(
        "--fail-on",
        choices=[s.name.lower() for s in Severity],
        default="high",
        help="exit non-zero at or above this severity (default: high)",
    )

    sub.add_parser("detectors", help="list the detectors")

    evaluate_cmd = sub.add_parser("evaluate", help="score detectors against a labelled corpus")
    evaluate_cmd.add_argument("corpus", help="directory containing pcaps and labels.json")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "detectors":
        for detector in ALL_DETECTORS:
            print(f"{detector.id}  {detector.name:<28} {detector.description}")
        return 0

    if args.command == "evaluate":
        print(render_evaluation(evaluate_corpus(args.corpus)))
        return 0

    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    unknown = [f for f in formats if f not in _FORMATS]
    if unknown:
        print(f"unknown format(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    if not Path(args.pcap).exists():
        print(f"no such capture: {args.pcap}", file=sys.stderr)
        return 2

    report = analyse(args.pcap, max_packets=args.max_packets)

    if report.errors and report.packets == 0:
        for error in report.errors:
            print(error, file=sys.stderr)
        return 2

    for name in formats:
        rendered = RENDERERS[name](report)
        if name == "text":
            print(rendered)
        else:
            written = _write(report, name, rendered, Path(args.out))
            print(f"report    : {written}")

    if args.explain:
        print()
        print("--- summary ---")
        print(TemplateExplainer().explain(report))

    return 1 if report.count_at_or_above(Severity.parse(args.fail_on)) else 0


def _write(report: Report, name: str, rendered: str, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(report.source).stem
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    path = out / f"{stem}-{stamp}.{name}"
    path.write_text(rendered, encoding="utf-8")
    return path


if __name__ == "__main__":
    raise SystemExit(main())
