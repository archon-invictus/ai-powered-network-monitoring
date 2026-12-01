"""Command line interface.

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage error, unreadable capture, or capture permission failure
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from packetlens import __version__
from packetlens.detectors import ALL_DETECTORS
from packetlens.engine import analyse
from packetlens.evaluate import evaluate_corpus, render_evaluation
from packetlens.explain import TemplateExplainer
from packetlens.models import Finding, Report, Severity
from packetlens.monitor import Monitor, MonitorConfig
from packetlens.report import RENDERERS
from packetlens.sources import (
    CaptureError,
    LiveCaptureSource,
    ReplaySource,
    StdinPcapSource,
)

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

    monitor_cmd = sub.add_parser("monitor", help="capture traffic and alert continuously")
    source = monitor_cmd.add_mutually_exclusive_group(required=True)
    source.add_argument("--iface", help="capture live from an interface (needs CAP_NET_RAW)")
    source.add_argument("--file", help="replay a capture file")
    source.add_argument(
        "--stdin", action="store_true", help="read a pcap stream from stdin (tcpdump -w -)"
    )
    monitor_cmd.add_argument(
        "--speed", type=float, default=1.0, help="replay speed multiplier (default: 1.0)"
    )
    monitor_cmd.add_argument(
        "--window", type=float, default=30.0, help="seconds of traffic per analysis window"
    )
    monitor_cmd.add_argument(
        "--idle", type=float, default=60.0, help="drop flows idle longer than this"
    )
    monitor_cmd.add_argument(
        "--suppress", type=float, default=300.0, help="re-alert the same flow after this long"
    )
    monitor_cmd.add_argument(
        "--anomaly-threshold",
        type=float,
        default=0.80,
        help="Isolation Forest score required to alert in monitor mode (default: 0.80)",
    )
    monitor_cmd.add_argument("--host", help="only consider traffic to or from this address")
    monitor_cmd.add_argument("--port", type=int, help="only consider traffic on this port")
    monitor_cmd.add_argument(
        "--format", choices=["text", "jsonl"], default="text", help="alert output format"
    )
    monitor_cmd.add_argument("--out", help="append alerts to this file instead of stdout")
    monitor_cmd.add_argument(
        "--duration", type=float, default=None, help="stop after N seconds of wall clock"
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

    if args.command == "monitor":
        return _run_monitor(args)

    return _run_analyse(args)


def _run_analyse(args) -> int:  # noqa: ANN001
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


def _run_monitor(args) -> int:  # noqa: ANN001
    if args.iface:
        source = LiveCaptureSource(args.iface)
    elif args.file:
        if not Path(args.file).exists():
            print(f"no such capture: {args.file}", file=sys.stderr)
            return 2
        source = ReplaySource(args.file, speed=args.speed)
    else:
        source = StdinPcapSource()

    sink = open(args.out, "a", encoding="utf-8") if args.out else None  # noqa: SIM115

    def emit(finding: Finding) -> None:
        line = _format_alert(finding, args.format)
        if sink is not None:
            sink.write(line + "\n")
            sink.flush()
        else:
            print(line, flush=True)

    monitor = Monitor(
        MonitorConfig(
            window_seconds=args.window,
            idle_timeout=args.idle,
            suppress_seconds=args.suppress,
            anomaly_threshold=args.anomaly_threshold,
            host_filter=args.host,
            port_filter=args.port,
        ),
        emit=emit,
    )

    print(
        f"monitoring {source} — window {args.window}s, suppress {args.suppress}s "
        f"(Ctrl+C to stop)",
        file=sys.stderr,
        flush=True,
    )

    started = time.monotonic()
    try:
        for packet in source.packets():
            monitor.feed(packet)
            if args.duration and time.monotonic() - started >= args.duration:
                break
    except CaptureError as exc:
        print(str(exc), file=sys.stderr)
        if sink is not None:
            sink.close()
        return 2
    except KeyboardInterrupt:
        print("\nstopping", file=sys.stderr)
    finally:
        if hasattr(source, "stop"):
            source.stop()
        monitor.flush()
        if sink is not None:
            sink.close()

    stats = monitor.stats
    print(
        f"\npackets={stats.packets} windows={stats.windows} "
        f"alerts={stats.alerts} suppressed={stats.suppressed} "
        f"expired_flows={stats.expired_flows}",
        file=sys.stderr,
    )
    return 0


def _format_alert(finding: Finding, fmt: str) -> str:
    if fmt == "jsonl":
        return json.dumps(
            {
                "ts": datetime.now(UTC).isoformat(),
                "detector": finding.detector_id,
                "severity": finding.severity.label,
                "title": finding.title,
                "evidence": finding.evidence,
                "source": finding.source,
                "destination": finding.destination,
                "score": finding.score,
            }
        )
    return (
        f"[{finding.severity.label:<8}] {finding.detector_id}  {finding.title}\n"
        f"           {finding.description}\n"
        f"           evidence: {finding.evidence}\n"
        f"           flow: {finding.source} -> {finding.destination}"
    )


def _write(report: Report, name: str, rendered: str, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(report.source).stem
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    path = out / f"{stem}-{stamp}.{name}"
    path.write_text(rendered, encoding="utf-8")
    return path


if __name__ == "__main__":
    raise SystemExit(main())
