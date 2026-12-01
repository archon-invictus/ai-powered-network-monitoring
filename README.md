# ai-powered-network-monitoring

**Install:** `pip install ai-powered-network-monitoring` · **Command:** `ainm`

**AI-powered network monitoring — capture live traffic, score it continuously, and report with
measured detection quality.**

Captures from a live interface or reads a `.pcap`, reconstructs flows, runs five detectors, and
reports what it found with the evidence to check it by hand. Zero dependencies: the pcap parser,
the flow reconstruction and the Isolation Forest are all implemented in this repository.

```bash
pip install ai-powered-network-monitoring

sudo ainm monitor --iface eth0     # live, continuous alerting
ainm analyse capture.pcap --explain # offline, full report
```

---

## On the word "AI"

Most projects labelled "AI-powered" are an LLM wrapped around a regex. This one is the
opposite, deliberately:

- **Detection is unsupervised machine learning** — an Isolation Forest over flow features,
  implemented from scratch. It finds flows that are unlike the rest of the capture without
  needing labelled attack data, which is the only honest option at detection time.
- **The rules are deterministic and explainable.** When NET101 fires, it tells you the
  coefficient of variation and the mean interval, so you can verify it with a calculator.
- **The LLM is optional and never decides anything.** `LlmExplainer` takes an injected
  callable and is given *finished findings* to phrase. It never sees packets and cannot invent
  a detection. An LLM judging traffic is both unauditable and prompt-injectable.

---

## Measured results

A detection tool that cannot state its own precision and recall is asking to be trusted on
vibes. The repo ships a labelled corpus and scores itself against it:

```bash
python examples/generate_pcap.py --out corpus
ainm evaluate corpus
```

```
detector  name                              TP  FP  FN       P       R      F1
----------------------------------------------------------------------------------
NET101    Periodic beaconing                 2   0   1    1.00    0.67    0.80
NET102    Port scanning                      2   0   1    1.00    0.67    0.80
NET103    DNS tunnelling                     1   0   0    1.00    1.00    1.00
NET104    Outbound data transfer             1   0   0    1.00    1.00    1.00
NET105    Unsupervised flow anomaly          3   1   0    0.75    1.00    0.86
----------------------------------------------------------------------------------
overall   all detectors                      9   1   2    0.90    0.82    0.86
```

**Read this honestly.** Two of the eight captures are *deliberately below threshold* — a
jittered beacon and a low-and-slow scan — and they are the two false negatives. They exist so
the numbers show where the detection boundary actually sits instead of a suspicious 1.00 across
the board. The corpus is synthetic: clean periodicity and no encryption make it easier than a
real network, so these figures are an upper bound, not a claim about your traffic.

---

## Live monitoring

`monitor` watches a moving window of traffic and alerts as it goes:

```
$ sudo ainm monitor --iface eth0

[HIGH    ] NET101  Periodic beaconing detected
           Flow shows 9 packets at a near-constant interval of 10.0s (CV 0.005).
           evidence: cv=0.005 mean_interval=9.99s packets=9 duration=79.9s
           flow: 10.0.0.50:49152 -> 203.0.113.9:443

packets=457 windows=5 alerts=4 suppressed=2 expired_flows=157
```

Three things make this different from running `analyse` in a loop, and each exists because the
naive version fails:

- **A flow table with idle expiry** — a live capture never ends, so flows must be retired or
  memory grows without bound.
- **Windowed analysis** — detectors run over the last window, not everything since start-up, so
  a beacon that stopped an hour ago is not reported forever.
- **Alert suppression** — the same beacon is detected every window; without de-duplication the
  console becomes unreadable within a minute.

No root? Pipe a capture instead:

```bash
sudo tcpdump -i eth0 -w - | ainm monitor --stdin
ainm monitor --file capture.pcap --speed 100   # replay for tuning
```

Detail, tuning advice and the live-mode anomaly threshold are in
[docs/MONITORING.md](docs/MONITORING.md).

---

## What it finds

| ID | Detector | Signal | Severity |
|---|---|---|---|
| NET101 | Periodic beaconing | coefficient of variation of inter-arrival times below 0.20 | HIGH / MEDIUM |
| NET102 | Port scanning | one host contacting 20+ distinct host/port pairs, mostly 1-packet flows | HIGH / MEDIUM |
| NET103 | DNS tunnelling | long or high-entropy labels, query floods to one base domain | HIGH |
| NET104 | Outbound transfer | ≥1 MB one-directional flow over ≥30 s | MEDIUM |
| NET105 | Flow anomaly | Isolation Forest score above 0.70 | MEDIUM |

Detail in [docs/DETECTORS.md](docs/DETECTORS.md), evaluation method in
[docs/EVALUATION.md](docs/EVALUATION.md).

### Example output

```
$ ainm analyse beacon.pcap --explain

packets   : 378
flows     : 41
duration  : 190.0s

[HIGH    ] NET101  Periodic beaconing detected
           Flow shows 20 packets at a near-constant interval of 10.0s (CV 0.004).
           evidence: cv=0.004 mean_interval=10.00s packets=20 duration=190.0s
           flow: 10.0.0.50:49152 -> 203.0.113.9:443

[MEDIUM  ] NET105  Flow unlike the rest of the capture
           Isolation Forest score 0.786. The feature that deviates most is
           mean_iat (6.0 sigma from mean).
           flow: 10.0.0.50:49152 -> 203.0.113.9:443
```

Two independent methods converge on the same flow. That agreement is the useful part — a rule
and a model pointing at the same thing is a much stronger signal than either alone.

---

## Usage

```bash
ainm analyse <capture.pcap> [options]
ainm monitor (--iface IF | --file PCAP | --stdin) [options]
ainm detectors
ainm evaluate <corpus-dir>

analyse options
  --format text,md,json   output formats (default: text)
  --out DIR               directory for file output (default: reports)
  --max-packets N         stop after N packets
  --explain               print a written summary
  --fail-on SEV           exit non-zero at or above SEV (default: high)

monitor options
  --iface IF              capture live (needs CAP_NET_RAW)
  --file PCAP             replay a capture
  --stdin                 read a pcap stream from stdin
  --window N              seconds per analysis window (default: 30)
  --idle N                drop flows idle longer than N (default: 60)
  --suppress N            re-alert the same flow after N seconds (default: 300)
  --anomaly-threshold F   Isolation Forest score to alert (default: 0.80)
  --host H / --port P     restrict which traffic is analysed
  --format text|jsonl     alert output (default: text)
  --out FILE              append alerts to a file
  --duration N            stop after N seconds
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | no findings at or above `--fail-on` |
| `1` | findings at or above `--fail-on` |
| `2` | usage error or unreadable capture |

---

## Architecture

```
pcap.py      classic .pcap → Packet (Ethernet, raw IP, Linux SLL; both byte orders)
sources.py   file · stdin · timed replay · live AF_PACKET capture
flows.py     Packet → Flow (bidirectional 5-tuple)
features.py  Flow → 10 numeric features (shape, not volume)
detectors/   beaconing · portscan · dnstunnel · exfil · isolation
engine.py    offline: one pass, every detector over the flow set
monitor.py   live: windowed analysis, flow expiry, alert suppression
evaluate.py  labelled corpus → precision / recall / F1 per detector
explain.py   findings → narrative (template, or injected LLM)
```

## Design notes

**Features describe shape, not volume.** Volume alone mostly detects busy hosts. Timing
regularity, direction asymmetry and per-packet size are what separate command-and-control from
ordinary sessions.

**Cross-flow detection is why there are rules.** A port scan and a DNS tunnel each consist of
flows that look individually unremarkable — the anomaly is in the aggregate. Flow-level
unsupervised detection cannot see that, which is exactly why NET102 and NET103 are rules and
why NET105 is not expected to fire on those captures.

**One broken detector must not cost the analyst the others.** The engine catches per-detector
exceptions and records them.

**Isolation Forest is implemented here, not imported.** It keeps the tool dependency-free, and
it means the scoring is auditable — which matters when the output is meant to drive an
investigation.

## Limitations

Stated plainly:

- **Synthetic corpus.** Real traffic is encrypted, messier and has benign lookalikes. The
  evaluation numbers are an upper bound.
- **Jittered beacons are missed.** Heavy jitter pushes CV above 0.20 — the `evasion_beacon`
  capture demonstrates this deliberately.
- **Low-and-slow scans are missed.** Below 20 distinct ports, NET102 stays silent.
- **No TCP flag analysis.** SYN scans are inferred from flow shape, not from flags.
- **No TLS inspection.** Encrypted payloads are opaque, as they should be.
- **Flow-level ML cannot see aggregate patterns.** See above.
- **The 0.70 threshold is a heuristic** measured on this corpus, not calibrated for yours.

## Roadmap

- [ ] TCP flag tracking (real SYN/FIN semantics, better scan detection)
- [ ] Per-destination baselining instead of one global population
- [x] Live capture, stdin streaming and windowed monitoring
- [ ] JA3 fingerprints for encrypted-traffic classification
- [ ] Time-series change-point detection for slow-and-low scans

## Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest -q      # 77 tests, no network, no capture files committed
./.venv/bin/ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
