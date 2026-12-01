# Live monitoring

`analyse` works on a finished capture. `monitor` works on a *moving window* of
traffic and alerts as it goes.

```bash
# live capture (needs CAP_NET_RAW)
sudo packetlens monitor --iface eth0

# or without root, by piping
sudo tcpdump -i eth0 -w - | packetlens monitor --stdin

# replay a capture at speed, for demos and tuning
packetlens monitor --file capture.pcap --speed 100 --window 30
```

## Why it is not just `analyse` in a loop

Three things have to be different, and each exists because the naive version
fails in practice.

### 1. A flow table with idle expiry

A live capture never ends. Without expiry the flow table grows without bound and
the process dies after a few hours. Flows idle longer than `--idle` (default 60 s)
are dropped each window.

### 2. Windowed analysis

Detectors run over the flows seen in the last `--window` seconds (default 30),
not over everything since start-up. Otherwise a beacon that stopped an hour ago
is still reported every window forever.

### 3. Alert suppression

The same beacon is detected in every window. Without de-duplication the console
is unreadable within a minute — the fastest way to get a monitor switched off.
The suppression key is `(detector, source, destination)`, held for `--suppress`
seconds (default 300).

```
packets=457 windows=5 alerts=4 suppressed=2 expired_flows=157
```

`suppressed=2` is the feature working: two detections that were real but already
reported.

## The anomaly detector is tuned differently in live mode

The Isolation Forest is noisier on a 30-second window than on a full capture —
with fewer flows, more of them look unusual. Left at its offline threshold it
floods MEDIUM alerts and buries the rules.

In monitor mode it therefore requires a higher score (`--anomaly-threshold`,
default 0.80 vs 0.70 offline) and is capped at three findings per window. That is
a deliberate trade: live alerting favours precision, and the full anomaly list is
still available from `analyse` on the same capture afterwards.

## Output

Text by default:

```
[HIGH    ] NET101  Periodic beaconing detected
           Flow shows 9 packets at a near-constant interval of 10.0s (CV 0.005).
           evidence: cv=0.005 mean_interval=9.99s packets=9 duration=79.9s
           flow: 10.0.0.50:49152 -> 203.0.113.9:443
```

Or JSONL for shipping to a SIEM:

```bash
packetlens monitor --iface eth0 --format jsonl --out alerts.jsonl
```

```json
{"ts": "2026-12-01T14:30:00+00:00", "detector": "NET101", "severity": "HIGH",
 "title": "Periodic beaconing detected", "evidence": "cv=0.005 ...",
 "source": "10.0.0.50:49152", "destination": "203.0.113.9:443", "score": 0.995}
```

## Filters

`--host` and `--port` limit which packets enter the flow table at all, which is
cheaper than filtering findings afterwards and keeps the anomaly model focused on
the traffic you care about.

```bash
packetlens monitor --iface eth0 --host 10.0.0.50 --port 443
```

## Permissions

Live capture uses `AF_PACKET` and needs `CAP_NET_RAW`. Two ways:

```bash
sudo packetlens monitor --iface eth0

# or grant it to the interpreter once
sudo setcap cap_net_raw+ep $(readlink -f $(which python3))
```

If neither is set up, the tool prints both options rather than a stack trace.

## Tuning advice

| Symptom | Change |
|---|---|
| Alerts repeat too often | increase `--suppress` |
| Missing short-lived activity | decrease `--window` |
| Memory grows on a busy link | decrease `--idle` |
| Too many NET105 alerts | increase `--anomaly-threshold` |
| Rules feel too slow to fire | decrease `--window` (beacons need ≥8 packets) |

Beacon detection needs at least 8 packets in the window. A 30 s window will never
catch a 60 s-interval beacon — size the window to the slowest signal you care
about.
