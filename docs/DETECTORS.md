# Detector reference

Five detectors. Four are deterministic rules; one is an unsupervised model. Every finding
carries the numbers behind it so it can be checked by hand.

---

## NET101 — Periodic beaconing

**Severity:** HIGH if CV ≤ 0.10, MEDIUM if CV ≤ 0.20.

**Signal:** the coefficient of variation of inter-arrival times. Human and application traffic
is bursty; a C2 implant checking in on a timer is not.

```
cv = stdev(inter_arrival_times) / mean(inter_arrival_times)
```

**Preconditions:** at least 8 packets, at least 20 s duration, mean interval between 0.5 s and
3600 s. Without these, short conversations produce meaningless CV values.

**Example:** `cv=0.004 mean_interval=10.00s packets=20` — a metronome.

**Fails on:** jittered beacons. A ±5 s jitter on a 10 s interval gives CV ≈ 0.29, above
threshold. The `evasion_beacon` corpus capture demonstrates this.

---

## NET102 — Port scanning

**Severity:** HIGH at ≥100 distinct host/port pairs, MEDIUM at ≥20.

**Signal:** many distinct `(destination host, destination port)` pairs from one source, with a
high proportion of flows carrying ≤4 packets. Scanning produces exactly that shape: a lot of
short, failed conversations.

**Why it needs a cross-flow view:** a single scan flow is indistinguishable from a single
normal connection. The anomaly is the aggregate.

**Fails on:** low-and-slow scans. 15 ports stays below the threshold — see `evasion_scan`.

---

## NET103 — DNS tunnelling

**Severity:** HIGH.

**Signal:** queries to one base domain where labels are long (`≥40` characters) or high-entropy
(`≥3.6` bits per character), with at least 10 queries.

Normal DNS is short and word-like (`api.example.com`). Exfiltration over DNS encodes data into
labels, which makes them long and random-looking:

```
a8f3k2m9x1q7z4v6b0n5c8d2e9g1h3j7k5l2m8n4p6q0r3s9t1u.evil.test
```

**Fails on:** tunnelling through a domain whose labels happen to look word-like, and DNS over
HTTPS, which is opaque at the packet layer.

---

## NET104 — Outbound data transfer

**Severity:** MEDIUM.

**Signal:** ≥1 MB outbound, ≥90% of the flow's bytes leaving, over ≥30 s.

**Why only MEDIUM:** this is a genuinely weak signal. Backups, uploads and video calls all look
identical. The finding says so and asks you to confirm the destination rather than claiming
exfiltration.

---

## NET105 — Unsupervised flow anomaly

**Severity:** MEDIUM. **Method:** Isolation Forest, 100 trees, sample size 256, seed 42.

**Signal:** flows that are isolated quickly by random binary splits are unusual. The score is
`2^(-E[h(x)] / c(n))`, where `h` is mean path length across trees and `c(n)` normalises for the
population size.

**Features** (10, describing shape rather than volume):

| Feature | Why |
|---|---|
| `log_duration` | long-lived flows are unusual in some populations |
| `log_packets` | conversation size |
| `log_bytes` | transfer size |
| `mean_iat` | typical gap between packets |
| `stdev_iat` | timing variability |
| `cv_iat` | regularity, normalised for rate |
| `out_ratio` | direction asymmetry |
| `packets_per_second` | rate |
| `mean_packet_len` | payload style |
| `distinct_dst_ports` | fan-out within a flow |

**Threshold:** 0.70. Measured on the bundled corpus: benign captures peak at 0.63, genuine
flow-level anomalies reach 0.78–0.82. It is a heuristic default, not a calibrated constant.

**Requires** at least 20 flows — below that the trees are too shallow to separate anything.

**Fails on:** aggregate patterns. A scan is hundreds of individually ordinary flows; a DNS
tunnel is many small UDP flows. Neither is anomalous at flow level, which is why NET102 and
NET103 exist and why NET105 is not expected to fire on those captures.

**Always returns something on a large capture.** Unsupervised detection finds the most unusual
flows in any population, including a benign one. That is a property of the method, not a bug —
which is why it is MEDIUM and worded as a lead, not a verdict.
