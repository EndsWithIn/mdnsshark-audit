# Default repository — index

Three independent pieces of work live here (the third is a digest, not a capture):

| Part | Contents |
| --- | --- |
| **1. Compass / sensor probe** | `compass-probe.html` plus four captures (CSV + plot PNG; the 3-turn run has only its plot) and the `check_clean` script that re-checks every CSV's numbers: what this iPhone's heading sensor does and does not expose. Start with `compass-360-clean`. |
| **2. mDNSShark capture** | `mDNSShark-2026-12-13-234521.pcap`, its decoded outputs (`packets.tsv`, `matches.txt`), seven `pcap-*` Python scripts and the report `mDNSShark-report.md`. |
| **3. Dynamic Island digest** | `dynamic-island-index-digest.md`: what a `network-diagnostics` INDEX entry says about a lost note (`dynamic-island-in-screenshots-2026-12-01.md`) — eleven frame names and the notch/Island rule. A quotation of an index, not a measurement, and no frames are here. |

---

# 1. Compass / sensor probe — captures and findings

Probing this iPhone's heading sensor from the web, in the Tester app's Browser
(`compass-probe.html`). Everything here was measured live on the device; nothing
is simulated.

## What the device exposes

| Sensor | Result |
| --- | --- |
| Raw magnetometer (x/y/z, µT) | **Not available.** `Magnetometer` is absent from WebKit, and iOS gives apps no raw magnetometer API. |
| Ambient light / lux | **Not available.** `AmbientLightSensor` is absent; iOS has no public lux API. |
| `AbsoluteOrientationSensor` | Absent. |
| Fused heading | **Available**, via `deviceorientation` → `webkitCompassHeading` + `webkitCompassAccuracy`. |
| `deviceorientationabsolute` | Fires **0 times** on this device; heading comes from the relative event carrying the fused compass value. |
| Event rate | ~60 Hz (measured 59–60 Hz). |
| Reported accuracy | `webkitCompassAccuracy`, **10°–30°**: 10° in short, still captures, rising to 30° mid-turn. |

So: the heading is a fused estimate (magnetometer + gyro + accelerometer), not
raw magnetic field. Anything needing field strength or light level cannot be
done on this platform.

## Tool

`compass-probe.html`, opened in a Browser item:

- **Enable motion & compass access** — requests `DeviceOrientationEvent`
  permission (iOS remembers it for the tab while it stays open).
- Live readout: large heading, cardinal, event rate, Δ since capture start,
  6 s span, compass rose, 12 s heading trace.
- **Reset log** — clears the capture buffer. Logging is 5 rows/s (one per 0.2 s),
  buffer ~6000 rows (≈20 min).
- `csvText()` and `plotPNG()` (console / browser eval) export the capture and
  the plot: heading vs time on the left axis, smoothed rotation rate on the
  right axis.

CSV columns:

```
time_iso,time_ms,heading_deg,accuracy_deg,alpha_deg,beta_deg,gamma_deg,frame
```

`frame` is `relative` or `absolute` — every row in these captures is `relative`.

## Captures

| File | Rows | Span | What it shows |
| --- | --- | --- | --- |
| `compass-360-clean.csv` / `.png` | 72 | 14.3 s | **Best reference.** One slow turn: net **+357.3° = 0.99 turns**, 356.5°→713.9° unwrapped, ~25°/s average. Near-ideal ramp, step noise ±2°. |
| `compass-slow.csv` / `.png` | 254 | 54.2 s | Full slow session. Contains the clean turn (13.8–28.1 s = 357.3° in 14.3 s); whole run net **+491.0° (1.36 turns)**. |
| `compass-fresh.csv` / `.png` | 242 | 48.8 s | Fast opposite-direction turn: net **−321.1° (−0.89 turns)**, spiky — 20–30° jumps and a large excursion, rate ±150°/s. Not a clean sample. |
| `compass-360.png` (plot only) | 489 | 103.7 s | Three turns: +741° at ~46°/s, then a further full turn in ~11 s, net +1099.3° (3.05 turns), peak rate 200°/s. The CSV behind it was not saved before the buffer moved on. |

### Verified figures

Output of the `check_clean` script read back off the CSVs in this repository
(so these are measured from the files, not copied from the notes):

| CSV | Rows | Span | Accuracy | Net rotation |
| --- | --- | --- | --- | --- |
| `compass-360-clean.csv` | 72 | 14.3 s | 10°–30° (27 distinct values) | **+357.3° = 0.99 turns** |
| `compass-slow.csv` | 254 | 54.2 s | 10°–30° (29 distinct) | +491.0° = 1.36 turns |
| `compass-fresh.csv` | 242 | 48.8 s | 10°–11.4° (4 distinct) | −321.1° = −0.89 turns |

Note: earlier captures (`compass-log*`, plus a mostly-still run) were deleted once
folded into the table above; a stationary run held ~342° within <1° for 44 s
before two sharp ~130° excursions.

## Findings

1. **Still is rock-steady, motion can be jumpy.** Stationary, heading holds
   within <1° (e.g. flat ~342° for 44 s). Fast wrist flicks produce 20–30°
   steps and non-monotonic swings; the fused estimate snaps rather than ramping.
2. **Gentle turns are clean.** A steady ~25°/s turn gives an almost textbook
   ramp: 357.3° in 14.3 s with only 2.3° of backward drift.
3. **Quantisation.** Heading takes ~0.1° values but only a few dozen distinct
   ones per minute, and can repeat while `alpha/beta/gamma` keep changing — the
   heading updates slower than the 60 Hz event stream.
4. **Accuracy is not fixed.** Short, still captures reported `webkitCompassAccuracy`
   of `10` throughout, but the longer turns range **10° → 30°** (27 distinct
   values in `compass-360-clean`, worst 30° during the fastest part at
   08:02:41, settling near 18° by the end). Treat 10° as a best case.
5. **Rate needs smoothing.** Per-sample differentiation gives nonsense spikes
   (up to 422°/s); a 0.6 s centred window with a double median pass plus moving
   average, as in `plotPNG()`, is what the rate numbers above come from.

## Repeating a capture

1. Open the probe tab and tap **Enable motion & compass access**.
2. Tap **Reset log**, then turn the phone slowly and steadily (about 20–30°/s).
3. Export with `plotPNG()` / `csvText()` from the browser tools, or read the
   live numbers off the page. Save the CSV straight away — the buffer is a
   ~6000-row ring, so a long session overwrites the start.
4. `check_clean` (Python) re-reads every `compass-*.csv` and prints rows, span,
   accuracy range and unwrapped net rotation, so the table above can be
   re-verified after a re-capture.

Capture only while the tab is in front; the events stop when the page is not
visible.

---

# 2. mDNSShark capture

Source: `mDNSShark-2026-12-13-234521.pcap` — raw IP (linktype 101), **3,019
packets over 62 s**, captured 2026-12-14 07:45:21Z. Full analysis: see
`mDNSShark-report.md`.

| File | What it is |
| --- | --- |
| `mDNSShark-2026-12-13-234521.pcap` | The raw capture (3,019 packets). |
| `mDNSShark-report.md` | The report: talkers, devices, mDNS decoding, tunnel probes, synthesis flags. |
| `packets.tsv` | Packet index written by `pcap-summary`. |
| `matches.txt` | Host/port filtered packets with payload hex, from `pcap-filter`. |
| `pcap-summary` · `pcap-details` · `pcap-unique-ttl` | Packet index and protocols; IP ID/flags/TTL/TOS spread with DNS queries; the out-of-band TTL packets. |
| `pcap-filter` · `pcap-246-tail` · `pcap-mdns-extras` · `pcap-mdns-count` | Per-host/port filter; the TV's packets after frame 483; mDNS answers/additionals with TTL and cache-flush shown separately; the mDNS frame census (45 total, 38 the phone's). |

The report's script list also names `pcap-mdns-dump`, which is **not kept** — that
script file is not in this repository.

One line, since the report carries the findings: the tracing phone (192.168.1.63)
found exactly one host by name — the LG TV at 192.168.1.246 — and from its tunnel
address probed it, getting `403 Forbidden` from port 8080 alone.


---

# 3. Dynamic Island digest

`dynamic-island-index-digest.md` — a quotation of a `network-diagnostics` INDEX entry about
the lost `dynamic-island-in-screenshots-2026-12-01.md`, not a measurement. The digest carries
the detail, including why the source is unreachable and which checks were run.
