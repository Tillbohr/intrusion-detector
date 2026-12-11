# Official test results (2026-11-30)

Results of running the detector on the three real captures, following [TESTING_CHECKLIST.md](TESTING_CHECKLIST.md).

## Summary

| Capture | Scenario | Expected | Result |
|---|---|---|---|
| `network-traffic-1.pcapng` | Ordinary browsing | No alerts | 0 alerts in both runs (TN) |
| `traffic-many-ports.pcapng` | Controlled SYN scan | `port_scan` | `port_scan` raised (TP); baseline run also raises `high_connection_rate` |
| `traffic-repeated-connection.pcapng` | Repeated connections | `repeated_syn` | One `repeated_syn` alert on port 445 (TP) |

## Run details

| Item | Value |
|---|---|
| Run date | 2026-11-30 10:28 (UTC-08:00) |
| Code commit | `ae91355` (`main`, after merging PR #3, Kaleb's rule fixes) |
| Python / Scapy | Python 3.14.4, Scapy 2.8.0, Windows 11 |
| Unit tests | 33 run, all passed |
| Standard run | `python -m cache_ids --pcap network-traffic-1.pcapng traffic-many-ports.pcapng traffic-repeated-connection.pcapng` |
| Baseline run | Same command plus `--baseline network-traffic-1.pcapng --json-out outputs/results-baseline.json --csv-out outputs/alerts-baseline.csv` |
| Evaluation | `python evaluate.py --results outputs/results.json` (and `outputs/results-baseline.json`) |

## Thresholds

| Rule | Threshold | Window | Cooldown |
|---|---|---|---|
| `port_scan` | 20 distinct destination ports from one source to one destination | 10 s | One alert per continuous activity; re-alerts only after 10 s with the condition not met |
| `repeated_syn` | 30 initiating SYNs from one source to the same destination port | 60 s | One alert per continuous activity; re-alerts only after 60 s with the condition not met |
| `high_connection_rate` (baseline run only) | 3 × the busiest normal source's SYNs in one window = 3 × 51 = 153 (floor 30) | 10 s | Same as above, 10 s |

Baseline from `network-traffic-1.pcapng`: 93 initiating SYNs over 127.714 s (0.728 SYN/s); the busiest single source sent 51 initiating SYNs in one 10 s window.

## Counts compared with Wireshark

Program output matches the Wireshark (TShark 4.6.10) counts exactly for every column.

| Capture | Bytes | IP packets | IPv4 | IPv6 | TCP | UDP | Initiating SYNs | Matches Wireshark |
|---|---|---|---|---|---|---|---|---|
| `network-traffic-1.pcapng` | 55,986,876 | 51,661 | 2,105 | 49,556 | 10,157 | 41,492 | 93 | Yes |
| `traffic-many-ports.pcapng` | 184,876 | 2,001 | 2,000 | 1 | 2,000 | 0 | 1,000 | Yes |
| `traffic-repeated-connection.pcapng` | 39,672 | 210 | 210 | 0 | 202 | 8 | 101 | Yes |

## Alerts

Times are local capture time (UTC-07:00), matching Wireshark's View → Time Display Format → Date and Time of Day.

| Capture | Run | Rule | Time | Source → Destination | Observed / threshold | Detail |
|---|---|---|---|---|---|---|
| `network-traffic-1.pcapng` | both | none | — | — | — | No alerts |
| `traffic-many-ports.pcapng` | both | `port_scan` | 2026-10-15 20:01:10.361 | 192.168.56.1 → 192.168.56.101 | 20 / 20 | SYNs to 20 distinct destination ports |
| `traffic-many-ports.pcapng` | baseline | `high_connection_rate` | 2026-10-15 20:01:10.372 | 192.168.56.1 → multiple | 153 / 153 | SYN count over 3 × biggest normal burst |
| `traffic-repeated-connection.pcapng` | both | `repeated_syn` | 2026-10-15 20:04:48.373 | 192.168.56.1 → 192.168.56.101 | 30 / 30 | Repeated SYNs to port 445 |

## Processing time

| Capture | Standard run | Baseline run |
|---|---|---|
| `network-traffic-1.pcapng` | 13.502 s | 12.212 s |
| `traffic-many-ports.pcapng` | 0.480 s | 0.483 s |
| `traffic-repeated-connection.pcapng` | 0.101 s | 0.097 s |

Times are from one run on one laptop. Earlier runs the same day ranged from about 6 s to 13.5 s for `network-traffic-1.pcapng`, so treat them as rough figures.

## Scenario outcomes (`evaluate.py`)

| Capture | Expected | Standard run | Baseline run |
|---|---|---|---|
| `network-traffic-1.pcapng` | no alerts | TN | TN |
| `traffic-many-ports.pcapng` | `port_scan` | TP | TP (also `high_connection_rate`, listed as unexpected) |
| `traffic-repeated-connection.pcapng` | `repeated_syn` | TP | TP |

Both runs: TP 2, FP 0, TN 1, FN 0.

## Caveats

- Three captures are too few to estimate real-world detection accuracy; these are scenario checks only.
- The `high_connection_rate` threshold (153) is derived from `network-traffic-1.pcapng`, the same capture it is then tested on, so 0 alerts on that capture is expected by construction and is not independent evidence against false positives.
- At 153 SYNs per 10 s the rate rule only fires on very fast floods; in these captures it never detects anything `port_scan` misses.
- Before PR #3 (commit `a409cf3`) the results differed: the baseline run raised a false `high_connection_rate` alert on the normal capture (fixed threshold 30), and the repeated-connection capture raised two `repeated_syn` alerts for one activity.
- The normal capture is from home Wi-Fi and the attack captures from an isolated VM network, so the environments differ.

## Wireshark screenshots

Each screenshot shows the packets behind one alert in Wireshark 4.6.9, with the time shown as Date and Time of Day. The alert's trigger frame is selected (highlighted) and is the last row, and the status bar's "Displayed" count matches the alert's observed value.

| Alert | Screenshot | Display filter | Trigger frame | What it shows |
|---|---|---|---|---|
| `port_scan` | [alert-port-scan.png](../Images/alert-port-scan.png) | `tcp.flags.syn==1 && tcp.flags.ack==0 && frame.number<=32` | 32 (20:01:10.361866, port 199) | 20 SYNs from 192.168.56.1 to 20 distinct ports on 192.168.56.101 in about 1.3 ms; Displayed: 20 |
| `high_connection_rate` | [alert-high-connection-rate.png](../Images/alert-high-connection-rate.png) | `tcp.flags.syn==1 && tcp.flags.ack==0 && frame.number<=307` | 307 (20:01:10.372837) | Frame 307 is the 153rd initiating SYN from 192.168.56.1, all within 12.3 ms; Displayed: 153 |
| `repeated_syn` | [alert-repeated-syn.png](../Images/alert-repeated-syn.png) | `tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==445 && frame.number>=9 && frame.number<=128` | 128 (20:04:48.373908) | 30 SYNs to port 445 about 0.9 s apart, from 20:04:22.52 to 20:04:48.37 (inside the 60 s window); Displayed: 30 |

In the port-scan screenshot, frame 29 is light green only because Wireshark's default coloring rules highlight port 80 (HTTP); it is the same kind of SYN as the others.

To reopen a view: `Wireshark.exe -r <capture> -Y "<display filter>" -g <trigger frame> -t ad`.

## Demo run

All three captures in one run, and the `evaluate.py` output:

![Detector run on all three captures](../Images/demo-three-captures.png)

![evaluate.py output](../Images/demo-evaluation.png)

## Saved output files

The files in [results/](results) come from a repeat run on 2026-12-10 with the same code, on a second computer (Python 3.13.3, Scapy 2.8.0). The packet counts, alerts and outcomes are identical to the official run; only the processing times differ.

| File | Contents |
|---|---|
| [console_output.txt](results/console_output.txt) | Unit tests, both detector runs and both evaluations |
| [results.json](results/results.json), [alerts.csv](results/alerts.csv) | Standard run |
| [results-baseline.json](results/results-baseline.json), [alerts-baseline.csv](results/alerts-baseline.csv) | Baseline run |
