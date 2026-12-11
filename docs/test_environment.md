# Test environment and reproducibility

## Experimental setup

We developed a lightweight, offline network intrusion detector for CPT S 427. The three saved PCAPNG captures are replayed through the same Python program, not transmitted on a network. Our Milestone 2 environment notes describe ordinary home wireless traffic (192.168.88.0/24) and suspicious scenarios on an isolated VirtualBox network configured for host access only (192.168.56.0/24), with a Windows scanner at 192.168.56.1 and a Linux Mint VM at 192.168.56.101. The host is a Windows 11 desktop (Intel Core i9-12900F, 32 GB RAM) and the VM has 4 GB RAM and 3 virtual CPUs. The captures were recorded with Wireshark/Dumpcap 4.6.9, and the test traffic was generated with Nmap 7.992 on VirtualBox 7.2.6. No additional active tests are required to reproduce the offline analysis.

## Software and recorded run

| Item | Configuration |
|---|---|
| Detector revision | `ae91355` (main after PR #3) |
| Run date | 2026-11-30 10:28 UTC−08:00 |
| OS / interpreter | Windows 11 / Python 3.14.4 |
| Parser | Scapy 2.8.0; dependency range `scapy>=2.5,<3` |
| Reference analyzer | Wireshark / TShark 4.6.10 |
| Unit tests | 33 passed on the recorded Windows run |

Source: Tyler's [official test results](TEST_RESULTS.md). These measurements come from our team’s recorded run. We also noted a Windows path portability issue in an evaluation unit test on macOS/Linux; success on other platforms is not established here.

## Capture inventory and reference counts

| Capture | Scenario | IP packets | IPv4 | IPv6 | TCP | UDP | Initiating SYNs |
|---|---|---:|---:|---:|---:|---:|---:|
| `network-traffic-1.pcapng` | Ordinary browsing | 51,661 | 2,105 | 49,556 | 10,157 | 41,492 | 93 |
| `traffic-many-ports.pcapng` | Controlled SYN scan | 2,001 | 2,000 | 1 | 2,000 | 0 | 1,000 |
| `traffic-repeated-connection.pcapng` | Repeated connections | 210 | 210 | 0 | 202 | 8 | 101 |

The detector matched the TShark reference counts in all six columns for each capture. Counts refer to IP packets, not necessarily all captured link layer frames. Initiating SYN means SYN set and ACK clear.

## Reproduce the recorded experiment

From the repository root in Windows PowerShell, use a clean virtual environment. Record the current commit with `git rev-parse HEAD`; to reproduce the exact historical run, use revision `ae91355` in a separate checkout. Do not overwrite existing work.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m cache_ids --pcap network-traffic-1.pcapng traffic-many-ports.pcapng traffic-repeated-connection.pcapng
.\.venv\Scripts\python.exe evaluate.py --results outputs/results.json
.\.venv\Scripts\python.exe -m cache_ids --pcap network-traffic-1.pcapng traffic-many-ports.pcapng traffic-repeated-connection.pcapng --baseline network-traffic-1.pcapng --json-out outputs/results-baseline.json --csv-out outputs/alerts-baseline.csv
.\.venv\Scripts\python.exe evaluate.py --results outputs/results-baseline.json
```

Use `ip || ipv6` for IP traffic and `(ip || ipv6) && tcp.flags.syn == 1 && tcp.flags.ack == 0` for initiating SYNs in Wireshark. For each alert, match the source/destination, destination port (when relevant) and timestamp against the capture using View → Time Display Format → Date and Time of Day. Keep timestamps in the same time zone. Do not publish raw packet payloads or identifying metadata unnecessarily. Record date, revision, parameters, tool versions, packet counts, alerts and runtime; the alert screenshots are in [Images/](../Images).

## Thresholds and observed results

| Rule | Threshold | Window |
|---|---|---|
| `port_scan` | 20 distinct destination ports, per source/destination pair | 10 s |
| `repeated_syn` | 30 initiating SYNs, per source/destination/port | 60 s |
| `high_connection_rate` | max(30, ceil(3 × 51)) = 153 initiating SYNs, per source, baseline mode only | 10 s |

| Capture | Standard alerts | Baseline alerts | Standard / baseline processing time |
|---|---|---|---|
| Normal | 0 | 0 | 13.502 / 12.212 s |
| Many ports | 1 port_scan | 1 port_scan + 1 high_connection_rate | 0.480 / 0.483 s |
| Repeated connections | 1 repeated_syn | 1 repeated_syn | 0.101 / 0.097 s |

Both runs produced two true positive scenarios, one true negative scenario, zero false positive scenarios and zero false negative scenarios under the evaluator's definitions for each capture. The extra rate alert is listed as unexpected by the evaluator but does not change the port scan scenario's TP outcome. The repeated-connection alert concerns port 445. These observations are limited to the recorded captures and should not be reported as general IDS accuracy.

## Limitations

The normal capture was used to choose the rate threshold and then evaluated against it, so it is not an independent normal test. The normal and suspicious traffic came from different network environments. The rate rule adds no uniquely detected scenario in this experiment. Timing varies with hardware and runtime conditions and does not include the full baseline preprocessing pass. The detector does not identify attacks that do not use SYN packets or inspect application payloads; SYN retransmissions can inflate counts. Future evaluation should use independent normal traces, varied suspicious scenarios, different hosts, verified capture completeness and repeated timing trials on multiple platforms.
