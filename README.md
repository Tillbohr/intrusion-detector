# Team Cache — Lightweight Network Intrusion Detection

CPT S 427 final project, Washington State University, Fall 2026

A small, rule-based network intrusion detector written in Python with Scapy. It reads saved PCAP/PCAPNG captures, counts new TCP connection attempts, and raises an alert when it sees a port scan, repeated connection attempts, or an unusually high connection rate. Every alert shows what was counted and which threshold it crossed.

The program only reads saved files. It does not capture live traffic, send packets, or block connections.

## Results

We ran the detector on three captures that we recorded ourselves.

| Capture | Scenario | IP packets | New-connection SYNs | Expected | Result |
|---|---|---:|---:|---|---|
| `network-traffic-1.pcapng` | Normal web browsing | 51,661 | 93 | No alerts | No alerts |
| `traffic-many-ports.pcapng` | Nmap scan of ports 1–1000 | 2,001 | 1,000 | `port_scan` | `port_scan`, 1.3 ms into the scan |
| `traffic-repeated-connection.pcapng` | Repeated attempts on port 445 | 210 | 101 | `repeated_syn` | `repeated_syn` |

- Both attack captures were detected, and normal traffic raised no alerts (2 true positives, 1 true negative, 0 false positives, 0 false negatives).
- The IP, IPv4, IPv6, TCP, UDP and SYN counts match Wireshark exactly on all three captures.
- All 33 unit tests pass.

![The port_scan alert next to the matching packets in Wireshark](Images/alert-port-scan-with-terminal.png)

Full results are in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## How to run it

You need Python 3.10 or newer. These commands are for Windows PowerShell.

**1. Download the project and install Scapy**

```powershell
git clone https://github.com/Tillbohr/intrusion-detector.git
cd intrusion-detector
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**2. Run the unit tests**

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**3. Run the detector on the three captures**

```powershell
.\.venv\Scripts\python.exe -m cache_ids --pcap network-traffic-1.pcapng traffic-many-ports.pcapng traffic-repeated-connection.pcapng
```

This prints a summary and the alerts for each capture, and saves `outputs/results.json` and `outputs/alerts.csv`.

**4. Compare the alerts with what we expected**

```powershell
.\.venv\Scripts\python.exe evaluate.py
```

**5. Optional: turn on the connection rate rule**

This rule needs a normal capture to learn what a busy moment looks like.

```powershell
.\.venv\Scripts\python.exe -m cache_ids --pcap network-traffic-1.pcapng traffic-many-ports.pcapng traffic-repeated-connection.pcapng --baseline network-traffic-1.pcapng --json-out outputs/results-baseline.json --csv-out outputs/alerts-baseline.csv
.\.venv\Scripts\python.exe evaluate.py --results outputs/results-baseline.json
```

## Detection rules

All three rules count only packets with SYN set and ACK not set, which are new connection attempts.

| Rule | What it counts | Alerts at |
|---|---|---|
| `port_scan` | Different ports one source tries on one destination | 20 ports in 10 s |
| `repeated_syn` | Attempts from one source to the same destination and port | 30 SYNs in 60 s |
| `high_connection_rate` (only with `--baseline`) | All attempts from one source | 3 × the busiest source in the normal capture, at least 30 (153 SYNs in 10 s for our capture) |

One continuous activity gives one alert. The `port_scan` and `repeated_syn` limits can be changed with `--scan-ports`, `--scan-seconds`, `--repeated-syns` and `--repeated-seconds`.

## Code layout

| File | Purpose |
|---|---|
| `cache_ids/packets.py` | Reads a capture and turns each IP packet into a `PacketEvent` |
| `cache_ids/models.py` | Data classes shared by the other modules |
| `cache_ids/rules.py` | The three detection rules |
| `cache_ids/runner.py` | Connects the parser to the rules, counts packets, saves JSON and CSV |
| `cache_ids/__main__.py` | Command line |
| `evaluate.py` | Compares the alerts with the expected result for each capture |
| `tests/` | Unit tests |

## Documentation

- [Final paper](docs/IEEE_paper.pdf)
- [System architecture and diagram](docs/architecture.md)
- [Test environment](docs/test_environment.md)
- [Test results](docs/TEST_RESULTS.md), with [screenshots](Images) and [saved output files](docs/results)
- [Ethical considerations](docs/ethics.pdf)
- [Final presentation](presentation/Final_Presentation.pdf)

## Limitations

- Three captures are enough to check our scenarios, but not to measure real-world accuracy.
- The normal capture comes from a home Wi-Fi network and the attack captures from an isolated virtual network, so the two environments differ.
- The rate threshold comes from the same normal capture we test it on, so no alerts there is expected.
- A slow scan can stay under the thresholds, and the rules do not look at UDP traffic or packet contents.
- An alert means a pattern was flagged, not that an attack was proven.

## Team

| Member | Main work |
|---|---|
| Melvin Sanare | Packet parser, integration, command line |
| Kaleb Kebede | Detection rules and threshold tuning |
| Tyler Lighthall | Captures, evaluation script, testing and results |
| Michael Morris | Architecture diagram, documentation, final paper |
