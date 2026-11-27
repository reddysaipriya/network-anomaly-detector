# Network Anomaly Detector

A Python tool that reads **firewall/flow logs** and **DNS logs** and looks for four behaviors a SOC analyst hunts for in network data:

| Behavior | What it looks like | MITRE ATT&CK |
|---|---|---|
| **Port scan / sweep** | One source probing many ports on a host (vertical) or one port across many hosts (horizontal) | T1046 Network Service Discovery |
| **Beaconing** | Machine-regular check-ins to one external destination, even with jitter and missed beats | T1071 Application Layer Protocol |
| **Data exfiltration** | The busiest hour of outbound data is far above that host's own normal hour | T1048 Exfiltration Over Alternative Protocol |
| **DNS abuse** | DGA-style lookups (mostly NXDOMAIN) and DNS tunneling (long, random, unique names) | T1568.002, T1071.004 |

> **Learning project.** Python 3.9+, standard library only, offline. The sample logs are **synthetic** (IPs are private or from documentation ranges, domains use the reserved `.example` TLD). It uses simple statistics and rules, not machine learning, and is meant to show *how these detections work*, not to replace a SIEM or NDR.

## Quick start

```bash
git clone https://github.com/reddysaipriya/network-anomaly-detector.git
cd network-anomaly-detector

python3 netanom.py --flows data/flows.csv --dns data/dns.csv --allow-dst data/allow_dst.txt
```

| Option | Meaning |
|---|---|
| `--flows CSV` | `time,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in,action` |
| `--dns CSV` | `time,client,query,qtype,rcode` |
| `--allow-dst FILE` | IPs or CIDRs allowed to check in regularly (reviewed monitoring or update services); `#` starts a comment |
| `--allow-port N` | Ports allowed to beacon (default `123`, NTP). Repeatable |
| `--allow-domain D` | Domains whose long names are expected, such as an antivirus cloud lookup. Repeatable |
| `--json FILE` | Also write the findings as JSON |

Exit code is `1` if any **high** finding exists.

## Example output (excerpt, from the sample data)

```text
Flow records: 479 | DNS queries: 720 | findings: 6 | beacons suppressed by allow-list: 2

[1] HIGH  Regular check-ins to an external host
    10.0.3.41 connected to 203.0.113.99:443 45 times, about every 60 s (98% of gaps within 25% of the median).

[2] HIGH  Unusually large outbound transfer
    10.0.2.20 sent 2.4 GB to external hosts between 2026-03-14 03:40:00 and 2026-03-14 04:21:00,
    mostly to 203.0.113.150 (2.2 GB); its normal hourly volume is about 52.5 MB (46x).

[3] HIGH  DGA-style lookups (many names that do not exist)
    10.0.3.18 made 420 lookups and 418 returned NXDOMAIN, i.e. the name did not exist (99%; ...)

[4] HIGH  Possible DNS tunneling
    10.0.6.30 sent 60 queries under tunnel-demo.example with long, random-looking, mostly unique names
    (average 42 characters, entropy 4.3; types TXT x60).

[5] MEDIUM  Sweep: one port across many hosts
    192.0.2.50 contacted 40 hosts on port 445 within 60 s (40 denied).

[6] MEDIUM  Port scan: many ports on one host
    198.51.100.7 probed 28 ports on 10.0.0.5 within 60 s (27 denied; open: 443).
```

(Units are binary: 1 GB = 1024 MB.) Each finding in the full report also lists suggested next steps.

## How each detector works

**Port scans.** A 60-second **sliding window** per source. *Vertical*: 15 or more distinct ports on one host. *Horizontal*: 10 or more distinct hosts on one port (high severity if internal and the port is SMB, RDP, SSH, RPC or WinRM, which suggests lateral movement or a worm). It reports how many probes were denied and which ports were open.

**Beaconing.** For each source, destination and port with at least 8 connections to an **external** address, it measures the gaps between connections. If at least **80% of the gaps are within 25% of the median gap**, the traffic is machine-regular. Using the median makes it robust to a missed beat or one outlier. Human browsing is irregular and does not match. NTP (port 123) is allowed by default, and reviewed destinations go in `--allow-dst`.

**Exfiltration.** For each host, the *busiest rolling 60 minutes* of outbound data to external addresses is compared with that host's **median hourly volume**. It alerts at 100 MB and 20 times normal. The sliding window means an upload that straddles an hour boundary is still counted in full, and a host that always sends a lot is judged against *its own* normal.

**DNS.** *DGA-style*: a client with 20 or more lookups where at least 60% return NXDOMAIN. *Tunneling*: at least 30 queries under one parent domain whose names are long (30+ characters), high-entropy (3.5+ bits per character), **mostly unique**, and **free of hyphens** (encoded data such as base32 or hex has none; ordinary hostnames usually do).

All thresholds are parameters at the top of each function.

## Decoys that must not alert

The sample data includes traffic that looks suspicious but is not, to show how the tool avoids false positives:

| Decoy | Why it must not alert |
|---|---|
| A monitoring agent calling `198.18.0.10` every 15 minutes | Regular, but reviewed and on the allow-list (suppressed and counted) |
| NTP every 64 seconds | Port 123 is allowed by default |
| Human browsing to one site at irregular intervals | Gaps are not regular, so it is not a beacon |
| A file server uploading about 50 MB every hour | Large, but normal for that host |
| Long, repeating, hyphenated hostnames | Not unique, and they contain hyphens, so not tunneling |

If you remove the allow-lists, the monitoring agent and NTP **do** alert (a test checks this), which is the point: regularity alone proves nothing.

## Project layout

```text
netanom.py                  detectors, report, command-line interface
data/flows.csv, dns.csv     synthetic logs
data/allow_dst.txt          reviewed destinations
tools/generate_samples.py   builds the sample data (fixed seed)
tests/test_netanom.py       32 unit tests
```

## Tests

```bash
python3 -m unittest discover -s tests
```

They cover each detector with positive cases **and cases that must not alert** (slow probing, irregular traffic, a normally-busy host, repeating hostnames, hyphenated names), the sliding window, allow-lists, malformed rows, and the full sample story.

## What I learned while building it

- A **fixed hourly bucket** under-counted an upload that crossed the hour boundary, so I switched to a sliding window.
- **Entropy alone** flags long, ordinary hostnames, because long English-like names also have high entropy. Adding "mostly unique" and "no hyphens" fixed the false positive.
- Regularity is not malice: monitoring agents and NTP beacon too, so allow-lists and a median-based test matter.

## Limitations (honest list)

- Thresholds are fixed defaults tuned on **synthetic** data, not on a real network. Expect to tune them.
- **False positives remain possible**: for example, antivirus or CDN lookups with long hashed names look like tunneling (use `--allow-domain`), and some software beacons legitimately.
- **False negatives too**: an attacker who randomises beacon timing widely, sends slowly, or splits a transfer across many days will stay under these rules.
- Beaconing and exfiltration look at **external IPv4** destinations only. There is no IPv6 and no application-layer inspection, and traffic inside TLS is judged only by size and timing.
- It reads simple CSV exports, not raw NetFlow, Zeek or PCAP.

## Ideas for next steps

- Read Zeek `conn.log` and `dns.log` directly.
- Add jitter-aware beacon scoring with size patterns and long-term tracking.
- Enrich destinations (GeoIP, reputation) and combine with the IOC correlation project.
- Add a simple baseline learned over several days.

## License

MIT, see [LICENSE](LICENSE).
