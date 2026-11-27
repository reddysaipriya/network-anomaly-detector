#!/usr/bin/env python3
"""Generate SYNTHETIC flow and DNS logs. Nothing here is real.

IPs are private or from documentation ranges (RFC 5737) / the benchmarking range
198.18.0.0/15; domains use the reserved ".example" TLD. Deterministic (fixed seed).

The data hides these stories among normal traffic (date 2026-03-14):
  * 198.51.100.7   vertical port scan of web-01 (28 ports in 3 s)
  * 192.0.2.50     sweep of 40 hosts on port 445
  * 10.0.3.41      beaconing to 203.0.113.99:443 every ~60 s (with one missed beat)
  * 10.0.2.20      2.3 GB sent to 203.0.113.150 at night (normal: ~50 MB per hour)
  * 10.0.3.18      DGA-style DNS lookups (96% NXDOMAIN)
  * 10.0.6.30      DNS tunneling to t.tunnel-demo.example
  * decoys that must NOT alert: a monitoring agent (allow-listed), NTP, and irregular human browsing
"""
import base64
import csv
import os
import random
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "data")
os.makedirs(OUT, exist_ok=True)
rng = random.Random(23)
D = datetime(2026, 3, 14)
MB = 1024 * 1024
flows, dns = [], []


def flow(t, src, dst, port, bout, bin_, action="allowed", proto="tcp"):
    flows.append([t.isoformat(), src, dst, port, proto, int(bout), int(bin_), action])


def at(h, m=0, s=0):
    return D + timedelta(hours=h, minutes=m, seconds=s)


# ---- normal traffic ----------------------------------------------------------
users = ["10.0.0.34", "10.0.0.40", "10.0.0.41", "10.0.1.10", "10.0.6.22", "10.0.3.18"]
for _ in range(260):
    flow(at(rng.randint(8, 17), rng.randint(0, 59), rng.randint(0, 59)), rng.choice(users), rng.choice(["93.184.216.34", "93.184.216.35", "93.184.216.36"]),
         rng.choice([80, 443, 443, 443]), rng.randint(300, 6000), rng.randint(2000, 90000))
# irregular human browsing to ONE destination (must not look like a beacon)
t = at(9, 0)
for _ in range(30):
    t += timedelta(seconds=rng.choice([7, 190, 45, 600, 12, 330, 95, 1500, 22, 410]))
    flow(t, "10.0.0.34", "93.184.216.34", 443, rng.randint(500, 4000), rng.randint(5000, 80000))
# file server: normal hourly upload to its backup provider
for h in range(24):
    flow(at(h, rng.randint(5, 50)), "10.0.2.20", "93.184.216.50", 443, rng.randint(40, 60) * MB, 20000)
# decoy 1: monitoring agent, regular every 900 s, destination is on the allow-list
for k in range(12):
    flow(at(8, 0) + timedelta(seconds=900 * k), "10.0.1.5", "198.18.0.10", 443, 1500, 800)
# decoy 2: NTP every 64 s (port 123 is allowed by default)
for k in range(30):
    flow(at(10, 0) + timedelta(seconds=64 * k), "10.0.0.9", "198.18.0.123", 123, 76, 76, proto="udp")

# ---- the stories --------------------------------------------------------------
ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
t = at(2, 10, 1)
for p in ports:
    flow(t, "198.51.100.7", "10.0.0.5", p, 0 if p != 443 else 600, 0 if p != 443 else 4000, "allowed" if p == 443 else "denied")
    t += timedelta(milliseconds=rng.randint(80, 120))
t = at(2, 40, 0)
for h in range(10, 50):
    flow(t, "192.0.2.50", "10.0.0.%d" % h, 445, 0, 0, "denied")
    t += timedelta(seconds=1)
t = at(11, 42, 19)
for k in range(45):
    gap = 120 if k == 20 else rng.randint(57, 63)         # one missed beat
    t += timedelta(seconds=gap)
    flow(t, "10.0.3.41", "203.0.113.99", 443, rng.randint(380, 460), rng.randint(1100, 1300))
t = at(3, 40, 0)
for k in range(10):
    flow(t, "10.0.2.20", "203.0.113.150", 443, 230 * MB, 5000)
    t += timedelta(seconds=rng.randint(90, 400))        # uneven gaps: a chunked upload, not a beacon

flows.sort(key=lambda r: r[0])
with open(os.path.join(OUT, "flows.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["time", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in", "action"])
    w.writerows(flows)

with open(os.path.join(OUT, "allow_dst.txt"), "w") as fh:
    fh.write("# Destinations allowed to check in regularly (reviewed and approved)\n198.18.0.10   # monitoring SaaS agent, change ticket CHG-1180\n")

# ---- DNS ------------------------------------------------------------------------
def q(t, client, name, rcode="NOERROR", qtype="A"):
    dns.append([t.isoformat(), client, name, qtype, rcode])


pool = ["news.example.com", "mail.example.com", "docs.example.com", "update.example.com", "cdn.example.net", "api.example.com", "login.example.com", "static.example.org"]
for _ in range(240):
    q(at(rng.randint(8, 17), rng.randint(0, 59), rng.randint(0, 59)), rng.choice(users[:5]), rng.choice(pool))
letters = "abcdefghijklmnopqrstuvwxyz0123456789"
t = at(13, 25, 0)
for k in range(420):
    name = "".join(rng.choice(letters) for _ in range(rng.randint(10, 14))) + ".example"
    q(t, "10.0.3.18", name, "NOERROR" if k in (137, 301) else "NXDOMAIN")
    t += timedelta(milliseconds=rng.randint(900, 1600))
t = at(15, 0, 0)
for k in range(60):
    label = base64.b32encode(bytes(rng.randrange(256) for _ in range(25))).decode().lower().rstrip("=")[:40]
    q(t, "10.0.6.30", "%s.t.tunnel-demo.example" % label, "NOERROR", "TXT")
    t += timedelta(seconds=rng.randint(2, 6))
dns.sort(key=lambda r: r[0])
with open(os.path.join(OUT, "dns.csv"), "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["time", "client", "query", "qtype", "rcode"])
    w.writerows(dns)
print("Sample data written to", os.path.abspath(OUT), "(%d flows, %d DNS queries)" % (len(flows), len(dns)))
