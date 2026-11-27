#!/usr/bin/env python3
"""Network Anomaly Detector

Reads firewall/flow logs and DNS logs (CSV) and looks for four behaviors a SOC
analyst hunts for in network data:

  * port scans         one source probing many ports (vertical) or many hosts (horizontal)
  * beaconing          regular, machine-like check-ins to one external destination
  * data exfiltration  an hour with far more outbound data than that host normally sends
  * DNS abuse          DGA-style lookups (lots of NXDOMAIN) and DNS tunneling (long, random names)

Rule-based and statistical, standard library only, offline. Learning project:
use it on synthetic or sample data.
"""
import argparse
import csv
import ipaddress
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Set, Tuple

__version__ = "1.0.0"

SEV = {"high": 0, "medium": 1, "low": 2}
MB = 1024 * 1024


@dataclass
class Flow:
    time: datetime
    src: str
    dst: str
    dport: int
    proto: str
    bytes_out: int
    bytes_in: int
    action: str


@dataclass
class Dns:
    time: datetime
    client: str
    query: str
    qtype: str
    rcode: str


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    subject: str
    detail: str
    mitre: str
    evidence: Dict = field(default_factory=dict)
    next_steps: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def is_internal(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _INTERNAL)


def entropy(s: str) -> float:
    """Shannon entropy in bits per character. Random-looking strings score high."""
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0
    return "%.1f TB" % n


def ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


def load_flows(path: str) -> List[Flow]:
    out = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            try:
                out.append(Flow(datetime.fromisoformat(r["time"].strip()), r["src_ip"].strip(), r["dst_ip"].strip(),
                                int(r["dst_port"]), (r.get("proto") or "tcp").strip().lower(),
                                int(float(r.get("bytes_out") or 0)), int(float(r.get("bytes_in") or 0)),
                                (r.get("action") or "allowed").strip().lower()))
            except (KeyError, ValueError):
                continue                      # skip malformed rows
    out.sort(key=lambda f: f.time)
    return out


def load_dns(path: str) -> List[Dns]:
    out = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            try:
                out.append(Dns(datetime.fromisoformat(r["time"].strip()), r["client"].strip(), r["query"].strip().lower().rstrip("."),
                               (r.get("qtype") or "A").strip().upper(), (r.get("rcode") or "NOERROR").strip().upper()))
            except (KeyError, ValueError):
                continue
    out.sort(key=lambda d: d.time)
    return out


def load_allow_dst(path: Optional[str]) -> List:
    if not path:
        return []
    nets = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            v = line.split("#")[0].strip()
            if v:
                nets.append(ipaddress.ip_network(v, strict=False))
    return nets


def allowed_dst(ip: str, nets: List) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


# --------------------------------------------------------------------------
# detector 1: port scans (sliding window)
# --------------------------------------------------------------------------

def _dec(counter: Counter, key):
    counter[key] -= 1
    if counter[key] == 0:
        del counter[key]


def detect_scans(flows: List[Flow], window_s: int = 60, port_thr: int = 15, host_thr: int = 10) -> List[Finding]:
    by_src = defaultdict(list)
    for f in flows:
        by_src[f.src].append(f)
    window = timedelta(seconds=window_s)
    out = []
    for src, items in by_src.items():
        vert: Dict[str, Counter] = defaultdict(Counter)      # dst  -> ports hit
        horiz: Dict[int, Counter] = defaultdict(Counter)     # port -> hosts hit
        i = 0
        bv = bh = None
        for j, f in enumerate(items):
            vert[f.dst][f.dport] += 1
            horiz[f.dport][f.dst] += 1
            while f.time - items[i].time > window:
                o = items[i]
                _dec(vert[o.dst], o.dport)
                _dec(horiz[o.dport], o.dst)
                i += 1
            nv, nh = len(vert[f.dst]), len(horiz[f.dport])
            if nv >= port_thr and (bv is None or nv > bv[0]):
                bv = (nv, f.dst, i, j)
            if nh >= host_thr and (bh is None or nh > bh[0]):
                bh = (nh, f.dport, i, j)
        if bv:
            n, dst, a, b = bv
            seg = [x for x in items[a:b + 1] if x.dst == dst]
            denied = sum(1 for x in seg if x.action in ("denied", "blocked", "dropped"))
            opened = sorted({x.dport for x in seg if x.action == "allowed"})
            out.append(Finding("port_scan_vertical", "medium", "Port scan: many ports on one host", src,
                               "%s probed %d ports on %s within %d s (%d denied%s)." % (
                                   src, n, dst, window_s, denied, "; open: " + ",".join(map(str, opened)) if opened else ""),
                               "T1046 Network Service Discovery",
                               {"target": dst, "ports": n, "first": ts(seg[0].time), "last": ts(seg[-1].time), "open_ports": opened,
                                "external_source": not is_internal(src)},
                               ["Check whether the source is an authorised scanner (change ticket, vulnerability-management host).",
                                "If external: block or rate-limit and watch for follow-up attacks on any open port.",
                                "If internal: treat the host as possibly compromised and investigate it."]))
        if bh:
            n, port, a, b = bh
            seg = [x for x in items[a:b + 1] if x.dport == port]
            denied = sum(1 for x in seg if x.action in ("denied", "blocked", "dropped"))
            sev = "high" if (is_internal(src) and port in (445, 3389, 22, 135, 5985)) else "medium"
            out.append(Finding("port_scan_horizontal", sev, "Sweep: one port across many hosts", src,
                               "%s contacted %d hosts on port %d within %d s (%d denied)." % (src, n, port, window_s, denied),
                               "T1046 Network Service Discovery",
                               {"port": port, "hosts": n, "first": ts(seg[0].time), "last": ts(seg[-1].time), "internal_source": is_internal(src)},
                               ["A sweep for one service (SMB, RDP, SSH) often precedes lateral movement or a worm.",
                                "If the source is internal, isolate it and check which hosts answered.",
                                "Block the port between segments where it is not needed."]))
    return out


# --------------------------------------------------------------------------
# detector 2: beaconing
# --------------------------------------------------------------------------

def detect_beacons(flows: List[Flow], min_conns: int = 8, tolerance: float = 0.25, min_regular: float = 0.8,
                   min_interval: float = 5, max_interval: float = 7200, allow_ports: Optional[Set[int]] = None,
                   allow_dst: Optional[List] = None) -> Tuple[List[Finding], int]:
    """Regular check-ins to an external destination.

    For each (source, destination, port) the gaps between connections are measured.
    If at least `min_regular` of the gaps are within `tolerance` of the median gap,
    the traffic is machine-regular. Returns (findings, number suppressed by allow-lists).
    """
    allow_ports = allow_ports if allow_ports is not None else {123}
    allow_dst = allow_dst or []
    groups = defaultdict(list)
    for f in flows:
        if not is_internal(f.dst):
            groups[(f.src, f.dst, f.dport)].append(f)
    out, suppressed = [], 0
    for (src, dst, port), items in groups.items():
        if len(items) < min_conns:
            continue
        times = [x.time for x in items]
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        med = statistics.median(gaps)
        if not (min_interval <= med <= max_interval):
            continue
        regular = sum(1 for g in gaps if abs(g - med) <= tolerance * med) / len(gaps)
        if regular < min_regular:
            continue
        if port in allow_ports or allowed_dst(dst, allow_dst):
            suppressed += 1
            continue
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 0.0
        sev = "high" if regular >= 0.9 and len(items) >= 20 else "medium"
        out.append(Finding("beaconing", sev, "Regular check-ins to an external host", src,
                           "%s connected to %s:%d %d times, about every %s (%d%% of gaps within %d%% of the median)." % (
                               src, dst, port, len(items), _fmt_interval(med), round(regular * 100), round(tolerance * 100)),
                           "T1071 Application Layer Protocol (command and control)",
                           {"destination": dst, "port": port, "connections": len(items), "median_interval_s": round(med, 1),
                            "regular_fraction": round(regular, 2), "coefficient_of_variation": round(cv, 3),
                            "avg_bytes_out": int(statistics.mean(x.bytes_out for x in items)),
                            "first": ts(times[0]), "last": ts(times[-1])},
                           ["Identify the process on the host that owns these connections (EDR / Sysmon event 3).",
                            "Check the destination's reputation, age and who else talks to it.",
                            "Legitimate software also beacons (monitoring, updates): allow-list it once verified, and keep the evidence."]))
    out.sort(key=lambda f: (SEV[f.severity], -f.evidence["connections"]))
    return out, suppressed


def _fmt_interval(s: float) -> str:
    return "%d s" % s if s < 120 else "%.1f min" % (s / 60)


# ----------------------------------------------------------------------------
# detector 3: data exfiltration (busiest 60 minutes versus the host's own baseline)
# --------------------------------------------------------------------------

def detect_exfil(flows: List[Flow], min_bytes: int = 100 * MB, factor: float = 20.0, min_hours: int = 6,
                 window_min: int = 60) -> List[Finding]:
    """Flag a host whose busiest rolling hour of outbound data is far above its normal hour.

    Baseline = the median of that host's hourly outbound totals (needs `min_hours` hours of data;
    otherwise only the absolute `min_bytes` threshold applies). A sliding window is used so an
    upload that straddles an hour boundary is still counted in full.
    """
    by_src: Dict[str, List[Flow]] = defaultdict(list)
    hourly: Dict[str, Dict[datetime, int]] = defaultdict(lambda: defaultdict(int))
    senders: Dict[str, Set[str]] = defaultdict(set)
    for f in flows:
        if is_internal(f.dst):
            continue
        by_src[f.src].append(f)
        hourly[f.src][f.time.replace(minute=0, second=0, microsecond=0)] += f.bytes_out
        senders[f.dst].add(f.src)
    window = timedelta(minutes=window_min)
    out = []
    for src, items in by_src.items():
        vals = list(hourly[src].values())
        baseline = statistics.median(vals) if len(vals) >= min_hours else None
        i, total, best = 0, 0, (0, 0, 0)
        for j, f in enumerate(items):
            total += f.bytes_out
            while f.time - items[i].time > window:
                total -= items[i].bytes_out
                i += 1
            if total > best[0]:
                best = (total, i, j)
        total, i, j = best
        if total < min_bytes or (baseline is not None and total < factor * max(baseline, 1)):
            continue
        seg = items[i:j + 1]
        dsts: Counter = Counter()
        for f in seg:
            dsts[f.dst] += f.bytes_out
        top, top_bytes = dsts.most_common(1)[0]
        ratio = total / baseline if baseline else None
        sev = "high" if total >= 1024 * MB or (ratio and ratio >= 50) else "medium"
        out.append(Finding("data_exfiltration", sev, "Unusually large outbound transfer", src,
                           "%s sent %s to external hosts between %s and %s, mostly to %s (%s)%s." % (
                               src, human(total), ts(seg[0].time), ts(seg[-1].time), top, human(top_bytes),
                               "; its normal hourly volume is about %s (%.0fx)" % (human(baseline), ratio) if baseline else ""),
                           "T1048 Exfiltration Over Alternative Protocol",
                           {"top_destination": top, "bytes": total, "baseline_hourly_bytes": int(baseline) if baseline else None,
                            "first": ts(seg[0].time), "last": ts(seg[-1].time), "other_hosts_contacting_destination": len(senders[top]) - 1},
                           ["Find the process and the data involved (archives created just before, file access logs).",
                            "Check whether the destination is a known business service or first-seen.",
                            "If unexplained: block the destination, preserve evidence and escalate as possible data theft."]))
    return out


# --------------------------------------------------------------------------
# detector 4: DNS abuse
# --------------------------------------------------------------------------

def _parent(q: str) -> str:
    p = q.split(".")
    return ".".join(p[-2:]) if len(p) >= 2 else q


def detect_dns(rows: List[Dns], nx_ratio: float = 0.6, nx_min: int = 20, tunnel_min: int = 30,
               tunnel_len: int = 30, tunnel_entropy: float = 3.5, tunnel_unique: float = 0.8,
               allow_domains: Optional[Set[str]] = None) -> List[Finding]:
    allow_domains = allow_domains or set()
    if allow_domains:
        rows = [r for r in rows if not any(".".join(r.query.split(".")[i:]) in allow_domains for i in range(len(r.query.split(".")) - 1))]
    by_client = defaultdict(list)
    for r in rows:
        by_client[r.client].append(r)
    out = []
    for client, qs in by_client.items():
        nx = [q for q in qs if q.rcode == "NXDOMAIN"]
        if len(qs) >= nx_min and len(nx) / len(qs) >= nx_ratio:
            labels = [q.query.split(".")[0] for q in nx]
            out.append(Finding("dns_dga", "medium" if len(qs) < 100 else "high", "DGA-style lookups (many names that do not exist)", client,
                               "%s made %d lookups and %d returned NXDOMAIN, i.e. the name did not exist (%d%%; e.g. %s)." % (
                                   client, len(qs), len(nx), int(100 * len(nx) / len(qs)), ", ".join(sorted({q.query for q in nx})[:3])),
                               "T1568.002 Dynamic Resolution: Domain Generation Algorithms",
                               {"queries": len(qs), "nxdomain": len(nx), "avg_label_entropy": round(statistics.mean(entropy(l) for l in labels), 2),
                                "resolved_random_looking_names": sorted({q.query for q in qs if q.rcode == "NOERROR"
                                                                         and len(q.query.split(".")[0]) >= 8 and entropy(q.query.split(".")[0]) >= 3.0})[:5]},
                               ["Malware often tries many generated names until one resolves. Look at which names did resolve.",
                                "Isolate the host if no software explains the lookups, and scan it.",
                                "Block the resolved domains and their IPs."]))
        groups = defaultdict(list)
        for q in qs:
            groups[_parent(q.query)].append(q)
        for parent, items in groups.items():
            subs = [q.query[: -(len(parent) + 1)] for q in items if q.query != parent]
            if len(subs) < tunnel_min:
                continue
            avg_len = statistics.mean(len(s) for s in subs)
            avg_ent = statistics.mean(entropy(max(s.split("."), key=len)) for s in subs)
            unique = len(set(subs)) / len(subs)          # tunneling carries different data in every query
            hyphenated = sum(1 for x in subs if "-" in x) / len(subs)    # base32/hex payloads have no hyphens; real host names do
            if avg_len >= tunnel_len and avg_ent >= tunnel_entropy and unique >= tunnel_unique and hyphenated < 0.5:
                types = Counter(q.qtype for q in items).most_common(2)
                out.append(Finding("dns_tunneling", "high", "Possible DNS tunneling", client,
                                   "%s sent %d queries under %s with long, random-looking, mostly unique names (average %d characters, entropy %.1f; types %s)." % (
                                       client, len(subs), parent, round(avg_len), avg_ent, ", ".join("%s x%d" % t for t in types)),
                                   "T1071.004 Application Layer Protocol: DNS",
                                   {"parent_domain": parent, "queries": len(subs), "avg_subdomain_length": round(avg_len, 1),
                                    "avg_entropy": round(avg_ent, 2), "unique_fraction": round(unique, 2)},
                                   ["Data can be hidden inside DNS names. Check which process on the host sends them.",
                                    "Block the parent domain at the resolver and force all DNS through your own resolver.",
                                    "Look at the volume sent and whether the host holds sensitive data."]))
    return out


# --------------------------------------------------------------------------
# run + report
# --------------------------------------------------------------------------

def run_all(flows: List[Flow], dns: List[Dns], allow_nets: List, allow_ports: Set[int],
            allow_domains: Optional[Set[str]] = None) -> Tuple[List[Finding], int]:
    findings = detect_scans(flows)
    beacons, suppressed = detect_beacons(flows, allow_ports=allow_ports, allow_dst=allow_nets)
    findings += beacons
    findings += detect_exfil(flows)
    findings += detect_dns(dns, allow_domains=allow_domains)
    findings.sort(key=lambda f: (SEV[f.severity], f.rule, f.subject))
    return findings, suppressed


def render(findings: List[Finding], n_flows: int, n_dns: int, suppressed: int) -> str:
    L = ["NETWORK ANOMALY REPORT", "=" * 64,
         "Flow records: %d | DNS queries: %d | findings: %d | beacons suppressed by allow-list: %d" % (n_flows, n_dns, len(findings), suppressed), ""]
    if not findings:
        L.append("No anomalies found above the thresholds.")
    for i, f in enumerate(findings, 1):
        L += ["[%d] %s  %s" % (i, f.severity.upper(), f.title), "    source: %s" % f.subject, "    %s" % f.detail,
              "    ATT&CK: %s" % f.mitre, "    Next steps:"] + ["      - " + s for s in f.next_steps] + [""]
    L.append("These are statistical leads. Confirm with endpoint data before acting.")
    return "\n".join(L) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Find scans, beaconing, exfiltration and DNS abuse in network logs.")
    p.add_argument("--flows", help="flow/firewall CSV: time,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in,action")
    p.add_argument("--dns", help="DNS CSV: time,client,query,qtype,rcode")
    p.add_argument("--allow-dst", help="file of IPs/CIDRs allowed to beacon (monitoring, updates)")
    p.add_argument("--allow-port", type=int, action="append", default=None, help="ports allowed to beacon (default 123)")
    p.add_argument("--allow-domain", action="append", default=[], help="domain whose long/odd names are expected, e.g. an antivirus cloud lookup (repeatable)")
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if not a.flows and not a.dns:
        p.error("give --flows and/or --dns")
    flows = load_flows(a.flows) if a.flows else []
    dns = load_dns(a.dns) if a.dns else []
    ports = set(a.allow_port) if a.allow_port else {123}
    findings, suppressed = run_all(flows, dns, load_allow_dst(a.allow_dst), ports, {d.lower().strip(".") for d in a.allow_domain})
    print(render(findings, len(flows), len(dns), suppressed))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in findings], fh, indent=2)
        print("JSON written to " + a.json)
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
