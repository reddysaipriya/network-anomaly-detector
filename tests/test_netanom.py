import contextlib
import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netanom as n  # noqa: E402

DATA = os.path.join(os.path.dirname(__file__), "..", "data")
T0 = datetime(2026, 3, 14, 10, 0, 0)
MB = n.MB


def fl(secs, src="10.0.0.5", dst="203.0.113.9", port=443, bout=100, action="allowed"):
    return n.Flow(T0 + timedelta(seconds=secs), src, dst, port, "tcp", bout, 0, action)


def dq(secs, client, name, rcode="NOERROR", qtype="A"):
    return n.Dns(T0 + timedelta(seconds=secs), client, name, qtype, rcode)


class HelperTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(n.entropy(""), 0.0)
        self.assertEqual(n.entropy("aaaa"), 0.0)
        self.assertAlmostEqual(n.entropy("abcd"), 2.0)
        self.assertGreater(n.entropy("q8x2kz9w4m1p7r3t5v6y0a"), n.entropy("mailserver"))

    def test_is_internal(self):
        self.assertTrue(n.is_internal("10.1.2.3"))
        self.assertFalse(n.is_internal("203.0.113.9"))
        self.assertFalse(n.is_internal("garbage"))

    def test_human(self):
        self.assertEqual(n.human(500), "500 B")
        self.assertEqual(n.human(5 * MB), "5.0 MB")

    def test_loaders_skip_bad_rows(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("time,src_ip,dst_ip,dst_port,proto,bytes_out,bytes_in,action\n"
                     "2026-03-14T10:00:00,10.0.0.1,1.2.3.4,443,tcp,10,20,allowed\n"
                     "bad-time,10.0.0.1,1.2.3.4,443,tcp,10,20,allowed\n"
                     "2026-03-14T10:00:01,10.0.0.1,1.2.3.4,notaport,tcp,10,20,allowed\n")
        try:
            self.assertEqual(len(n.load_flows(fh.name)), 1)
        finally:
            os.unlink(fh.name)


class ScanTests(unittest.TestCase):
    def test_vertical_scan(self):
        flows = [fl(i, src="198.51.100.7", dst="10.0.0.5", port=1000 + i, action="denied") for i in range(20)]
        f = n.detect_scans(flows)
        self.assertEqual([x.rule for x in f], ["port_scan_vertical"])
        self.assertEqual(f[0].evidence["ports"], 20)

    def test_horizontal_sweep_internal_smb_is_high(self):
        flows = [fl(i, src="10.0.0.9", dst="10.0.1.%d" % i, port=445, action="denied") for i in range(12)]
        f = n.detect_scans(flows)
        self.assertEqual((f[0].rule, f[0].severity), ("port_scan_horizontal", "high"))

    def test_slow_probing_is_not_a_scan(self):
        flows = [fl(i * 120, port=1000 + i, dst="10.0.0.5") for i in range(20)]       # 1 port per 2 min
        self.assertEqual(n.detect_scans(flows), [])

    def test_normal_browsing_is_not_a_scan(self):
        flows = [fl(i, src="10.0.0.5", dst="93.184.216.34", port=443) for i in range(100)]
        self.assertEqual(n.detect_scans(flows), [])

    def test_window_slides_instead_of_resetting(self):
        # 12 ports, 5 s apart, straddling the minute mark (30 s .. 85 s): a fixed one-minute bucket would see only 6 + 6
        flows = [fl(30 + i * 5, dst="10.0.0.5", port=2000 + i) for i in range(12)]
        self.assertTrue(n.detect_scans(flows, window_s=60, port_thr=12))
        self.assertFalse(n.detect_scans(flows, window_s=30, port_thr=12))      # but not if the window is too short


class BeaconTests(unittest.TestCase):
    def beacons(self, gaps, **kw):
        t, flows = 0, []
        for g in gaps:
            t += g
            flows.append(fl(t))
        return n.detect_beacons(flows, **kw)

    def test_regular_beacon_found_even_with_a_missed_beat(self):
        gaps = [60, 59, 61, 60, 120, 60, 58, 62, 60, 60, 61, 59]
        f, sup = self.beacons(gaps)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].evidence["median_interval_s"], 60.0)

    def test_irregular_traffic_is_not_a_beacon(self):
        f, _ = self.beacons([7, 190, 45, 600, 12, 330, 95, 1500, 22, 410])
        self.assertEqual(f, [])

    def test_too_few_connections(self):
        f, _ = self.beacons([60] * 5)
        self.assertEqual(f, [])

    def test_allow_port_and_allow_dst_suppress_and_are_counted(self):
        t, flows = 0, []
        for _ in range(12):
            t += 64
            flows.append(fl(t, port=123))
        f, sup = n.detect_beacons(flows)
        self.assertEqual((f, sup), ([], 1))
        flows = [fl(60 * i, dst="198.18.0.10") for i in range(1, 13)]
        f, sup = n.detect_beacons(flows, allow_dst=[__import__("ipaddress").ip_network("198.18.0.10/32")])
        self.assertEqual((f, sup), ([], 1))

    def test_internal_destinations_are_ignored(self):
        flows = [fl(60 * i, dst="10.0.0.99") for i in range(1, 15)]
        self.assertEqual(n.detect_beacons(flows)[0], [])


class ExfilTests(unittest.TestCase):
    def baseline(self):
        return [fl(h * 3600 + 600, src="10.0.2.20", dst="93.184.216.50", bout=50 * MB) for h in range(10)]

    def test_spike_detected_even_across_an_hour_boundary(self):
        spike = [fl(3 * 3600 + 3000 + i * 200, src="10.0.2.20", dst="203.0.113.150", bout=200 * MB) for i in range(6)]   # crosses 4:00
        f = n.detect_exfil(self.baseline() + spike)
        self.assertEqual(len(f), 1)
        self.assertGreaterEqual(f[0].evidence["bytes"], 1000 * MB)
        self.assertEqual(f[0].evidence["top_destination"], "203.0.113.150")
        self.assertEqual(f[0].severity, "high")

    def test_normal_volume_is_not_flagged(self):
        self.assertEqual(n.detect_exfil(self.baseline()), [])

    def test_big_but_normal_for_that_host(self):
        # a backup host that always sends ~500 MB per hour must not alert at 520 MB
        flows = [fl(h * 3600 + 60, src="10.0.2.30", dst="93.184.216.50", bout=500 * MB) for h in range(10)]
        flows.append(fl(5 * 3600 + 200, src="10.0.2.30", dst="93.184.216.50", bout=20 * MB))
        self.assertEqual(n.detect_exfil(flows), [])

    def test_internal_destinations_do_not_count(self):
        self.assertEqual(n.detect_exfil([fl(i, dst="10.0.0.9", bout=500 * MB) for i in range(5)]), [])

    def test_no_baseline_uses_absolute_threshold(self):
        f = n.detect_exfil([fl(0, bout=300 * MB)])
        self.assertEqual(len(f), 1)
        self.assertIsNone(f[0].evidence["baseline_hourly_bytes"])


class DnsTests(unittest.TestCase):
    def test_dga_like_lookups(self):
        rows = [dq(i, "10.0.3.18", "q%dxk%dzp%dw.example" % (i, i * 7, i * 3), "NXDOMAIN") for i in range(30)]
        f = n.detect_dns(rows)
        self.assertEqual([x.rule for x in f], ["dns_dga"])

    def test_normal_dns_with_few_failures_is_fine(self):
        rows = [dq(i, "10.0.0.5", "news.example.com") for i in range(40)] + [dq(99, "10.0.0.5", "typo.example", "NXDOMAIN")]
        self.assertEqual(n.detect_dns(rows), [])

    def test_small_clients_are_not_judged(self):
        self.assertEqual(n.detect_dns([dq(i, "10.0.0.5", "x%d.example" % i, "NXDOMAIN") for i in range(5)]), [])

    def test_tunneling(self):
        rows = [dq(i, "10.0.6.30", "%s.t.tunnel-demo.example" % ("q8x2kz9w4m1p7r3t5v6y0a" + "bcdfghjkmnpqrstv"[i % 16] * 3 + str(i) * 2), qtype="TXT") for i in range(40)]
        f = n.detect_dns(rows)
        self.assertEqual([x.rule for x in f], ["dns_tunneling"])
        self.assertEqual(f[0].evidence["parent_domain"], "tunnel-demo.example")

    def test_long_but_ordinary_names_are_not_tunneling(self):
        # long, English-like hostnames that REPEAT: busy mail/CDN names, not a tunnel
        rows = [dq(i, "10.0.0.5", "mail-server-eu-west-region-%d.corp.example.com" % (i % 3)) for i in range(40)]
        self.assertEqual(n.detect_dns(rows), [])

    def test_hex_encoded_payload_names_are_tunneling(self):
        import random
        r = random.Random(1)
        rows = [dq(i, "10.0.6.30", "".join(r.choice("0123456789abcdef") for _ in range(46)) + ".t.tunnel-demo.example", qtype="TXT") for i in range(40)]
        self.assertEqual([x.rule for x in n.detect_dns(rows)], ["dns_tunneling"])

    def test_allow_domain_suppresses_expected_long_names(self):
        import random
        r = random.Random(2)
        rows = [dq(i, "10.0.0.5", "".join(r.choice("0123456789abcdef") for _ in range(40)) + ".avcloud.example") for i in range(40)]
        self.assertEqual([x.rule for x in n.detect_dns(rows)], ["dns_tunneling"])            # looks like a tunnel...
        self.assertEqual(n.detect_dns(rows, allow_domains={"avcloud.example"}), [])           # ...until you vouch for the domain

    def test_unique_but_low_entropy_names_are_not_tunneling(self):
        rows = [dq(i, "10.0.0.5", "web-server-number-%04d-in-the-datacenter.example.com" % i) for i in range(40)]
        self.assertEqual(n.detect_dns(rows), [])


class SampleDataTests(unittest.TestCase):
    def setUp(self):
        self.flows = n.load_flows(os.path.join(DATA, "flows.csv"))
        self.dns = n.load_dns(os.path.join(DATA, "dns.csv"))
        self.nets = n.load_allow_dst(os.path.join(DATA, "allow_dst.txt"))

    def test_story(self):
        findings, suppressed = n.run_all(self.flows, self.dns, self.nets, {123})
        got = sorted((f.rule, f.subject) for f in findings)
        self.assertEqual(got, sorted([
            ("beaconing", "10.0.3.41"), ("data_exfiltration", "10.0.2.20"), ("dns_dga", "10.0.3.18"),
            ("dns_tunneling", "10.0.6.30"), ("port_scan_horizontal", "192.0.2.50"), ("port_scan_vertical", "198.51.100.7")]))
        self.assertEqual(suppressed, 2)                     # monitoring agent + NTP

    def test_decoys_alert_when_not_allow_listed(self):
        findings, suppressed = n.run_all(self.flows, self.dns, [], set())
        subjects = {f.subject for f in findings if f.rule == "beaconing"}
        self.assertTrue({"10.0.1.5", "10.0.0.9"} <= subjects)       # the decoys really are beacon-shaped
        self.assertEqual(suppressed, 0)

    def test_human_browsing_is_never_a_beacon(self):
        findings, _ = n.run_all(self.flows, self.dns, [], set())
        self.assertNotIn("10.0.0.34", {f.subject for f in findings if f.rule == "beaconing"})

    def test_cli(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = n.main(["--flows", os.path.join(DATA, "flows.csv"), "--dns", os.path.join(DATA, "dns.csv"),
                           "--allow-dst", os.path.join(DATA, "allow_dst.txt")])
        self.assertEqual(code, 1)
        self.assertIn("NETWORK ANOMALY REPORT", buf.getvalue())

    def test_cli_needs_input(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            n.main([])


if __name__ == "__main__":
    unittest.main()
