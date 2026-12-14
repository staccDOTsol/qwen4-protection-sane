"""F9 egress enforcement contract (§1, F9, §14.1): endpoint classification,
onion-only policy decisions, append-only dial trace, Tor-down behavior
(no clearnet fallback), and the no-direct-egress drill. stdlib only."""
import json
import tempfile
import unittest
from pathlib import Path

from egress import (POLICY_MODES, EgressPolicy, EgressTrace, classify_endpoint,
                    is_v3, run_drill, verify_trace)

V3_BODY = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"  # 56 chars
V3 = V3_BODY + ".onion"
V2 = "abcdefghijklmnop" + ".onion"  # 16-char body = legacy v2 shape

class ClassifyTest(unittest.TestCase):
    def test_is_v3_exported_and_strict(self):
        self.assertTrue(is_v3(V3))
        self.assertTrue(is_v3(V3_BODY))
        self.assertFalse(is_v3(V2))
        self.assertFalse(is_v3(V3_BODY[:-1] + ".onion"))
        self.assertFalse(is_v3(V3_BODY.upper() + ".onion"))
        self.assertFalse(is_v3("0" * 56 + ".onion"))

    def test_onion_v3(self):
        self.assertEqual(classify_endpoint(V3), "onion_v3")
        self.assertEqual(classify_endpoint("http://" + V3 + ":80/files/x"), "onion_v3")

    def test_onion_v2_is_its_own_class(self):
        self.assertEqual(classify_endpoint(V2), "onion_v2")

    def test_malformed_onion_is_unknown(self):
        self.assertEqual(classify_endpoint(V3_BODY[:-1] + ".onion"), "unknown")  # 55 chars
        self.assertEqual(classify_endpoint("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuvwx.onion"), "unknown")  # upper

    def test_lan_and_loopback(self):
        for ip in ("192.168.1.5", "10.0.0.8", "172.16.4.1", "169.254.1.1"):
            self.assertEqual(classify_endpoint(ip), "lan", ip)
        self.assertEqual(classify_endpoint("dev1.local"), "lan")  # mDNS agent segment
        self.assertEqual(classify_endpoint("127.0.0.1"), "loopback")
        self.assertEqual(classify_endpoint("::1"), "loopback")
        self.assertEqual(classify_endpoint("[::1]:9000"), "loopback")
        self.assertEqual(classify_endpoint("localhost"), "loopback")

    def test_clearnet(self):
        for ep in ("8.8.8.8", "93.184.216.34", "example.com",
                   "https://tracker.example.com:80/announce"):
            self.assertEqual(classify_endpoint(ep), "clearnet", ep)

    def test_unknown_fail_closed(self):
        for ep in ("", "   ", "not a host", "http://", "[bad"):
            self.assertEqual(classify_endpoint(ep), "unknown", repr(ep))

class PolicyDecisionTest(unittest.TestCase):
    def setUp(self):
        self.strict = EgressPolicy("onion_only")
        self.lan = EgressPolicy("onion_with_lan_discovery")

    def test_modes_match_daemon_contract(self):
        from daemon import EGRESS_POLICIES
        self.assertEqual(tuple(POLICY_MODES), tuple(EGRESS_POLICIES))

    def test_invalid_mode_rejected(self):
        with self.assertRaises(Exception):
            EgressPolicy("clearnet_allowed")

    def test_onion_only_allows_onion_and_loopback(self):
        d = self.strict.decide(V3, purpose="catalog")
        self.assertTrue(d.allowed)
        self.assertIn("tor", d.reason)
        self.assertTrue(self.strict.decide("127.0.0.1", purpose="ipc").allowed)

    def test_onion_only_denies_lan_v2_clearnet_unknown(self):
        d = self.strict.decide("192.168.1.5", purpose="discovery")
        self.assertFalse(d.allowed)
        self.assertIn("lan", d.reason)
        d = self.strict.decide(V2, purpose="catalog")
        self.assertFalse(d.allowed)
        self.assertIn("v3", d.reason)
        d = self.strict.decide("8.8.8.8", purpose="anything")
        self.assertFalse(d.allowed)
        self.assertIn("clearnet", d.reason)
        d = self.strict.decide("garbage", purpose="x")
        self.assertFalse(d.allowed)
        self.assertIn("fail-closed", d.reason)

    def test_lan_mode_allows_lan_with_authenticated_grant_note(self):
        d = self.lan.decide("192.168.1.5", purpose="discovery")
        self.assertTrue(d.allowed)
        self.assertIn("authenticated grant", d.reason)
        # clearnet still dead in lan mode
        self.assertFalse(self.lan.decide("example.com", purpose="x").allowed)

    def test_tor_down_denies_onion_without_clearnet_fallback(self):
        for pol in (self.strict, self.lan):
            d = pol.decide(V3, purpose="catalog", tor_down=True)
            self.assertFalse(d.allowed)
            self.assertIn("tor_down", d.reason)
            self.assertIn("fallback", d.reason)
            # local workspace survives Tor outage
            self.assertTrue(pol.decide("127.0.0.1", purpose="ipc", tor_down=True).allowed)
            if pol is self.lan:
                self.assertTrue(pol.decide("192.168.1.5", purpose="discovery", tor_down=True).allowed)

class TraceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "trace.jsonl"
        self.pol = EgressPolicy("onion_with_lan_discovery")

    def tearDown(self):
        self.tmp.cleanup()

    def test_record_and_verify_clean(self):
        t = EgressTrace(self.path)
        for ep, purp, down in ((V3, "catalog", False), ("127.0.0.1", "ipc", False),
                               ("8.8.8.8", "tracker", False), (V3, "chat", True)):
            d = self.pol.decide(ep, purpose=purp, tor_down=down)
            t.record(d, endpoint=ep, purpose=purp, tor_down=down)
        res = verify_trace(self.path)
        self.assertTrue(res["verified"])
        self.assertEqual(res["dials"], 4)
        self.assertEqual(res["clearnet_allowed"], 0)
        self.assertEqual(res["tor_down_fallback"], 0)
        # append-only JSONL, one line per dial
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(json.loads(lines[0])["kind"], "onion_v3")

    def test_verify_fails_on_injected_clearnet_allow(self):
        t = EgressTrace(self.path)
        d = self.pol.decide(V3, purpose="catalog")
        t.record(d, endpoint=V3, purpose="catalog", tor_down=False)
        # inject a clearnet-allowed line (the leak §14.1 traces must catch)
        leak = {"ts": "x", "endpoint": "8.8.8.8", "kind": "clearnet",
                "purpose": "tracker", "allowed": True, "reason": "oops",
                "mode": "onion_with_lan_discovery", "tor_down": False}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(leak) + "\n")
        res = verify_trace(self.path)
        self.assertFalse(res["verified"])
        self.assertEqual(res["clearnet_allowed"], 1)

    def test_verify_fails_on_tor_down_onion_allow(self):
        t = EgressTrace(self.path)
        leak = {"ts": "x", "endpoint": V3, "kind": "onion_v3",
                "purpose": "catalog", "allowed": True, "reason": "fallback?",
                "mode": "onion_with_lan_discovery", "tor_down": True}
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(leak) + "\n")
        res = verify_trace(self.path)
        self.assertFalse(res["verified"])
        self.assertEqual(res["tor_down_fallback"], 1)

    def test_verify_missing_or_corrupt_is_fail_closed(self):
        self.assertFalse(verify_trace(Path(self.tmp.name) / "nope.jsonl")["verified"])
        self.path.write_text("{not json}\n", encoding="utf-8")
        self.assertFalse(verify_trace(self.path)["verified"])

class DrillTest(unittest.TestCase):
    def test_drill_proves_no_direct_egress(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drill-trace.jsonl"
            res = run_drill(path, mode="onion_with_lan_discovery")
            self.assertTrue(res["verified"], res)
            self.assertEqual(res["clearnet_allowed"], 0)
            self.assertEqual(res["tor_down_fallback"], 0)
            # battery exercised both Tor states and every class
            self.assertGreaterEqual(res["dials"], 8)
            kinds = {line and json.loads(line)["kind"]
                     for line in path.read_text(encoding="utf-8").splitlines()}
            self.assertTrue({"onion_v3", "lan", "loopback", "clearnet", "onion_v2"} <= kinds)

    def test_drill_strict_mode_denies_lan(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drill-strict.jsonl"
            res = run_drill(path, mode="onion_only")
            self.assertTrue(res["verified"], res)
            recs = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
            lan_rec = next(r for r in recs if r["kind"] == "lan")
            self.assertFalse(lan_rec["allowed"])

if __name__ == "__main__":
    unittest.main()
