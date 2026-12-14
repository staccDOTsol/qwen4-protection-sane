"""F3 acceptance tests: stable asset identities, IP as hint only, grant re-check."""
import json
import os
import tempfile
import unittest

from identity import (DiscoveryHint, EnrolledIdentity, Invalid, resolve,
                      recheck_grant, write_gate)


def enrolled():
    return [
        EnrolledIdentity(stable_id="asset-alpha", key="onion3:alpha72example"),
        EnrolledIdentity(stable_id="asset-beta", key="keyfp:bbbb"),
    ]


def hint(ip, key=None, mac=None):
    return DiscoveryHint(ip=ip, key=key, mac=mac)


class ResolveTest(unittest.TestCase):
    def test_evidenced_join_uses_stable_id_not_ip(self):
        out = resolve([hint("192.168.1.50", key="onion3:alpha72example")], enrolled())
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "resolved")
        self.assertEqual(out[0]["stable_id"], "asset-alpha")
        # the IP never becomes an identity: it stays hint metadata
        self.assertEqual(out[0]["hint"]["ip"], "192.168.1.50")
        self.assertNotIn("192.168.1.50", json.dumps(out[0]["stable_id"]))

    def test_blind_hint_is_unresolved_not_invented(self):
        # a plain same-Wi-Fi scan with no authenticated key material:
        # F2 says it is a challenge to acquire, never an invented identity
        out = resolve([hint("192.168.1.77", mac="aa:bb")], enrolled())
        self.assertEqual(out[0]["status"], "unresolved")
        self.assertIsNone(out[0]["stable_id"])

    def test_same_ip_churn_never_merges_identities(self):
        # DHCP churn: one IP, two enrolled keys observed at different times
        out = resolve([hint("192.168.1.9", key="onion3:alpha72example"),
                       hint("192.168.1.9", key="keyfp:bbbb")], enrolled())
        ids = sorted(r["stable_id"] for r in out)
        self.assertEqual(ids, ["asset-alpha", "asset-beta"])

    def test_ambiguous_key_fails_closed(self):
        # two enrolled identities claiming the same key: ambiguity pauses writes
        dup = enrolled() + [EnrolledIdentity(stable_id="asset-gamma", key="keyfp:bbbb")]
        out = resolve([hint("10.0.0.4", key="keyfp:bbbb")], dup)
        self.assertEqual(out[0]["status"], "ambiguous")
        self.assertIsNone(out[0]["stable_id"])
        self.assertEqual(write_gate(out[0], valid_grant(), now=1000)["action"], "paused")

    def test_unresolved_asset_stays_visible(self):
        out = resolve([hint("10.0.0.9"), hint("10.0.0.10", key="keyfp:bbbb")], enrolled())
        self.assertEqual(len(out), 2)  # unresolved is listed, not excluded (F2)
        self.assertEqual([r["status"] for r in out], ["unresolved", "resolved"])

    def test_empty_inputs(self):
        self.assertEqual(resolve([], enrolled()), [])
        self.assertEqual(resolve([hint("1.2.3.4")], []),
                         [{"status": "unresolved", "stable_id": None,
                           "hint": {"ip": "1.2.3.4", "key": None, "mac": None}}])

    def test_malformed_fails_closed(self):
        for bad in (None, "x", 7, [None], [hint("ip")], [{"ip": "1"}]):
            with self.assertRaises(Invalid):
                resolve(bad, enrolled())
        with self.assertRaises(Invalid):
            resolve([hint("1.2.3.4")], enrolled() + [None])


class GrantTest(unittest.TestCase):
    def valid(self, until=2000):
        class G:  # duck-typed scope.Grant
            valid_until = until
        return G()

    def test_recheck_expiry(self):
        self.assertTrue(recheck_grant(self.valid(2000), now=1999))
        self.assertFalse(recheck_grant(self.valid(2000), now=2000))
        self.assertFalse(recheck_grant(self.valid(2000), now=2001))

    def test_recheck_malformed(self):
        for bad in (None, object(), self.valid("2000")):
            with self.assertRaises(Invalid):
                recheck_grant(bad, now=1000)

    def test_write_gate_matrix(self):
        res_ok = {"status": "resolved", "stable_id": "asset-alpha"}
        res_un = {"status": "unresolved", "stable_id": None}
        g = self.valid(2000)
        self.assertEqual(write_gate(res_ok, g, now=1000),
                         {"action": "proceed", "reason": "grant_valid"})
        self.assertEqual(write_gate(res_ok, g, now=2000),
                         {"action": "paused", "reason": "grant_expired"})
        self.assertEqual(write_gate(res_un, g, now=1000),
                         {"action": "paused", "reason": "identity_unresolved"})
        self.assertEqual(write_gate(res_un, None, now=1000),
                         {"action": "paused", "reason": "identity_unresolved"})
        self.assertEqual(write_gate(None, g, now=1000),
                         {"action": "paused", "reason": "identity_unresolved"})


def valid_grant():
    class G:
        valid_until = 2000
    return G()


if __name__ == "__main__":
    unittest.main()