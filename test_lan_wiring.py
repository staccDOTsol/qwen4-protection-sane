"""Wiring tests: passive LAN neighbour-table measurement is strictly opt-in
(--lan-scan, disabled by default), always observation-only, explicit CLI
entries win on id collision, and auth_recheck_for enforces enrolled identity
grants and compiled scope. Unit tests are platform-independent; loop tests
require the POSIX private-root adapter."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lan import Invalid, SOURCES, source_chain  # noqa: F401
from mode import Mode
from protection import auth_recheck_for, build_discovery

SCRIPT = Path(__file__).with_name("protection.py")

TABLE = ("192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
         "192.168.1.50 dev wlan0 lladdr 11:22:33:44:55:66 STALE\n")


class DiscoveryBuildTest(unittest.TestCase):
    """build_discovery(): opt-in measurement, observation-only, CLI precedence."""

    def setUp(self):
        self._saved = os.environ.get("QW4_TEST_ARP_TABLE")
        os.environ["QW4_TEST_ARP_TABLE"] = TABLE

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("QW4_TEST_ARP_TABLE", None)
        else:
            os.environ["QW4_TEST_ARP_TABLE"] = self._saved

    def test_default_skips_lan_scan(self):
        discovery, info = build_discovery(Mode.DEFEN, [], [])
        self.assertFalse(info["measured"])
        self.assertEqual(info["builtin"], 0)
        self.assertEqual(discovery, [])

    def test_opt_in_lan_scan_lists_observation_only(self):
        discovery, info = build_discovery(Mode.DEFEN, [], [], lan_scan_enabled=True)
        self.assertTrue(info["measured"])
        self.assertEqual(info["builtin"], 2)
        ids = {d["id"] for d in discovery}
        self.assertEqual(ids, {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"})
        for d in discovery:
            self.assertEqual(d["source"], "builtin_arp")
            self.assertEqual(d["authority"], "observation_only")
            self.assertEqual(d["operations"], [])

    def test_cli_entry_wins_id_collision(self):
        discovery, _ = build_discovery(Mode.DEFEN, ["aa:bb:cc:dd:ee:ff"], [],
                                       lan_scan_enabled=True)
        seg = next(d for d in discovery if d["id"] == "aa:bb:cc:dd:ee:ff")
        self.assertNotEqual(seg.get("source"), "builtin_arp")
        self.assertEqual(seg["authority"], "observation_only")
        self.assertEqual(seg["operations"], [])


class AuthRecheckTest(unittest.TestCase):
    """F8: authorization re-check uses enrolled identity grants or compiled scope."""

    def test_declared_entry_keeps_compiled_scope_source(self):
        entry = {"id": "dev1", "path": "lan"}
        r = auth_recheck_for(entry, Mode.DEFEN, 100)
        self.assertTrue(r["ok"])
        self.assertEqual(r["source"], "compiled_scope_recheck")

    def _enrolled_entry(self):
        return {"id": "seg-x", "path": "lan", "source": "builtin_arp",
                "hint": {"ip": "192.168.1.9", "key": "k1"}}

    def test_enrolled_identity_valid_grant_proceeds(self):
        from identity import EnrolledIdentity
        enrolled = [EnrolledIdentity(stable_id="dev-9", key="k1")]
        r = auth_recheck_for(self._enrolled_entry(), Mode.DEFEN, 100,
                             enrolled=enrolled, grant_until=200)
        self.assertTrue(r["ok"])
        self.assertEqual(r["source"], "identity_write_gate")
        self.assertEqual(r["identity"], "dev-9")
        self.assertEqual(r["reason"], "grant_valid")

    def test_enrolled_expired_grant_pauses(self):
        from identity import EnrolledIdentity
        enrolled = [EnrolledIdentity(stable_id="dev-9", key="k1")]
        r = auth_recheck_for(self._enrolled_entry(), Mode.DEFEN, 300,
                             enrolled=enrolled, grant_until=200)
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "grant_expired")

    def test_unenrolled_key_pauses(self):
        from identity import EnrolledIdentity
        enrolled = [EnrolledIdentity(stable_id="other", key="k2")]
        r = auth_recheck_for(self._enrolled_entry(), Mode.DEFEN, 100,
                             enrolled=enrolled, grant_until=200)
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "identity_unresolved")


class SourceChainTest(unittest.TestCase):
    """Local neighbour-table sources only; no cross-boundary execution."""

    def test_source_chain_has_only_native_sources(self):
        self.assertEqual(source_chain(), SOURCES)
        self.assertEqual(source_chain(runner=lambda cmd: ""), SOURCES)
        for name, cmd in source_chain():
            self.assertIn(cmd[0], ("ip", "arp"))
            self.assertNotEqual(name, "host_arp")


@unittest.skipUnless(os.name == "posix", "desktop POSIX adapter")
class LoopWiringTest(unittest.TestCase):
    def run_loop(self, root, extra=(), env_extra=None):
        env = {**os.environ, **(env_extra or {})}
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--state-dir", str(root),
             "--count", "1", "--interval", "0.05", *extra],
            capture_output=True, text=True, check=True, timeout=30, env=env)
        return json.loads(proc.stdout.splitlines()[0])

    def test_default_run_skips_lan_scan(self):
        with tempfile.TemporaryDirectory() as scratch:
            rep = self.run_loop(Path(scratch) / "agent",
                                env_extra={"QW4_TEST_ARP_TABLE": TABLE})
            self.assertEqual(rep["mode"], "defen")
            self.assertFalse(rep["lan_scan"]["measured"])
            self.assertEqual(rep["lan_scan"]["builtin"], 0)
            self.assertEqual(rep["discovery_source"], "none")
            self.assertNotIn("discovery", rep)
            self.assertEqual(rep["change_set"]["change_set"], [])

    def test_opt_in_lan_scan_discovers_observation_only(self):
        with tempfile.TemporaryDirectory() as scratch:
            rep = self.run_loop(Path(scratch) / "agent",
                                ["--lan-scan"],
                                env_extra={"QW4_TEST_ARP_TABLE": TABLE})
            self.assertEqual(rep["discovery_source"], "builtin_arp")
            disc = rep["discovery"]
            self.assertEqual(len(disc), 2)
            for d in disc:
                self.assertEqual(d["authority"], "observation_only")
                self.assertEqual(d["operations"], [])
                self.assertEqual(d["source"], "builtin_arp")
            self.assertTrue(rep["lan_scan"]["measured"])
            self.assertEqual(rep["change_set"]["change_set"], [])
            self.assertEqual(rep["change_set"]["visible_unmanaged"], 2)

    def test_cli_collision_keeps_declared_entry(self):
        with tempfile.TemporaryDirectory() as scratch:
            rep = self.run_loop(Path(scratch) / "agent",
                                ["--lan-scan", "--lan-neighbors", "aa:bb:cc:dd:ee:ff"],
                                env_extra={"QW4_TEST_ARP_TABLE": TABLE})
            disc = rep["discovery"]
            self.assertEqual(len(disc), 2)
            seg = next(d for d in disc if d["id"] == "aa:bb:cc:dd:ee:ff")
            self.assertNotEqual(seg.get("source"), "builtin_arp")
            self.assertEqual(seg["authority"], "observation_only")
            self.assertEqual(rep["discovery_source"], "merged")

    def test_declared_only_without_lan_scan(self):
        with tempfile.TemporaryDirectory() as scratch:
            rep = self.run_loop(Path(scratch) / "agent",
                                ["--lan-neighbors", "dev1"],
                                env_extra={"QW4_TEST_ARP_TABLE": TABLE})
            self.assertEqual({d["id"] for d in rep["discovery"]}, {"dev1"})
            self.assertFalse(rep["lan_scan"]["measured"])
            self.assertEqual(rep["discovery_source"], "cli")


if __name__ == "__main__":
    unittest.main()
