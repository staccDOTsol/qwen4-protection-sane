import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from scope import Grant, Observation, infer

SCRIPT = Path(__file__).with_name("protection.py")


class ScopeTest(unittest.TestCase):
    def test_discovery_never_grants_authority_and_scope_can_expand_or_shrink(self):
        inventory = [Observation("router-admin", name, name != "offline")
                     for name in ("managed", "guest", "expired", "offline", "new")]
        grants = [
            Grant("router-admin", "managed", frozenset({"observe"}), 12),
            Grant("different-admin", "guest", frozenset({"observe", "repair"}), 12),
            Grant("router-admin", "expired", frozenset({"repair"}), 10),
            Grant("router-admin", "offline", frozenset({"observe"}), 12),
        ]
        def at(t, name, extra=()):
            return infer(inventory, [*grants, *extra], t)["router-admin", name]
        self.assertEqual(at(10, "managed")["operations"], ["observe"])
        self.assertEqual(at(10, "guest")["status"], "no_current_grant")
        self.assertEqual(at(10, "expired")["status"], "no_current_grant")
        self.assertEqual(at(10, "offline")["status"], "unreachable")
        self.assertEqual(at(10, "new")["status"], "no_current_grant")
        new = Grant("router-admin", "new", frozenset({"observe", "shell", "challenge_controls"}), 12)
        self.assertEqual(at(11, "new", (new,))["operations"], ["challenge_controls", "observe"])
        self.assertEqual(at(12, "new", (new,))["operations"], [])


@unittest.skipUnless(os.name == "posix", "desktop POSIX adapter")
class DefaultLoopTest(unittest.TestCase):
    def run_loop(self, root, count=1, extra=()):
        proc = subprocess.run([sys.executable, str(SCRIPT), "--state-dir", str(root),
                               "--count", str(count), "--interval", "0.05", *extra],
                              capture_output=True, text=True, check=True, timeout=20)
        return [json.loads(row) for row in proc.stdout.splitlines()]

    def test_first_launch_and_repeat_repair(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "agent"
            rep = self.run_loop(root)[0]
            self.assertEqual(rep["scope"]["managed"]["settings.json"]["status"], "verified")
            self.assertEqual(rep["mode"], "defen")
            self.assertFalse(rep["lan_scan"]["measured"])
            self.assertEqual(rep["discovery_source"], "none")
            path = root / "settings.json"
            path.chmod(0o666)
            first, second = self.run_loop(root, 2)
            checks = first["scope"]["managed"][path.name]["checks"]
            self.assertEqual([(c["phase"], c["after"]) for c in checks],
                             [("blue", "0o644"), ("control_challenge", "0o600")])
            self.assertTrue(all(c["status"] == "pass" for c in second["scope"]["managed"][path.name]["checks"]))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(first["paid_operations"], 0)

    def test_refuses_symlink_hardlink_and_leaves_other_files_untouched(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "agent"
            root.mkdir(mode=0o700)
            unrelated = Path(scratch) / "unrelated"
            unrelated.write_text("do not alter")
            unrelated.chmod(0o666)
            (root / "settings.json").symlink_to(unrelated)
            os.link(unrelated, root / "receipts.jsonl")
            report = self.run_loop(root)[0]["scope"]["managed"]
            self.assertEqual({v["status"] for v in report.values()}, {"skipped"})
            self.assertEqual(unrelated.stat().st_mode & 0o777, 0o666)
            self.assertEqual(unrelated.read_text(), "do not alter")

    def test_defen_only_mode_discovery_and_ratios(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "agent"
            feed = Path(scratch) / "pub" / "loop-report.json"
            base = [sys.executable, str(SCRIPT), "--state-dir", str(root),
                    "--count", "1", "--interval", "0.05"]
            # Default bare run is defensive mode with no LAN scan.
            bare = subprocess.run(base + ["--lan-neighbors", "dev1,dev2",
                                          "--report-out", str(feed)],
                                  capture_output=True, text=True, check=True, timeout=20)
            rep = json.loads(bare.stdout.splitlines()[0])
            self.assertEqual(rep["mode"], "defen")
            self.assertIn("no_self_replication", rep["mode_capabilities"])
            self.assertIn("authenticated_inventory", rep["mode_capabilities"])
            self.assertFalse(rep["lan_scan"]["measured"])
            self.assertEqual(rep["discovery_source"], "cli")
            self.assertEqual({d["id"] for d in rep["discovery"]}, {"dev1", "dev2"})
            for d in rep["discovery"]:
                self.assertEqual(d["authority"], "observation_only")
                self.assertEqual(d["operations"], [])
            self.assertEqual(rep["change_set"]["change_set"], [])
            self.assertEqual(rep["change_set"]["visible_unmanaged"], 2)
            # Atomic feed matches stdout report.
            published = json.loads(feed.read_text(encoding="utf-8"))
            self.assertEqual(published["mode"], "defen")
            self.assertEqual(published["ratios"], rep["ratios"])
            # F11: every report publishes ratio denominators and a window.
            self.assertGreater(rep["ratios"]["coverage"]["denominator"], 0)
            self.assertTrue(rep["ratios"]["window"].startswith("staleness-window-"))
            for key in ("detection_hit", "fix_hit", "coverage"):
                self.assertIn("denominator", rep["ratios"][key])
                self.assertEqual(rep["ratios"][key]["req"], "F11" if key != "coverage"
                                 else "F5,F11")
            self.assertEqual(rep["ratios"]["coverage"]["covered"],
                             rep["ratios"]["coverage"]["denominator"])
            # Explicit --mode defen works; any other mode is rejected.
            explicit = subprocess.run(base + ["--mode", "defen"],
                                      capture_output=True, text=True, check=True, timeout=20)
            self.assertEqual(json.loads(explicit.stdout.splitlines()[0])["mode"], "defen")
            bad = subprocess.run(base + ["--mode", "other"],
                                 capture_output=True, text=True, timeout=20)
            self.assertEqual(bad.returncode, 2)

    def test_e2e_bundle_cli_roundtrip(self):
        """F13: the loop seals receipts before transport while the site feed
        stays plaintext; fleet.py e2e-open reads the bundle back."""
        import hashlib
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "agent"
            feed = Path(scratch) / "pub" / "loop-report.json"
            bundle = Path(scratch) / "pub" / "bundle.json"
            env = {**os.environ, "QW4_E2E_KEY": "22" * 32}
            subprocess.run(
                [sys.executable, str(SCRIPT), "--state-dir", str(root),
                 "--count", "1", "--interval", "0.05",
                 "--lan-neighbors", "dev1,dev2",
                 "--report-out", str(feed), "--e2e-out", str(bundle)],
                capture_output=True, text=True, check=True, timeout=30, env=env)
            self.assertTrue(feed.exists() and bundle.exists())
            opened = json.loads(subprocess.run(
                [sys.executable, str(SCRIPT.with_name("fleet.py")), "e2e-open",
                 "--json", str(bundle)],
                capture_output=True, text=True, check=True, timeout=30, env=env).stdout)
            self.assertEqual(opened["bundle"], "qwen4-protection-e2e-bundle/v1")
            self.assertEqual(list(opened["artifacts"].keys()), ["receipts"])
            receipts = opened["artifacts"]["receipts"]["payload"]
            self.assertIsInstance(receipts, list)
            self.assertTrue(receipts and all("asset" in r for r in receipts))
            # The sealed bundle leaks no plaintext asset names.
            self.assertNotIn("settings.json", bundle.read_text(encoding="utf-8"))
            # Plaintext cross-check binds the bundle to the published feed.
            published = json.loads(feed.read_text(encoding="utf-8"))
            self.assertEqual(
                opened["report_sha256"],
                hashlib.sha256(json.dumps(published, sort_keys=True).encode("utf-8")).hexdigest())


class E2EBundleTest(unittest.TestCase):
    """F13 seal-before-publish unit tests (platform-independent: the bundle
    writer is pure JSON + crypto; only the loop itself needs POSIX)."""

    KEY = b"k" * 32

    def _bundle(self, tmp):
        import protection
        from ratios import Receipt, ReceiptLedger
        ledger = ReceiptLedger(Path(tmp) / "receipts.jsonl")
        ledger.record(Receipt(
            asset="settings.json", authorization="current_user_install",
            rule_version="mode-policy-v1", before="0o620", change="0o620->0o600",
            verification="readback", recovery="fchmod", status="fixed_verified",
            verified_at=1000, mode="defen", asset_class="managed_file"))
        report = {"mode": "defen", "coverage_status": {"settings.json": "verified"}}
        path = Path(tmp) / "bundle.json"
        protection.publish_e2e_bundle(path, report, ledger, self.KEY)
        return path, report

    def test_bundle_roundtrip_digest_and_plaintext_hiding(self):
        import hashlib
        import fleet
        with tempfile.TemporaryDirectory() as tmp:
            path, report = self._bundle(tmp)
            bundle = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(bundle["bundle"], "qwen4-protection-e2e-bundle/v1")
            self.assertEqual(bundle["receipts"]["artifact_type"], "receipt")
            self.assertEqual(
                bundle["report_sha256"],
                hashlib.sha256(json.dumps(report, sort_keys=True).encode("utf-8")).hexdigest())
            self.assertNotIn("settings.json", json.dumps(bundle))  # slots are sealed
            opened = fleet.open_bundle(bundle, self.KEY)
            self.assertEqual(list(opened["artifacts"].keys()), ["receipts"])
            self.assertEqual(opened["artifacts"]["receipts"]["payload"][0]["asset"],
                             "settings.json")

    def test_bundle_wrong_key_and_tamper_fail_closed(self):
        import fleet
        with tempfile.TemporaryDirectory() as tmp:
            path, _ = self._bundle(tmp)
            bundle = json.loads(path.read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                fleet.open_bundle(bundle, b"j" * 32)  # wrong key
            tampered = json.loads(json.dumps(bundle))
            ct = tampered["receipts"]["ciphertext"]
            tampered["receipts"]["ciphertext"] = ("A" if ct[0] != "A" else "B") + ct[1:]
            with self.assertRaises(ValueError):
                fleet.open_bundle(tampered, self.KEY)  # tampered slot


if __name__ == "__main__":
    unittest.main()
