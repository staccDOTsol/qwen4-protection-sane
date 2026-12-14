"""Use only the actual user-facing CLI in temp directories."""
import json
import queue
import threading
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = ("7efca111d11fa70c56da1b1b67a37f701e5940e0556f339d508842d8c82f60a9",
        "678eb3432f8078389ef6bce5d4ac9558ac5466767ff66e14733b986d22b56c3e")

class ActualCLI(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.root = Path(self.d.name)

    def cli(self, *args, expected=0):
        p = subprocess.run([sys.executable, str(HERE / "pilot.py"), "--state-dir", str(self.root / "state"),
                            *map(str, args)], text=True, capture_output=True, timeout=25)
        self.assertEqual(p.returncode, expected, (p.stdout, p.stderr))
        return json.loads(p.stdout)

    def stage(self, n):
        self.assertEqual(self.cli("stage", HERE / f"feed-v{n}.json")["sha256"], PINS[n-1])

    def promote(self, n, expected=0):
        return self.cli("promote", "--trusted-sha256", PINS[n-1], expected=expected)

    def test_verified_updates_replay_and_fallback(self):
        self.assertEqual(self.cli("scan")["source"], "builtin")
        self.stage(1)
        self.assertEqual(self.cli("status")["version"], 0)
        self.cli("promote", "--trusted-sha256", "a"*64, expected=2)
        self.promote(1)
        before = self.cli("scan")
        self.stage(2)
        self.assertEqual(self.cli("status")["version"], 1)
        self.promote(2)
        after = self.cli("scan")
        self.assertEqual((before["version"], after["version"]), (1, 2))
        self.assertNotEqual(before["checks"]["firewall"]["severity"], after["checks"]["firewall"]["severity"])
        self.assertIn("rollback", self.promote(1, expected=2)["error"])
        self.assertIn("replay", self.promote(2, expected=2)["error"])
        for n, source, version in [(2,"previous",1), (1,"builtin_invalid_active",0)]:
            stored = self.root / "state" / "blobs" / f"{PINS[n-1]}.json"
            stored.write_bytes(stored.read_bytes() + b" ")
            self.assertEqual((self.cli("status")["source"], self.cli("status")["version"]), (source, version))
            self.assertIn("SHA-256", self.promote(n, expected=2)["error"])
        self.stage(1)
        self.assertIn("rollback", self.promote(1, expected=2)["error"])
        self.stage(2)
        self.assertEqual(self.cli("status")["source"], "active")

    def test_unknown_field_duplicate_key_and_deep_input_fail_closed(self):
        p = self.root / "unsafe.json"
        for data in (b'{"schema":1,"version":9,"checks":{"firewall":"high"},"command":"blocked"}',
                     b'{"schema":1,"version":9,"version":10,"checks":{"firewall":"high"}}',
                     b"["*3000 + b"0" + b"]"*3000):
            p.write_bytes(data)
            self.cli("stage", p, expected=2)
        self.assertEqual(self.cli("status")["source"], "builtin")

    def test_running_watcher_reloads_only_promoted_feed(self):
        cmd = [sys.executable, str(HERE / "pilot.py"), "--state-dir", str(self.root / "state"),
               "watch", "--interval", "1"]
        events = queue.Queue()
        with subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            def reader():
                for line in proc.stdout:
                    events.put(json.loads(line))
            thread = threading.Thread(target=reader, daemon=True)
            thread.start()
            try:
                self.assertEqual(events.get(timeout=15)["version"], 0)
                self.stage(1)
                self.assertEqual(self.cli("status")["version"], 0)
                self.promote(1)
                self.assertEqual(events.get(timeout=15)["version"], 1)
                self.stage(2)
                self.assertEqual(self.cli("status")["version"], 1)
                self.promote(2)
                self.assertEqual(events.get(timeout=15)["version"], 2)
            finally:
                proc.terminate()
                proc.wait(timeout=10)
                thread.join(timeout=5)

    def test_foreground_runner(self):
        self.assertEqual(self.cli("watch", "--interval", 1, "--count", 1)["version"], 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
