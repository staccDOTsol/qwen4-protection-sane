import json
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from hostcap import HostCapability, probe, HOST_CLASSES

class HostCapTest(unittest.TestCase):
    def test_probe_measures_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            cap = probe(tmp, host_class="linux-x64", adapters=("tensorfold",), bandwidth_mbps=10,
                        lan=True, onion=True, ui=True)
        self.assertGreater(cap.disk_free_gib, 0)
        self.assertEqual(cap.host_class, "linux-x64")
        self.assertEqual(cap.degradations(), ())

    def test_explicit_degradations_never_silent(self):
        cap = HostCapability(host_class="other", adapters=(), disk_free_gib=1.0,
                             bandwidth_mbps=None, lan=None, onion=None, ui=None)
        deg = cap.degradations()
        for expected in ("bandwidth_unknown", "lan_presence_unknown", "onion_presence_unknown",
                         "ui_presence_unknown", "no_compute_adapter"):
            self.assertIn(expected, deg)

    def test_to_dict_is_json_safe_and_versioned(self):
        cap = HostCapability(host_class="mac-arm64", adapters=("tensorfold",),
                             disk_free_gib=99.5, bandwidth_mbps=100, lan=True, onion=False, ui=True)
        d = json.loads(json.dumps(cap.to_dict()))
        self.assertEqual(d["schema"], 1)
        self.assertEqual(d["adapters"], ["tensorfold"])
        self.assertEqual(d["degradations"], [])

    def test_unknown_host_class_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                probe(tmp, host_class="dos-machine")

    def test_host_class_vocabulary(self):
        for name in ("mac-arm64", "win-x64", "linux-arm64", "ios", "android", "sbc"):
            self.assertIn(name, HOST_CLASSES)

    def test_capability_is_immutable(self):
        cap = HostCapability(host_class="other", adapters=(), disk_free_gib=0.0,
                             bandwidth_mbps=None, lan=None, onion=None, ui=None)
        with self.assertRaises(FrozenInstanceError):
            cap.disk_free_gib = 5.0

if __name__ == "__main__":
    unittest.main()