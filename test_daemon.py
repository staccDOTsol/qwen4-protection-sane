import os
import tempfile
import unittest

import daemon
from daemon import DaemonOptions, OptionsStore, default_options, validate_options

class OptionsTest(unittest.TestCase):
    def test_defaults(self):
        o = default_options()
        self.assertEqual(o.egress_policy, "onion_only")
        self.assertEqual(o.lane_model, "qwen4")
        self.assertFalse(o.start_on_boot)
        self.assertEqual(set(o.to_dict()), set(DaemonOptions.FIELDS))
        self.assertEqual(o.schema, 2)

    def test_validation_rejects_bad_values(self):
        good = default_options().to_dict()
        validate_options(good)
        for field, bad in (("egress_policy", "clearnet"), ("lane_model", "gpt"),
                           ("schema", 99), ("start_on_boot", "yes"),
                           ("receipt_export", 5)):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    validate_options({**good, field: bad})
        with self.assertRaises(ValueError):
            validate_options({k: v for k, v in good.items() if k != "lane_model"})

class StoreTest(unittest.TestCase):
    def test_roundtrip_and_audit_trail(self):
        with tempfile.TemporaryDirectory() as t:
            store = OptionsStore(os.path.join(t, "daemon.json"))
            o = store.load()  # missing file -> defaults
            self.assertEqual(o.egress_policy, "onion_only")
            o2 = DaemonOptions.from_dict({**o.to_dict(), "start_on_boot": True})
            store.save(o2, now=1000, actor="test")
            back = store.load()
            self.assertTrue(back.start_on_boot)
            o3 = DaemonOptions.from_dict({**back.to_dict(), "lane_model": "remote-worker"})
            store.save(o3, now=1001, actor="test2")
            audit = store.audit()
            self.assertEqual(len(audit), 2)
            self.assertIsNone(audit[0]["previous"])
            self.assertEqual(audit[1]["previous"]["lane_model"], "qwen4")
            self.assertEqual(audit[1]["current"]["lane_model"], "remote-worker")
            self.assertTrue(audit[1]["previous"]["start_on_boot"])
            self.assertEqual(audit[1]["actor"], "test2")
            self.assertEqual(store.load().lane_model, "remote-worker")

    def test_atomic_no_tmp_leftover(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "daemon.json")
            store = OptionsStore(p)
            store.save(default_options(), now=1)
            self.assertFalse(os.path.exists(p + ".tmp"))

if __name__ == "__main__":
    unittest.main()