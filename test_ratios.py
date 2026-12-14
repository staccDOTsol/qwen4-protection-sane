import json
import os
import tempfile
import unittest

from ratios import (Receipt, ReceiptLedger, RatioWindow, all_ratios,
                    coverage_ratio, coverage_status, detection_hit_ratio,
                    fix_hit_ratio, VERIFIED_CATCH, VERIFIED_MISS,
                    VERIFIED_CLEAN, FIXED_VERIFIED)

def receipt(**kw):
    base = dict(asset="a", authorization="auth", rule_version="rv1",
                before="0o666", change="none", verification="readback",
                recovery="none", status=VERIFIED_CLEAN, verified_at=100,
                mode="defen", asset_class="managed_file")
    base.update(kw)
    return Receipt(**base)

class ReceiptTest(unittest.TestCase):
    def test_missing_field_rejected(self):
        fields = dict(asset="a", authorization="x", rule_version="r", before="b",
                      change="c", verification="v", recovery="n",
                      status=VERIFIED_CLEAN, verified_at=1, mode="defen",
                      asset_class="m")
        for missing in fields:
            with self.subTest(missing=missing):
                kw = {k: v for k, v in fields.items() if k != missing}
                with self.assertRaises((ValueError, TypeError)):
                    Receipt(**kw)
                # explicit None is a ValueError by validation
                with self.assertRaises(ValueError):
                    Receipt(**{**fields, missing: None})

    def test_bad_status_and_mode_rejected(self):
        with self.assertRaises(ValueError):
            receipt(status="made_up")
        with self.assertRaises(ValueError):
            receipt(mode="yeet")
        with self.assertRaises(ValueError):
            receipt(mode="other")
        self.assertEqual(receipt(mode="defen").mode, "defen")

    def test_roundtrip(self):
        r = receipt(status=FIXED_VERIFIED)
        d = r.to_dict()
        self.assertEqual(Receipt.from_dict(d).to_dict(), d)

class LedgerTest(unittest.TestCase):
    def test_jsonl_persistence_and_corrupt_lines_counted(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "r.jsonl")
            led = ReceiptLedger(p)
            led.record(receipt())
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("not json at all\n")
            led2 = ReceiptLedger(p)
            self.assertEqual(len(led2.all_receipts()), 1)
            self.assertEqual(led2.corrupt_lines, 1)

class RatioTest(unittest.TestCase):
    def setUp(self):
        self.led = ReceiptLedger()
        w = RatioWindow(0, 1000)
        self.w = w
        self.led.record(receipt(status=VERIFIED_CATCH, verified_at=10))
        self.led.record(receipt(status=VERIFIED_MISS, verified_at=20))
        self.led.record(receipt(status=FIXED_VERIFIED, verified_at=30))
        self.led.record(receipt(status="verification_failed", verified_at=40))
        self.led.record(receipt(status=VERIFIED_CLEAN, verified_at=5000))  # outside window

    def test_no_ratio_without_window_is_impossible(self):
        # in_window requires a RatioWindow; None is a type error by construction
        with self.assertRaises(AttributeError):
            self.led.in_window(None)

    def test_detection_hit_ratio_publishes_denominator(self):
        r = detection_hit_ratio(self.led, self.w)
        self.assertEqual((r["catches"], r["misses"], r["denominator"]), (1, 1, 2))
        self.assertEqual(r["value"], 0.5)
        self.assertEqual(r["window"], self.w.label)

    def test_fix_hit_ratio_counts_failures_as_misses(self):
        r = fix_hit_ratio(self.led, self.w)
        self.assertEqual((r["verified"], r["misses"], r["denominator"]), (1, 1, 2))

    def test_zero_denominator_is_none_not_zero(self):
        r = detection_hit_ratio(ReceiptLedger(), self.w)
        self.assertIsNone(r["value"])
        self.assertEqual(r["denominator"], 0)

    def test_coverage_stale_is_not_covered(self):
        led = ReceiptLedger()
        led.record(receipt(asset="fresh", verified_at=4000))
        led.record(receipt(asset="stale", verified_at=100))
        r = coverage_ratio(led, RatioWindow(0, 10_000), ["fresh", "stale", "never"],
                           staleness_s=3600, now=5000)
        self.assertEqual((r["covered"], r["denominator"]), (1, 3))
        self.assertAlmostEqual(r["value"], 1 / 3)

    def test_all_ratios_defen_only(self):
        out = all_ratios(self.led, self.w, ["a"])
        self.assertTrue(out)
        self.assertEqual({r["mode"] for r in out}, {"defen"})
        self.assertEqual({r["ratio"] for r in out},
                         {"detection_hit", "fix_hit", "coverage"})

class CoverageStatusTest(unittest.TestCase):
    def test_states(self):
        self.assertEqual(coverage_status("a", last_verified_at=100, now=2000,
                                         staleness_s=3600)["status"], "protected")
        self.assertEqual(coverage_status("a", last_verified_at=100, now=99_999,
                                         staleness_s=3600)["status"], "not_covered_stale")
        self.assertEqual(coverage_status("a", now=2000)["status"], "not_covered")
        self.assertEqual(coverage_status("a", last_verified_at=1999, now=2000,
                                         open_findings=1)["status"], "needs_action")

if __name__ == "__main__":
    unittest.main()