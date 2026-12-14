"""§1 nashism hygiene contract: assumptions are reassessed at EVERY step
(not periodically), stale assumptions cost more than detection, and every
step runs an explicit risk/reward assessment. Fail-closed: an empty
assumption base means an unknown environment -> high risk, not free pass."""
import os
import unittest

from nashism import NashEngine

class RegistryTest(unittest.TestCase):
    def test_assume_confirm_invalidate(self):
        e = NashEngine()
        a = e.assume("a1", "scope covers 192.168.1.0/24", confidence=0.8,
                     evidence=["ev-1"])
        self.assertEqual(a["status"], "active")
        self.assertEqual(a["confidence"], 0.8)
        e.assess(step=1)
        e.confirm("a1", evidence=["ev-2"])
        self.assertEqual(e.get("a1")["status"], "active")
        e.invalidate("a1", reason="controller inventory contradicts")
        self.assertEqual(e.get("a1")["status"], "rejected")
        self.assertIn("a1", e.rejected())

    def test_unknown_ids_rejected(self):
        e = NashEngine()
        with self.assertRaises(ValueError):
            e.confirm("nope")
        with self.assertRaises(ValueError):
            e.invalidate("nope")

class StalenessTest(unittest.TestCase):
    def test_stale_grows_with_step_count(self):
        e = NashEngine(decay_steps=3)
        e.assume("a1", "x", evidence=["ev"])
        e.assess(step=2)          # confirmed at step 0, decay 3 -> fresh
        self.assertEqual(e.stale(), [])
        e.assess(step=5)          # 5 - 0 > 3 -> stale (pull-based, no timer)
        self.assertEqual([a["id"] for a in e.stale()], ["a1"])

    def test_confirm_refreshes(self):
        e = NashEngine(decay_steps=3)
        e.assume("a1", "x", evidence=["ev"])
        e.assess(step=2)
        e.confirm("a1")
        e.assess(step=4)          # last confirmed step 2 -> 4-2 <= 3 fresh
        self.assertEqual(e.stale(), [])

class RiskAssessmentTest(unittest.TestCase):
    def test_assess_returns_ratio_and_posture(self):
        e = NashEngine()
        e.assume("a1", "x", evidence=["ev"])
        r = e.assess(step=1, action="observe")
        for key in ("step", "risk", "reward", "ratio", "posture",
                    "stale_assumptions", "active_assumptions"):
            self.assertIn(key, r)
        self.assertGreater(r["risk"], 0.0)     # risk floor: ratio is bounded
        self.assertGreater(r["ratio"], 0.0)
        self.assertIn(r["posture"], ("proceed", "hold", "reassess_first"))

    def test_empty_base_is_fail_closed_high_risk(self):
        e = NashEngine()
        r = e.assess(step=1, action="change")
        self.assertGreaterEqual(r["risk"], 0.9)          # unknown environment
        self.assertEqual(r["posture"], "reassess_first")
        self.assertEqual(r["active_assumptions"], 0)

    def test_stale_costs_more_than_detection(self):
        e = NashEngine(decay_steps=2)
        e.assume("a1", "x", evidence=["ev"])
        fresh = e.assess(step=0, action="observe")
        for _ in range(4):
            e.assess(step=3, action="observe")           # a1 goes stale
        stale = e.assess(step=4, action="observe")
        self.assertGreater(stale["risk"], fresh["risk"])  # stale hurts more
        self.assertEqual(stale["posture"], "reassess_first")
        self.assertGreaterEqual(stale["stale_assumptions"], 1)

    def test_action_exposure_ordering(self):
        e = NashEngine()
        e.assume("a1", "x", evidence=["ev"])
        lo = e.assess(step=1, action="observe")
        hi = e.assess(step=1, action="change")
        self.assertGreater(hi["risk"], lo["risk"])

    def test_reassessment_is_the_operating_mode(self):
        # not periodic: every assess recomputes from current state, and a
        # state change between two calls at the same step moves the result
        e = NashEngine()
        e.assume("a1", "x", evidence=["ev"])
        r1 = e.assess(step=7, action="observe")
        e.invalidate("a1")
        e.assume("a2", "y", evidence=["ev"])
        r2 = e.assess(step=7, action="observe")
        self.assertNotEqual(r1["ratio"], r2["ratio"])
        # determinism: identical state -> identical assessment
        f = NashEngine()
        f.assume("a1", "x", evidence=["ev"])
        self.assertEqual(f.assess(step=7, action="observe"),
                         f.assess(step=7, action="observe"))

    def test_report_for_loop_stamp(self):
        e = NashEngine()
        e.assume("a1", "x", evidence=["ev"])
        e.assess(step=1, action="observe")
        rep = e.report()
        self.assertEqual(rep["total"], 1)
        self.assertEqual(rep["active"], 1)
        self.assertIn("last", rep)

@unittest.skipUnless(os.name == "posix", "desktop POSIX adapter")
class LoopIntegrationTest(unittest.TestCase):
    def test_cycle_stamps_nashism(self):
        import tempfile
        from pathlib import Path
        from protection import cycle, load_private_root
        with tempfile.TemporaryDirectory() as tmp:
            root = load_private_root(Path(tmp) / "state")
            try:
                e = NashEngine()
                e.assume("a1", "managed files are user-owned", evidence=["ev"])
                rep = cycle(root, {}, nash_engine=e)
                self.assertIn("nashism", rep)
                assess = rep["nashism"]["assessment"]
                self.assertIn(assess["posture"],
                              ("proceed", "hold", "reassess_first"))
                self.assertGreater(assess["risk"], 0.0)
                self.assertEqual(rep["nashism"]["registry"]["total"], 1)
                # without an engine the report is unchanged (backward compatible)
                rep2 = cycle(root, {})
                self.assertNotIn("nashism", rep2)
            finally:
                os.close(root)

class LoadEngineTest(unittest.TestCase):
    def test_load_valid_file(self):
        import json
        import tempfile
        from pathlib import Path
        from nashism import load_engine
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "assumptions.json"
            p.write_text(json.dumps([
                {"id": "a1", "statement": "x", "confidence": 0.9,
                 "evidence": ["ev"]},
                {"id": "a2", "statement": "y"},
            ]), encoding="utf-8")
            e = load_engine(p)
            self.assertEqual(e.get("a1")["confidence"], 0.9)
            self.assertEqual(e.get("a2")["status"], "active")

    def test_load_rejects_malformed(self):
        import json
        import tempfile
        from pathlib import Path
        from nashism import load_engine
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_engine(bad)
            bad2 = Path(tmp) / "bad2.json"
            bad2.write_text(json.dumps([{"statement": "no id"}]),
                            encoding="utf-8")
            with self.assertRaises(ValueError):
                load_engine(bad2)

if __name__ == "__main__":
    unittest.main()
