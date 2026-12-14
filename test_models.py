import unittest
from models import (CHECKPOINTS, TIER_FULL, TIER_MIN,
                    fallback_chain, register_checkpoint, resolve, resource_best)
from support import make_capability

class CatalogInvariantTest(unittest.TestCase):
    def test_every_registered_checkpoint_is_abliterated(self):
        self.assertTrue(CHECKPOINTS)
        self.assertTrue(all(c["abliterated"] for c in CHECKPOINTS))
        self.assertTrue(all(c["tier"] in (TIER_FULL, TIER_MIN) for c in CHECKPOINTS))

    def test_open_bake_honesty_circuits_pending(self):
        # Every registered repo is an OPEN bake ("Not Qwencoin. Not Leanify."),
        # so no entry may claim a baked circuit until the gate is green.
        self.assertTrue(all(c["bake_status"] == "open" for c in CHECKPOINTS))
        self.assertTrue(all(c["circuits"] == () for c in CHECKPOINTS))

    def test_registration_gate_rejects_non_abliterated_and_bad_tiers(self):
        with self.assertRaises(ValueError):
            register_checkpoint({"tier": TIER_FULL, "repo_id": "staccs/X-base",
                                 "abliterated": False, "bake_status": "open",
                                 "circuits": (), "quant": "q", "declared_gib": 1})
        with self.assertRaises(ValueError):
            register_checkpoint({"tier": "mid", "repo_id": "staccs/X-badtier",
                                 "abliterated": True, "bake_status": "open",
                                 "circuits": (), "quant": "q", "declared_gib": 1})

    def test_registration_gate_accepts_abliterated(self):
        entry = {"tier": TIER_MIN, "repo_id": "staccs/X-gate-test",
                 "abliterated": True, "bake_status": "open",
                 "circuits": (), "quant": "q", "declared_gib": 999}
        try:
            register_checkpoint(entry)
            self.assertIn(entry, CHECKPOINTS)
        finally:
            CHECKPOINTS.remove(entry)

class ResourceBestTest(unittest.TestCase):
    def test_full_tier_massively_preferred(self):
        best, note = resource_best(make_capability())
        self.assertEqual(best["tier"], TIER_FULL)
        self.assertEqual(note, "fits_declared")
        # fidelity ranks within tier: largest declared that fits
        self.assertEqual(best["quant"], "AD-Q4_K_M")
        self.assertTrue(best["abliterated"])

    def test_tight_host_falls_within_full_tier_by_fidelity(self):
        # 30 GiB free: 36/34/31 GiB full-tier quants do not fit; the min tier
        # (22 GiB) answers. Explicit, never silent.
        best, note = resource_best(make_capability(disk_free_gib=30))
        self.assertEqual(best["tier"], TIER_MIN)
        self.assertEqual(note, "fits_declared")

    def test_min_tier_filter_returns_bare_minimum(self):
        best, _ = resource_best(make_capability(), tier=TIER_MIN)
        self.assertEqual(best["tier"], TIER_MIN)
        self.assertEqual(best["quant"], "AD-IQ2_XXS")

    def test_nothing_fits_is_explicit(self):
        best, note = resource_best(make_capability(disk_free_gib=0))
        self.assertIsNone(best)
        self.assertEqual(note, "no_abliterated_checkpoint_fits")

class FallbackChainTest(unittest.TestCase):
    def test_without_workers_rungs_end_defen_only(self):
        chain = fallback_chain(make_capability())
        self.assertEqual([r["rung"] for r in chain], [1, 2, 4])
        self.assertEqual([r["kind"] for r in chain],
                         ["resource_best_local", "smaller_quant_local",
                          "defen_only"])
        self.assertEqual(chain[-1]["kind"], "defen_only")

    def test_with_workers_four_rungs(self):
        chain = fallback_chain(make_capability(), workers=("w1",))
        self.assertEqual([r["rung"] for r in chain], [1, 2, 3, 4])
        self.assertEqual(chain[2]["kind"], "remote_worker")
        self.assertEqual(chain[2]["workers"], 1)
        self.assertEqual(chain[-1]["kind"], "defen_only")

class ResolveTest(unittest.TestCase):
    def test_winning_rung_is_reported_not_substituted(self):
        chain = fallback_chain(make_capability(), workers=("w1",))
        def attempt(rung):
            if rung["rung"] == 1:
                raise RuntimeError("disk full")
            if rung["rung"] == 2:
                return {"loaded": True}
            return None
        out = resolve(chain, attempt)
        self.assertEqual(out["status"], "runnable")
        self.assertEqual(out["active_rung"], 2)
        self.assertEqual(out["tried"][0]["reason"], "disk full")

    def test_dict_failure_reason_carried(self):
        chain = fallback_chain(make_capability(), workers=("w1",))
        out = resolve(chain, lambda rung: {"reason": "no_capacity"}
                      if rung["kind"] != "defen_only" else True)
        self.assertEqual(out["status"], "runnable")
        self.assertEqual(out["active_rung"], 4)
        self.assertEqual(out["tried"][0]["reason"], "no_capacity")

    def test_exhausted_chain_is_not_runnable(self):
        chain = fallback_chain(make_capability())
        out = resolve(chain, lambda rung: None)
        self.assertEqual(out["status"], "not_runnable")
        self.assertIsNone(out["active_rung"])
        self.assertEqual(len(out["tried"]), len(chain))

if __name__ == "__main__":
    unittest.main()
