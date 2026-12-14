import hashlib
import unittest
import tempfile
from catalog import VerifiedStore, manifest_digest
from verify import (badge_catalog_anchored, badge_file_verified, badge_replay,
                    badge_worker_identity, four_badges)
from support import (MODEL_SHA, WEIGHTS, make_anchor, make_manifest, make_offer)

SECRET = b"test-secret"
ENVELOPE = {"adapter_build_hash": "b" * 64, "host_class_tag": "linux-x64", "quant": "Q4_K_M",
            "batching": 1, "parallelism": 1, "seed": 7, "sampling_params": {"temp": 0},
            "determinism": {"mode": "attested"}}
RUN = {k: ENVELOPE[k] for k in ("adapter_build_hash", "host_class_tag", "quant", "batching",
                                 "parallelism", "seed", "sampling_params")}

class BadgeShapeTest(unittest.TestCase):
    def test_exactly_four_badges_no_unified_key(self):
        badges = four_badges()
        self.assertEqual(len(badges), 4)
        self.assertNotIn("all_verified", badges)

class CatalogBadgeTest(unittest.TestCase):
    def test_confirmed_and_unproven(self):
        m = make_manifest()
        out = badge_catalog_anchored(manifest_digest(m), make_anchor())
        self.assertEqual(out["state"], "confirmed")
        self.assertEqual(out["trust"], "validating_node")

    def test_leaf_proof_required_for_inclusion(self):
        m = make_manifest()
        l1 = hashlib.sha256(b"leaf1").hexdigest()
        l2 = hashlib.sha256(b"leaf2").hexdigest()
        root = hashlib.sha256((l1 + l2).encode()).hexdigest()
        ok = badge_catalog_anchored(manifest_digest(m), make_anchor(), leaf=l1,
                                    proof=[(l2, "r")], root=root)
        self.assertTrue(ok["leaf_included"])
        bad = badge_catalog_anchored(manifest_digest(m), make_anchor(), leaf=l1,
                                     proof=[(l2, "r")], root="f" * 64)
        self.assertEqual(bad["state"], "unproven")
        with self.assertRaises(ValueError):
            badge_catalog_anchored(manifest_digest(m), make_anchor(), leaf=l1)

class FileBadgeTest(unittest.TestCase):
    def test_verified_against_store(self):
        m = make_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            store = VerifiedStore(tmp)
            store.admit(MODEL_SHA, len(WEIGHTS), WEIGHTS)
            out = badge_file_verified(store, m)
            self.assertEqual(out["status"], "file_verified")
        with tempfile.TemporaryDirectory() as tmp:
            empty = badge_file_verified(VerifiedStore(tmp), m)
        self.assertEqual(empty["status"], "not_verified")

class WorkerBadgeTest(unittest.TestCase):
    def test_identity_ok_and_bad(self):
        offer = make_offer(SECRET)
        ok = badge_worker_identity((True, "ok"), offer)
        self.assertEqual(ok["status"], "worker_identity_verified")
        self.assertEqual(ok["worker_key"], "b" * 64)
        bad = badge_worker_identity((False, "bad_signature"), offer)
        self.assertEqual(bad["status"], "invalid")
        self.assertEqual(bad["reason"], "bad_signature")

class ReplayBadgeTest(unittest.TestCase):
    def test_attested_match_verifies(self):
        out = badge_replay(ENVELOPE, RUN, strong=True, signers=("k1",))
        self.assertEqual(out["status"], "replay_verified")
        self.assertEqual(out["determinism"], "attested")

    def test_strong_requires_signers(self):
        out = badge_replay(ENVELOPE, RUN, strong=True, signers=())
        self.assertEqual(out["status"], "replay_unavailable")

    def test_mismatch_fails_loud(self):
        out = badge_replay(ENVELOPE, {**RUN, "quant": "Q8_0"})
        self.assertEqual(out["status"], "replay_failed")
        self.assertIn("quant", out["mismatched"])

    def test_incomplete_envelope_is_unavailable_not_silent_pass(self):
        partial = {k: v for k, v in ENVELOPE.items() if k != "seed"}
        out = badge_replay(partial, RUN)
        self.assertEqual(out["status"], "replay_unavailable")

    def test_declared_tolerance_and_non_deterministic(self):
        tol = {**ENVELOPE, "determinism": {"mode": "declared_tolerance",
                                           "tolerance": {"type": "top_k", "bound": 2}}}
        out = badge_replay(tol, RUN)
        self.assertEqual(out["status"], "replay_verified")
        self.assertEqual(out["determinism"], "tolerance")
        bad_tol = {**ENVELOPE, "determinism": {"mode": "declared_tolerance",
                                               "tolerance": {"type": "top_k"}}}
        self.assertEqual(badge_replay(bad_tol, RUN)["status"], "replay_unavailable")
        nd = {**ENVELOPE, "determinism": {"mode": "non_deterministic"}}
        self.assertEqual(badge_replay(nd, RUN)["status"], "replay_unavailable")

if __name__ == "__main__":
    unittest.main()