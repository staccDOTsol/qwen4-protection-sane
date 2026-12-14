import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from adapter import TENSORFOLD
from catalog import (DOMAIN, VerifiedStore, anchor_state, canonical_bytes, leaf_included,
                     manifest_digest, run_gate, validate_manifest)
from support import (MODEL_SHA, WEIGHTS, make_anchor, make_capability, make_manifest,
                     make_profile)

def mutate(manifest, path, value):
    entry = dict(manifest["entries"][0])
    entry[path] = value
    return {**manifest, "entries": [entry]}

class CanonicalManifestTest(unittest.TestCase):
    def test_domain_separated_and_stable(self):
        m = make_manifest()
        raw = canonical_bytes(m)
        self.assertTrue(raw.startswith(DOMAIN))
        reordered = {k: m[k] for k in reversed(list(m))}
        self.assertEqual(manifest_digest(m), manifest_digest(reordered))
        self.assertNotEqual(manifest_digest(m), hashlib.sha256(json.dumps(m).encode()).hexdigest())

class ValidateManifestTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate_manifest(make_manifest()), make_manifest())

    def _bad(self, manifest):
        with self.assertRaises(ValueError):
            validate_manifest(manifest)

    def test_rejects_bad_shapes(self):
        self._bad({**make_manifest(), "schema": 2})
        self._bad(mutate(make_manifest(), "sha256", "ABC"))
        self._bad(mutate(make_manifest(), "byte_length", -1))
        self._bad({**make_manifest(), "upstream_revision": "main"})
        self._bad({**make_manifest(), "redistribution": "whatever"})
        self._bad({**make_manifest(), "entries": []})

    def test_rejects_duplicate_and_case_collision_and_traversal(self):
        m = make_manifest()
        self._bad({**m, "entries": m["entries"] * 2})
        self._bad({**m, "entries": m["entries"] + [{**m["entries"][0], "path": "Model.gguf"}]})
        self._bad(mutate(m, "path", "../escape.gguf"))
        self._bad(mutate(m, "path", "/absolute.gguf"))
        self._bad(mutate(m, "path", "a\\b.gguf"))

    def test_rejects_unsorted(self):
        m = make_manifest()
        other = {**m["entries"][0], "path": "a-first.gguf"}
        self._bad({**m, "entries": m["entries"] + [other]})

class AnchorTest(unittest.TestCase):
    def test_states(self):
        self.assertEqual(anchor_state(make_anchor()), "confirmed")
        self.assertEqual(anchor_state(make_anchor(confirmations=3)), "pending")
        self.assertEqual(anchor_state(make_anchor(reorged=True)), "reorged")

    def test_invalid_trust_rejected(self):
        with self.assertRaises(ValueError):
            anchor_state(make_anchor(trust="vibes"))

class MerkleTest(unittest.TestCase):
    def test_two_leaf_proof(self):
        l1 = hashlib.sha256(b"leaf1").hexdigest()
        l2 = hashlib.sha256(b"leaf2").hexdigest()
        root = hashlib.sha256((l1 + l2).encode()).hexdigest()
        self.assertTrue(leaf_included(l1, root, [(l2, "r")]))
        self.assertTrue(leaf_included(l2, root, [(l1, "l")]))
        self.assertFalse(leaf_included(l1, hashlib.sha256(b"other").hexdigest(), [(l2, "r")]))
        self.assertFalse(leaf_included(l1, root, [(hashlib.sha256(b"tampered").hexdigest(), "r")]))

class StoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = VerifiedStore(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_admit_then_no_rehash(self):
        self.assertEqual(self.store.admit(MODEL_SHA, len(WEIGHTS), WEIGHTS), "admitted")
        self.assertEqual(self.store.admit(MODEL_SHA, len(WEIGHTS), WEIGHTS), "already_verified")
        self.assertEqual(self.store.read(MODEL_SHA), WEIGHTS)

    def test_rejects_wrong_length_and_hash(self):
        with self.assertRaises(ValueError):
            self.store.admit(MODEL_SHA, len(WEIGHTS) + 1, WEIGHTS)
        with self.assertRaises(ValueError):
            self.store.admit(MODEL_SHA, len(WEIGHTS), b"wrong-bytes-here!!")
        self.assertFalse(self.store.has(MODEL_SHA))

    def test_read_detects_corruption(self):
        self.store.admit(MODEL_SHA, len(WEIGHTS), WEIGHTS)
        self.store.blob(MODEL_SHA).write_bytes(b"corrupted")
        with self.assertRaises(ValueError):
            self.store.read(MODEL_SHA)

class RunGateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = VerifiedStore(self._tmp.name)
        self.manifest = make_manifest()
        self.anchor = make_anchor()
        self.profile = make_profile()
        self.capability = make_capability()

    def tearDown(self):
        self._tmp.cleanup()

    def _gate(self, **over):
        kw = {"manifest": self.manifest, "anchor": self.anchor, "profile": self.profile,
              "capability": self.capability, "store": self.store,
              "fetch": lambda p: WEIGHTS, "adapters": (TENSORFOLD,)}
        kw.update(over)
        return run_gate(**kw)

    def test_happy_path_admits_and_verifies(self):
        out = self._gate()
        self.assertEqual(out["status"], "admitted")
        self.assertEqual(out["adapter"], "tensorfold")
        self.assertEqual(len(out["objects"]), 1)
        self.assertTrue(self.store.has(MODEL_SHA))
        self.assertEqual(self.store.read(MODEL_SHA), WEIGHTS)

    def test_second_run_never_refetches(self):
        self._gate()
        def boom(path):
            raise AssertionError("verified object must not be re-fetched")
        out = self._gate(fetch=boom)
        self.assertEqual(out["status"], "admitted")
        self.assertEqual(out["checks"][0]["status"], "already_verified")

    def test_unconfirmed_and_reorged_anchor_block(self):
        self.assertEqual(self._gate(anchor=make_anchor(confirmations=1))["status"],
                         "manifest_unconfirmed")
        self.assertEqual(self._gate(anchor=make_anchor(reorged=True))["status"],
                         "manifest_unconfirmed")

    def test_redistribution_denied_blocks_missing(self):
        out = self._gate(manifest={**self.manifest, "redistribution": "denied"})
        self.assertEqual(out["status"], "redistribution_denied")

    def test_missing_runtime_vs_incompatible(self):
        out = self._gate(profile=make_profile(adapter_ids=("vllm",)), adapters=(TENSORFOLD,))
        self.assertEqual(out["status"], "missing_runtime")
        out = self._gate(profile=make_profile(quant="ZZZ"), adapters=(TENSORFOLD,))
        self.assertEqual(out["status"], "no_compatible_adapter")

    def test_fetch_failure_and_corruption(self):
        out = self._gate(fetch=lambda p: None)
        self.assertEqual(out["status"], "no_complete_source")
        out = self._gate(fetch=lambda p: b"corrupt-bytes!!!")
        self.assertEqual(out["status"], "hash_mismatch")
        self.assertTrue(list((Path(self._tmp.name) / "quarantine").iterdir()))

    def test_insufficient_disk_and_bad_format(self):
        out = self._gate(capability=make_capability(disk_free_gib=0))
        self.assertEqual(out["status"], "insufficient_disk")
        txt = make_manifest()
        txt["entries"] = [{**txt["entries"][0], "path": "model.txt"}]
        # format gate applies to required files; a .txt nobody requires is skipped
        out = self._gate(manifest=txt, profile=make_profile(required_files=("model.txt",)))
        self.assertEqual(out["status"], "unsupported_format")

if __name__ == "__main__":
    unittest.main()