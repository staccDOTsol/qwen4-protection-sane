import json
import unittest
from adapter import (AdapterSpec, RunProfile, TENSORFOLD, REGISTRY, compatible_adapters, get)
from support import make_profile, make_capability

class AdapterTest(unittest.TestCase):
    def test_tensorfold_satisfies_default_profile(self):
        ok, reason = TENSORFOLD.satisfies(make_profile())
        self.assertTrue(ok)
        self.assertEqual(reason, "compatible")

    def test_quant_gate(self):
        ok, reason = TENSORFOLD.satisfies(make_profile(quant="ZZZ"))
        self.assertFalse(ok)
        self.assertEqual(reason, "quant_unsupported")

    def test_context_gate(self):
        ok, reason = TENSORFOLD.satisfies(make_profile(context_tokens=999999))
        self.assertFalse(ok)
        self.assertEqual(reason, "context_exceeds_adapter")

    def test_undeclared_adapter_is_not_a_match(self):
        profile = make_profile(adapter_ids=("vllm",))
        ok, reason = TENSORFOLD.satisfies(profile)
        self.assertFalse(ok)
        self.assertEqual(reason, "adapter_not_declared_for_profile")

    def test_declared_host_floor(self):
        spec = AdapterSpec(adapter_id="x", version="1", formats=("gguf",), quants=("Q4_K_M",),
                           max_context=4096, determinism="declared_tolerance",
                           host_requirements={"disk_gib": 40})
        ok, reason = spec.satisfies(make_profile(adapter_ids=("x",)), disk_free_gib=10)
        self.assertFalse(ok)
        self.assertEqual(reason, "host_below_declared_floor")

    def test_compatible_adapters_neutral(self):
        found = compatible_adapters(make_profile(), make_capability())
        self.assertIn(TENSORFOLD, found)

    def test_registry_lookup(self):
        self.assertIs(get("tensorfold"), TENSORFOLD)
        with self.assertRaises(ValueError):
            get("bogus-backend")

    def test_profile_serialization(self):
        d = json.loads(json.dumps(make_profile().to_dict()))
        self.assertEqual(d["schema"], 1)
        self.assertEqual(d["adapter_ids"], ["tensorfold"])

if __name__ == "__main__":
    unittest.main()