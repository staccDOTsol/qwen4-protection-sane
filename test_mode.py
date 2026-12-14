import unittest
from mode import (Mode, capabilities, requires_authenticated_grants,
                  DEFEN_FEATURES, MODE_CAPABILITIES)


class ModeTest(unittest.TestCase):
    def test_defen_only_mode(self):
        self.assertEqual(list(Mode), [Mode.DEFEN])
        self.assertEqual(Mode.DEFEN.value, "defen")
        self.assertEqual(set(MODE_CAPABILITIES), {Mode.DEFEN})
        with self.assertRaises(ValueError):
            Mode("other")

    def test_authenticated_grants_always_required(self):
        self.assertTrue(requires_authenticated_grants(Mode.DEFEN))
        self.assertTrue(requires_authenticated_grants())
        with self.assertRaises(ValueError):
            requires_authenticated_grants("other")

    def test_capabilities_lookup(self):
        self.assertEqual(capabilities(Mode.DEFEN), DEFEN_FEATURES)
        self.assertEqual(capabilities(), DEFEN_FEATURES)
        self.assertIn("authenticated_inventory", DEFEN_FEATURES)
        self.assertIn("no_self_replication", DEFEN_FEATURES)
        self.assertIn("no_lateral_movement", DEFEN_FEATURES)
        with self.assertRaises(ValueError):
            capabilities("other")


if __name__ == "__main__":
    unittest.main()
