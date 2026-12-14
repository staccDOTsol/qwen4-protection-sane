import unittest

import actions
from actions import ACTION_REGISTRY, propose, sanitize_model_context, is_shell_like

class SanitizeTest(unittest.TestCase):
    def test_forbidden_keys_stripped_including_nested(self):
        payload = {"evidence": {"ok": True}, "api_key": "***", "shell": "rm -rf /",
                   "credentials": {"user": "x"}, "nested": {"token": "t", "keep": 1}}
        clean, stripped = sanitize_model_context(payload)
        for k in ("api_key", "shell", "credentials"):
            self.assertNotIn(k, clean)
        self.assertNotIn("token", clean["nested"])
        self.assertEqual(clean["nested"]["keep"], 1)
        self.assertEqual(len(stripped), 4)

    def test_key_suffix_tokens_stripped(self):
        clean, _ = sanitize_model_context({"hf_token": "x", "safe": 1})
        self.assertNotIn("hf_token", clean)
        self.assertIn("safe", clean)

class RegistryTest(unittest.TestCase):
    def test_only_registered_actions_propose(self):
        p = propose({"action_id": "repair_file_mode"})
        self.assertEqual(p["status"], "proposed")
        self.assertTrue(p["auto_eligible"])  # low risk
        p2 = propose({"action_id": "rotate_worker_key"})
        self.assertFalse(p2["auto_eligible"])  # high risk
        p3 = propose({"action_id": "model_invented_action"})
        self.assertEqual(p3["status"], "no_registered_action")

    def test_registry_is_closed(self):
        self.assertEqual(sorted(ACTION_REGISTRY), sorted(actions.registered_actions()))
        # Action construction against a divergent registration fails
        from actions import Action
        a = Action(action_id="quarantine_artifact", operations=["repair"],
                   reversible=True, risk="low", schema={})
        self.assertEqual(a.action_id, "quarantine_artifact")
        with self.assertRaises(ValueError):
            Action(action_id="quarantine_artifact", operations=["install"],
                   reversible=True, risk="low", schema={})
        with self.assertRaises(ValueError):
            Action(action_id="quarantine_artifact", operations=["repair"],
                   reversible=True, risk="high", schema={})
        with self.assertRaises(ValueError):
            Action(action_id="not_registered", operations=[], reversible=True,
                   risk="low", schema={})

    def test_shell_like_detected(self):
        self.assertTrue(is_shell_like("ls; rm -rf /"))
        self.assertTrue(is_shell_like("cat x | grep y"))
        self.assertFalse(is_shell_like("plain repair action"))

if __name__ == "__main__":
    unittest.main()