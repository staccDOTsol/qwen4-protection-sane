import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
FLEET = HERE / "fleet.py"
SECRET = "fleet-test-secret"

OFFER_FIELDS = {"schema": 1, "offer_id": "offer-cli", "worker_key": "b" * 64,
                "onion_endpoint": "a" * 56 + ".onion", "run_profile_id": "p1",
                "adapter_id": "tensorfold", "adapter_version": "1",
                "model_digest": "c" * 64, "tools": [], "context": 4096,
                "price": {"amount": 5, "currency": "usd"}, "payout_address": "addr",
                "verification_profile": "standard", "expires_at": 2_000_000_000,
                "concurrency": 2}

def manifest_payload():
    import hashlib
    data = b"QW4-CLI-WEIGHTS\n"
    return {"schema": 1, "provider": "huggingface", "repo_id": "staccs/test-model",
            "upstream_revision": "a" * 40, "published_at": 1765000000,
            "mirror_signer": "staccs", "license": "Apache-2.0",
            "redistribution": "allowed",
            "entries": [{"path": "model.gguf", "byte_length": len(data),
                         "sha256": hashlib.sha256(data).hexdigest(),
                         "torrent_descriptor_hash": None}]}

class FleetCliTest(unittest.TestCase):
    def run_fleet(self, *args, env_extra=None, expect=0):
        env = dict(os.environ)
        env["QW4_FLEET_SECRET"] = SECRET
        if env_extra:
            env.update(env_extra)
        p = subprocess.run([sys.executable, str(FLEET), *args],
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(p.returncode, expect, (p.stdout, p.stderr))
        return json.loads(p.stdout)

    def test_bare_and_default_modes_are_defen(self):
        bare = self.run_fleet()
        self.assertEqual(bare["mode"], "defen")
        self.assertEqual(self.run_fleet("mode-capabilities")["mode"], "defen")
        self.assertEqual(self.run_fleet("mode-capabilities", "--mode", "defen")["mode"], "defen")
        bad = subprocess.run([sys.executable, str(FLEET), "mode-capabilities", "--mode", "invalid"],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(bad.returncode, 2)

    def test_mode_capabilities(self):
        defen = self.run_fleet("mode-capabilities", "--mode", "defen")
        self.assertEqual(defen["mode"], "defen")
        self.assertIn("no_self_replication", defen["capabilities"])
        self.assertIn("no_lateral_movement", defen["capabilities"])
        self.assertIn("authenticated_inventory", defen["capabilities"])
        self.assertIn("tensorfold", defen["adapters"])

    def test_catalog_digest_is_deterministic_and_domain_separated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps(manifest_payload()))
            a = self.run_fleet("catalog-digest", "--manifest", str(path))
            b = self.run_fleet("catalog-digest", "--manifest", str(path))
            self.assertEqual(a["manifest_digest"], b["manifest_digest"])
            self.assertEqual(len(a["manifest_digest"]), 64)
            self.assertEqual(self.run_fleet("catalog-validate", "--manifest", str(path))["status"], "valid")

    def test_catalog_validate_rejects_bad_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps({**manifest_payload(), "schema": 99}))
            p = subprocess.run([sys.executable, str(FLEET), "catalog-validate",
                                "--manifest", str(path)],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stderr)["status"], "error")

    def test_models_chain_ends_in_defen_only(self):
        out = self.run_fleet("models-chain", "--workers", "2")
        kinds = [r["kind"] for r in out["rungs"]]
        self.assertEqual(kinds[-1], "defen_only")
        self.assertIn("remote_worker", kinds)
        plain = self.run_fleet("models-chain")
        self.assertNotIn("remote_worker", [r["kind"] for r in plain["rungs"]])

    def test_offer_sign_verify_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "offer.json"
            path.write_text(json.dumps(OFFER_FIELDS))
            signed = self.run_fleet("offer-sign", "--json", str(path))
            self.assertIn("signature", signed)
            signed_path = Path(tmp) / "signed.json"
            signed_path.write_text(json.dumps(signed))
            ok = self.run_fleet("offer-verify", "--json", str(signed_path))
            self.assertTrue(ok["ok"])
            tampered = {**signed, "price": {"amount": 999, "currency": "usd"}}
            tampered_path = Path(tmp) / "tampered.json"
            tampered_path.write_text(json.dumps(tampered))
            p = subprocess.run([sys.executable, str(FLEET), "offer-verify",
                                "--json", str(tampered_path)],
                               capture_output=True, text=True, timeout=30,
                               env={**os.environ, "QW4_FLEET_SECRET": SECRET})
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout)["reason"], "bad_signature")

    # F13: e2e transport encryption
    E2E_KEY = "11" * 32

    def _e2e_env(self, key=E2E_KEY):
        return {"QW4_E2E_KEY": key}

    def test_e2e_seal_open_roundtrip_all_types(self):
        import fleet
        self.assertEqual(fleet.E2E_BUNDLE_SLOTS, ("receipts",))
        self.assertEqual(fleet.E2E_ARTIFACT_TYPES,
                         ("receipt", "prompt", "catalog_entry", "worker_offer"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            entry = {"name": "tensorfold", "sha": "ab" * 32}
            entry_path = tmp / "entry.json"
            entry_path.write_text(json.dumps(entry))
            sealed = self.run_fleet("e2e-seal", "--type", "catalog_entry",
                                    "--json", str(entry_path), env_extra=self._e2e_env())
            self.assertEqual(sealed["transport"], "qwen4-protection-e2e/v1")
            self.assertEqual(sealed["cipher"], "chacha20-poly1305-rfc8439")
            self.assertEqual(sealed["artifact_type"], "catalog_entry")
            env_path = tmp / "sealed.json"
            env_path.write_text(json.dumps(sealed))
            opened = self.run_fleet("e2e-open", "--json", str(env_path),
                                    env_extra=self._e2e_env())
            self.assertEqual(opened["payload"], entry)
            # prompt type: payload is any JSON value, parsed back uniformly
            prompt_path = tmp / "prompt.json"
            prompt_path.write_text(json.dumps({"prompt": "audit host posture"}))
            sealed_p = self.run_fleet("e2e-seal", "--type", "prompt",
                                      "--json", str(prompt_path), env_extra=self._e2e_env())
            env_p = tmp / "sealed_p.json"
            env_p.write_text(json.dumps(sealed_p))
            opened_p = self.run_fleet("e2e-open", "--json", str(env_p),
                                      env_extra=self._e2e_env())
            self.assertEqual(opened_p["payload"], {"prompt": "audit host posture"})

    def test_e2e_envelope_hides_plaintext_and_nonce_is_random(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            secret_text = "SUPER-SECRET-RECEIPT-MARKER"
            path.write_text(json.dumps({"marker": secret_text}))
            a = self.run_fleet("e2e-seal", "--type", "receipt", "--json", str(path),
                               env_extra=self._e2e_env())
            b = self.run_fleet("e2e-seal", "--type", "receipt", "--json", str(path),
                               env_extra=self._e2e_env())
            self.assertNotEqual(a["ciphertext"], b["ciphertext"])  # fresh nonce per seal
            self.assertNotEqual(a["nonce"], b["nonce"])
            blob = a["ciphertext"] + a["nonce"]
            self.assertNotIn(secret_text, blob)  # no cleartext in the envelope

    def test_e2e_tamper_wrong_key_missing_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "entry.json"
            path.write_text(json.dumps({"name": "x"}))
            sealed = self.run_fleet("e2e-seal", "--type", "catalog_entry",
                                    "--json", str(path), env_extra=self._e2e_env())
            env_path = Path(tmp) / "sealed.json"
            env_path.write_text(json.dumps(sealed))

            def open_with(env, **kw):
                return subprocess.run([sys.executable, str(FLEET), "e2e-open",
                                       "--json", str(env)],
                                      capture_output=True, text=True, timeout=30,
                                      env={**os.environ, "QW4_FLEET_SECRET": SECRET, **kw})
            # wrong key
            p = open_with(env_path, QW4_E2E_KEY="22" * 32)
            self.assertEqual(p.returncode, 2)
            # missing key
            env_no_key = dict(os.environ)
            env_no_key.pop("QW4_E2E_KEY", None)
            p = subprocess.run([sys.executable, str(FLEET), "e2e-open", "--json", str(env_path)],
                               capture_output=True, text=True, timeout=30, env=env_no_key)
            self.assertEqual(p.returncode, 2)
            # tampered ciphertext
            ct = sealed["ciphertext"]
            sealed_t = {**sealed, "ciphertext": ("A" if ct[0] != "A" else "B") + ct[1:]}
            env_t = Path(tmp) / "sealed_t.json"
            env_t.write_text(json.dumps(sealed_t))
            p = open_with(env_t, QW4_E2E_KEY=self.E2E_KEY)
            self.assertEqual(p.returncode, 2)

    def test_e2e_group_threshold_envelope(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipts.json"
            payload = {"receipts": [{"id": "r1", "status": "verified_clean"}]}
            path.write_text(json.dumps(payload))
            sealed = self.run_fleet("e2e-seal", "--type", "receipt",
                                    "--json", str(path),
                                    "--group-members", "alpha,bravo,charlie",
                                    "--group-required", "2",
                                    env_extra=self._e2e_env())
            self.assertEqual(sealed["transport"], "qwen4-protection-e2e-group/v1")
            inner = sealed["envelope"]
            self.assertEqual(sorted(inner["member_tags"]), ["alpha", "bravo", "charlie"])
            self.assertEqual(inner["required"], 2)
            env_path = Path(tmp) / "sealed_g.json"
            env_path.write_text(json.dumps(sealed))
            opened = self.run_fleet("e2e-open", "--json", str(env_path),
                                    env_extra=self._e2e_env())
            self.assertEqual(opened["payload"], payload)
            # tamper two member tags -> only 1 verifies < required 2 -> fails
            # (one corrupted tag still leaves required=2 of 3 verifying)
            tags = dict(inner["member_tags"])
            for name in sorted(tags)[:2]:
                tags[name] = "00" * 32
            env_bad = {**sealed, "envelope": {**inner, "member_tags": tags}}
            env_bad_path = Path(tmp) / "sealed_g_bad.json"
            env_bad_path.write_text(json.dumps(env_bad))
            p = subprocess.run([sys.executable, str(FLEET), "e2e-open",
                                "--json", str(env_bad_path)],
                               capture_output=True, text=True, timeout=30,
                               env={**os.environ, "QW4_FLEET_SECRET": SECRET,
                                    "QW4_E2E_KEY": self.E2E_KEY})
            self.assertEqual(p.returncode, 2)

    def test_offer_sign_seal_then_verify_autodetects(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "offer.json"
            path.write_text(json.dumps(OFFER_FIELDS))
            sealed = self.run_fleet("offer-sign", "--json", str(path), "--seal",
                                    env_extra=self._e2e_env())
            self.assertEqual(sealed["transport"], "qwen4-protection-e2e/v1")
            self.assertEqual(sealed["artifact_type"], "worker_offer")
            self.assertNotIn("signature", sealed)  # offer body is inside the envelope
            env_path = Path(tmp) / "sealed_offer.json"
            env_path.write_text(json.dumps(sealed))
            ok = self.run_fleet("offer-verify", "--json", str(env_path),
                                env_extra=self._e2e_env())
            self.assertTrue(ok["ok"])

class EgressCliTest(unittest.TestCase):
    V3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"

    def run_fleet(self, *args, expect=0):
        p = subprocess.run([sys.executable, str(FLEET), *args],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, expect, (p.stdout, p.stderr))
        return json.loads(p.stdout) if p.stdout.strip() else None

    def test_decide_allow_exits_0(self):
        out = self.run_fleet("egress-decide", "--endpoint", self.V3,
                             "--purpose", "catalog")
        self.assertTrue(out["allowed"])
        self.assertEqual(out["kind"], "onion_v3")

    def test_decide_clearnet_denied_exits_2(self):
        out = self.run_fleet("egress-decide", "--endpoint", "8.8.8.8",
                             "--purpose", "tracker", expect=2)
        self.assertFalse(out["allowed"])
        self.assertIn("clearnet", out["reason"])

    def test_decide_tor_down_no_fallback(self):
        out = self.run_fleet("egress-decide", "--endpoint", self.V3,
                             "--purpose", "catalog", "--tor-down", expect=2)
        self.assertIn("tor_down", out["reason"])
        self.assertIn("fallback", out["reason"])

    def test_drill_then_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace = str(Path(tmp) / "drill.jsonl")
            res = self.run_fleet("egress-drill", "--trace", trace,
                                 "--mode", "onion_with_lan_discovery")
            self.assertTrue(res["verified"], res)
            self.assertEqual(res["clearnet_allowed"], 0)
            self.assertEqual(res["tor_down_fallback"], 0)
            self.assertGreaterEqual(res["dials"], 8)
            out = self.run_fleet("egress-verify", "--trace", trace)
            self.assertTrue(out["verified"])

    def test_verify_missing_trace_fails_closed(self):
        out = self.run_fleet("egress-verify", "--trace",
                             "nope-does-not-exist.jsonl", expect=2)
        self.assertFalse(out["verified"])

class IdentityCliTest(unittest.TestCase):
    """F3 CLI: identity-resolve joins hints to enrolled keys; IP is a hint."""

    def _files(self, tmp, hints):
        enr = Path(tmp) / "enrolled.json"
        hin = Path(tmp) / "hints.json"
        enr.write_text(json.dumps([
            {"stable_id": "asset-alpha", "key": "onion3:alpha72example"},
            {"stable_id": "asset-beta", "key": "keyfp:bbbb"},
            {"stable_id": "asset-gamma", "key": "keyfp:bbbb"}]), encoding="utf-8")
        hin.write_text(json.dumps(hints), encoding="utf-8")
        return str(enr), str(hin)

    def test_identity_resolve_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            enr, hin = self._files(tmp, [
                {"ip": "192.168.1.50", "key": "onion3:alpha72example"},
                {"ip": "192.168.1.77"},
                {"ip": "10.0.0.4", "key": "keyfp:bbbb"}])
            p = subprocess.run([sys.executable, str(FLEET), "identity-resolve",
                                "--enrolled", enr, "--hints", hin,
                                "--grant-until", "2000", "--now", "1000"],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, (p.stdout, p.stderr))
            out = json.loads(p.stdout)
            self.assertEqual(out["summary"],
                             {"resolved": 1, "unresolved": 1, "ambiguous": 1})
            gates = {g["reason"] for g in out["gates"]}
            self.assertEqual(gates, {"grant_valid", "identity_unresolved"})

    def test_identity_resolve_malformed_ip_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            enr, hin = self._files(tmp, [{"ip": "not-an-ip"}])
            p = subprocess.run([sys.executable, str(FLEET), "identity-resolve",
                                "--enrolled", enr, "--hints", hin],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 2, (p.stdout, p.stderr))
            err = json.loads(p.stderr)
            self.assertIn("not an address", err["error"])


if __name__ == "__main__":
    unittest.main()