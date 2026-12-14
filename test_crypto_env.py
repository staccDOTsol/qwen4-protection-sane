"""RFC 8439 vectors + group e2e tests for crypto_env (F13).

Every vector below is transcribed from RFC 8439 itself (§2.3.2, §2.5.2,
§2.6.2, §2.8.2); the module must reproduce the published test vectors
exactly, not merely round-trip.
"""
import unittest

import crypto_env as ce

KEY_00_1F = bytes(range(0x00, 0x20))
KEY_80_9F = bytes(range(0x80, 0xA0))

def hx(s):
    return bytes.fromhex(s.replace(":", "").replace(" ", ""))

class RFC8439VectorTests(unittest.TestCase):
    def test_block_function_vector_2_3_2(self):
        # §2.3.2: key 00..1f, nonce 00:00:00:09:00:00:00:4a:00:00:00:00, counter 1.
        # RFC gives the post-20-rounds state; the serialized block is the
        # word-wise sum of the original state and that result.
        nonce = hx("00:00:00:09:00:00:00:4a:00:00:00:00")
        original = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
                    0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C,
                    0x13121110, 0x17161514, 0x1B1A1918, 0x1F1E1D1C,
                    0x00000001, 0x09000000, 0x4A000000, 0x00000000]
        after20 = [0x837778AB, 0xE238D763, 0xA67AE21E, 0x5950BB2F,
                   0xC4F2D0C7, 0xFC62BB2F, 0x8FA018FC, 0x3F5EC7B7,
                   0x335271C2, 0xF29489F3, 0xEABDA8FC, 0x82E46EBD,
                   0xD19C12B4, 0xB04E16DE, 0x9E83D0CB, 0x4E3C50A2]
        import struct
        expected = struct.pack("<16L", *[(o + a) & 0xFFFFFFFF for o, a in zip(original, after20)])
        self.assertEqual(ce._chacha20_block(KEY_00_1F, 1, nonce), expected)

    def test_keystream_vector_2_8_2(self):
        # §2.8.2 keystream: ChaCha20 block counter=1, key 80..9f, nonce 07...47.
        nonce = hx("07:00:00:00:40:41:42:43:44:45:46:47")
        expected = hx(
            "9f:7b:e9:5d:01:fd:40:ba:15:e2:8f:fb:36:81:0a:ae:"
            "c1:c0:88:3f:09:01:6e:de:dd:8a:d0:87:55:82:03:a5:"
            "4e:9e:cb:38:ac:8e:5e:2b:b8:da:b2:0f:fa:db:52:e8:"
            "75:04:b2:6e:be:69:6d:4f:60:a4:85:cf:11:b8:1b:59")
        self.assertEqual(ce._chacha20_block(KEY_80_9F, 1, nonce), expected)

    def test_poly1305_vector_2_5_2(self):
        # §2.5.2: key material + "Cryptographic Forum Research Group".
        key = hx("85:d6:be:78:57:55:6d:33:7f:44:52:fe:42:d5:06:a8:"
                 "01:03:80:8a:fb:0d:b2:fd:4a:bf:f6:af:41:49:f5:1b")
        msg = b"Cryptographic Forum Research Group"
        tag = hx("a8:06:1d:c1:30:51:36:c6:c2:2b:8b:af:0c:01:27:a9")
        self.assertEqual(ce._poly1305_mac(key, msg), tag)

    def test_poly1305_keygen_vector_2_6_2(self):
        # §2.6.2 (as instantiated in §2.8.2): key 80..9f, counter 0,
        # nonce 070000004041424344454647 -> one-time key.
        nonce = hx("07:00:00:00:40:41:42:43:44:45:46:47")
        expected = hx("7b:ac:2b:25:2d:b4:47:af:09:b6:7a:55:a4:e9:55:84"
                      "0a:e1:d6:73:10:75:d9:eb:2a:93:75:78:3e:d5:53:ff")
        self.assertEqual(ce._poly1305_key(KEY_80_9F, nonce), expected)

    def test_aead_vector_2_8_2(self):
        # §2.8.2 full AEAD vector.
        nonce = hx("07:00:00:00:40:41:42:43:44:45:46:47")
        aad = hx("50:51:52:53:c0:c1:c2:c3:c4:c5:c6:c7")
        plaintext = (b"Ladies and Gentlemen of the class of '99: If I could "
                     b"offer you only one tip for the future, sunscreen would be it.")
        self.assertEqual(len(plaintext), 114)
        ct = hx(
            "d3:1a:8d:34:64:8e:60:db:7b:86:af:bc:53:ef:7e:c2:"
            "a4:ad:ed:51:29:6e:08:fe:a9:e2:b5:a7:36:ee:62:d6:"
            "3d:be:a4:5e:8c:a9:67:12:82:fa:fb:69:da:92:72:8b:"
            "1a:71:de:0a:9e:06:0b:29:05:d6:a5:b6:7e:cd:3b:36:"
            "92:dd:bd:7f:2d:77:8b:8c:98:03:ae:e3:28:09:1b:58:"
            "fa:b3:24:e4:fa:d6:75:94:55:85:80:8b:48:31:d7:bc:"
            "3f:f4:de:f0:8e:4b:7a:9d:e5:76:d2:65:86:ce:c6:4b:"
            "61:16")
        tag = hx("1a:e1:0b:59:4f:09:e2:6a:7e:90:2e:cb:d0:60:06:91")
        sealed = ce.chacha20_poly1305_seal(KEY_80_9F, nonce, plaintext, aad=aad)
        self.assertEqual(sealed, ct + tag)
        self.assertEqual(ce.chacha20_poly1305_open(KEY_80_9F, nonce, sealed, aad=aad), plaintext)

    def test_aead_tamper_rejected(self):
        nonce = hx("07:00:00:00:40:41:42:43:44:45:46:47")
        aad = hx("50:51:52:53:c0:c1:c2:c3:c4:c5:c6:c7")
        sealed = ce.chacha20_poly1305_seal(KEY_80_9F, nonce, b"payload", aad=aad)
        bad = bytearray(sealed)
        bad[0] ^= 0x01
        with self.assertRaises(ValueError):
            ce.chacha20_poly1305_open(KEY_80_9F, nonce, bytes(bad), aad=aad)
        with self.assertRaises(ValueError):  # wrong aad
            ce.chacha20_poly1305_open(KEY_80_9F, nonce, sealed, aad=b"\x00" * 12)
        with self.assertRaises(ValueError):  # wrong key
            ce.chacha20_poly1305_open(KEY_00_1F, nonce, sealed, aad=aad)
        with self.assertRaises(ValueError):  # wrong nonce
            ce.chacha20_poly1305_open(KEY_80_9F, b"\x00" * 12, sealed, aad=aad)


class ArtifactDomainTests(unittest.TestCase):
    KEY = bytes(range(32))
    NONCE = bytes(range(12))

    def test_roundtrip_all_artifact_types(self):
        self.assertEqual(set(ce.DOMAINS),
                         {"receipt", "prompt", "catalog_entry", "worker_offer"})
        receipt = {"receipt_id": "r-1", "segment": "defen", "status": "verified_clean"}
        self.assertEqual(ce.decrypt_receipt(
            ce.encrypt_receipt(receipt, self.KEY, self.NONCE), self.KEY, self.NONCE), receipt)
        prompt = "audit host posture"
        self.assertEqual(ce.decrypt_prompt(
            ce.encrypt_prompt(prompt, self.KEY, self.NONCE), self.KEY, self.NONCE), prompt)
        entry = {"name": "tensorfold", "sha": "ab" * 32}
        self.assertEqual(ce.decrypt_catalog_entry(
            ce.encrypt_catalog_entry(entry, self.KEY, self.NONCE), self.KEY, self.NONCE), entry)
        offer = {"worker": "w-9", "lane": "ds41"}
        self.assertEqual(ce.decrypt_worker_offer(
            ce.encrypt_worker_offer(offer, self.KEY, self.NONCE), self.KEY, self.NONCE), offer)

    def test_domain_separation(self):
        # Same plaintext under two domains must not produce the same
        # ciphertext, and cross-domain opens must fail.
        data = {"v": 1}
        a = ce.encrypt_receipt(data, self.KEY, self.NONCE)
        b = ce.encrypt_artifact("prompt", data, self.KEY, self.NONCE)
        self.assertNotEqual(a, b)
        with self.assertRaises(ValueError):
            ce.decrypt_receipt(b, self.KEY, self.NONCE)
        with self.assertRaises(ValueError):
            ce.encrypt_artifact("nonexistent_type", data, self.KEY, self.NONCE)

    def test_nonce_reuse_changes_ciphertext(self):
        a = ce.encrypt_receipt({"x": 1}, self.KEY, self.NONCE)
        b = ce.encrypt_receipt({"x": 1}, self.KEY, self.NONCE)
        self.assertEqual(a, b)  # deterministic seal
        c = ce.encrypt_receipt({"x": 1}, self.KEY, b"\x01" + self.NONCE[1:])
        self.assertNotEqual(a, c)


class GroupE2ETests(unittest.TestCase):
    OPERATOR_KEY = bytes(range(32))
    NONCE = bytes(range(12))

    def _policy(self, names, required):
        return ce.GroupPolicy(ce.derive_member_keys(self.OPERATOR_KEY, names), required)

    def test_seal_open_roundtrip(self):
        policy = self._policy(["alpha", "bravo", "charlie"], required=2)
        payload = {"receipt": "r-7", "segment": "defen", "epoch": 3}
        env = ce.seal_group(payload, policy, self.OPERATOR_KEY, self.NONCE)
        self.assertEqual(env["cipher"], "chacha20-poly1305-rfc8439")
        self.assertEqual(env["required"], 2)
        self.assertEqual(sorted(env["member_tags"]), ["alpha", "bravo", "charlie"])
        self.assertEqual(ce.open_group(env, policy, self.OPERATOR_KEY, self.NONCE), payload)

    def test_threshold_enforced(self):
        policy = self._policy(["alpha", "bravo", "charlie"], required=2)
        env = ce.seal_group({"x": 1}, policy, self.OPERATOR_KEY, self.NONCE)
        # Envelope required=2: any ring where >=2 of the sealed members'
        # tags verify opens; a ring with only 1 matching member fails
        # (see test_threshold_failure_when_members_leave).
        two = ce.GroupPolicy({n: policy.members[n] for n in ["alpha", "bravo"]}, required=2)
        self.assertEqual(ce.open_group(env, two, self.OPERATOR_KEY, self.NONCE), {"x": 1})

    def test_threshold_failure_when_members_leave(self):
        policy = self._policy(["alpha", "bravo", "charlie"], required=2)
        env = ce.seal_group({"x": 1}, policy, self.OPERATOR_KEY, self.NONCE)
        # Post-churn keyring holds only charlie (valid as required=1), but
        # the envelope was sealed with required=2 -> 1 match < 2 -> rejected.
        only_charlie = ce.GroupPolicy({"charlie": policy.members["charlie"]}, required=1)
        with self.assertRaises(ValueError):
            ce.open_group(env, only_charlie, self.OPERATOR_KEY, self.NONCE)

    def test_membership_churn(self):
        policy = self._policy(["alpha", "bravo", "charlie"], required=2)
        old_env = ce.seal_group({"epoch": 1}, policy, self.OPERATOR_KEY, self.NONCE)
        # Add a member: old envelope still opens (existing members keep keys).
        new_policy = self._policy(["alpha", "bravo", "charlie", "delta"], required=2)
        self.assertEqual(ce.open_group(old_env, new_policy, self.OPERATOR_KEY, self.NONCE), {"epoch": 1})
        # New envelope carries the new member's tag.
        new_env = ce.seal_group({"epoch": 2}, new_policy, self.OPERATOR_KEY, self.NONCE)
        self.assertIn("delta", new_env["member_tags"])
        self.assertNotIn("delta", old_env["member_tags"])
        # A ring that can only produce 1 match fails the envelope's required=2.
        tight = ce.GroupPolicy({"delta": new_policy.members["delta"]}, required=1)
        with self.assertRaises(ValueError):
            ce.open_group(new_env, tight, self.OPERATOR_KEY, self.NONCE)

    def test_tamper_and_wrong_key_rejected(self):
        policy = self._policy(["alpha", "bravo"], required=1)
        env = ce.seal_group({"x": 1}, policy, self.OPERATOR_KEY, self.NONCE)
        import base64
        raw = bytearray(base64.b64decode(env["ciphertext"]))
        raw[-1] ^= 0x80  # corrupt the AEAD tag
        bad = dict(env)
        bad["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(ValueError):
            ce.open_group(bad, policy, self.OPERATOR_KEY, self.NONCE)
        with self.assertRaises(ValueError):  # wrong operator key
            ce.open_group(env, policy, bytes(range(1, 33)), self.NONCE)
        with self.assertRaises(ValueError):  # wrong nonce
            ce.open_group(env, policy, self.OPERATOR_KEY, b"\xff" * 12)

    def test_policy_validation(self):
        members = ce.derive_member_keys(self.OPERATOR_KEY, ["a", "b"])
        ce.GroupPolicy(members, required=2)  # ok
        with self.assertRaises(ValueError):
            ce.GroupPolicy(members, required=0)
        with self.assertRaises(ValueError):
            ce.GroupPolicy(members, required=3)
        with self.assertRaises(ValueError):
            ce.GroupPolicy({"a": b"short"}, required=1)
        d = ce.GroupPolicy(members, required=1).to_dict()
        self.assertEqual(ce.GroupPolicy.from_dict(d).to_dict(), d)
        with self.assertRaises(ValueError):
            ce.GroupPolicy.from_dict({"members": {}, "required": 1, "extra": 2})


if __name__ == "__main__":
    unittest.main()
