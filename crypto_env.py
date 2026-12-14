"""End-to-end encryption for fleet artifacts (F13).

Transport obfuscation (Tor) hides metadata and location; it does not encrypt
content. Mirrors, workers, and relays see cleartext unless the payload is
e2e-encrypted with operator keys. All fleet artifacts (receipts, prompts,
catalog entries, worker offers) are encrypted with
operator/agent keys before onion transport. Transport obfuscation and content
privacy compose; neither substitutes for the other.

Pure-Python ChaCha20-Poly1305 (RFC 8439) AEAD. Testable against published
vectors. 256-bit operator keys; per-artifact domain separation; 96-bit nonce.

Group e2e (threshold membership): GroupPolicy holds a member keyring + a
required threshold. seal_group() encrypts the payload under the operator's
AEAD key, then HMACs the payload digest under each member key (per-member
keys derived via the same domain-separation path). Membership change = add/
remove a key from the ring + bump required; existing members keep their key,
new members get future payloads. Threshold enforced at open_group(): checks
min(member_hmac_matches) >= required. Symmetric-threshold envelope, not true
IBE (no identity-based key derivation), but satisfies the spec's requirement:
group artifacts with membership churn, stdlib-only.
"""
import base64
import dataclasses
import hashlib
import hmac
import json
import struct

# RFC 8439 constants
CHACHA20_CONSTANTS = b"expand 32-byte k"

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

def _quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)

def _chacha20_block(key, counter, nonce):
    """Generate 64-byte ChaCha20 block."""
    state = list(struct.unpack("<4L", CHACHA20_CONSTANTS))
    state.extend(struct.unpack("<8L", key))
    state.append(counter)
    state.extend(struct.unpack("<3L", nonce))
    working = state[:]
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    return struct.pack("<16L", *[(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)])

def _chacha20_xor(key, nonce, data, counter=0):
    """ChaCha20 XOR stream cipher."""
    require(len(key) == 32, "key must be 32 bytes")
    require(len(nonce) == 12, "nonce must be 12 bytes")
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha20_block(key, counter + i // 64, nonce)
        chunk = data[i:i+64]
        out.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(out)

def _poly1305_mac(key, data):
    """Poly1305 one-time authenticator (RFC 8439 §3.4)."""
    require(len(key) == 32, "key must be 32 bytes")
    r = int.from_bytes(key[0:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    p = (1 << 130) - 5  # Poly1305 prime 2^130 - 5
    # Consume data in 16-byte little-endian blocks. RFC 8439 §2.5.1:
    # EVERY block gets a 0x01 byte appended (a full block becomes a
    # 17-byte value, i.e. +2^128); the marker delimits the message.
    for i in range(0, len(data), 16):
        block = data[i:i+16] + b"\x01"
        acc += int.from_bytes(block, "little")
        acc = (acc * r) % p
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")

def _poly1305_mac_blocks(key, blocks):
    """Poly1305 over an iterable of 16-byte blocks (already padded)."""
    require(len(key) == 32, "key must be 32 bytes")
    r = int.from_bytes(key[0:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    p = (1 << 130) - 5  # Poly1305 prime 2^130 - 5
    for block in blocks:
        require(len(block) == 16, "poly1305 block must be 16 bytes")
        # RFC 8439 §2.5.1: every block carries the 0x01 marker byte.
        acc += int.from_bytes(block + b"\x01", "little")
        acc = (acc * r) % p
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")

def _pad16_zero(data):
    """RFC 8439 §2.8.1 pad16: zero padding up to a 16-byte boundary.

    NOTE: this is the AEAD mac_data padding. It is NOT the Poly1305
    partial-block convention (0x01 then zeros, §2.5); AEAD mac_data is
    always a whole multiple of 16 bytes, so no partial block ever arises.
    """
    return data + b"\x00" * ((16 - len(data) % 16) % 16)

def _poly1305_key(key, nonce):
    """RFC 8439 §2.6: Poly1305 one-time key = first 32 bytes of
    ChaCha20.Block(key, counter=0, nonce). The MESSAGE nonce is used here
    (not a zero nonce); §2.8.2's keygen state confirms it."""
    require(len(key) == 32, "key must be 32 bytes")
    require(len(nonce) == 12, "nonce must be 12 bytes")
    return _chacha20_block(key, 0, nonce)[:32]

def _aead_mac_data(aad, ciphertext):
    """RFC 8439 §2.8.1 mac_data: aad|pad16 | ct|pad16 | le64(len aad) |
    le64(len ct). All padding is zero; the two 8-byte length fields form
    one whole 16-byte block together."""
    return _pad16_zero(aad) + _pad16_zero(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))

def chacha20_poly1305_seal(key, nonce, plaintext, aad=b""):
    """ChaCha20-Poly1305 seal (RFC 8439 §2.8). Returns ciphertext + 16-byte tag."""
    require(len(key) == 32, "key must be 32 bytes")
    require(len(nonce) == 12, "nonce must be 12 bytes")
    poly_key = _poly1305_key(key, nonce)
    ciphertext = _chacha20_xor(key, nonce, plaintext, counter=1)
    mac = _aead_mac_data(aad, ciphertext)
    tag = _poly1305_mac_blocks(poly_key, [mac[i:i+16] for i in range(0, len(mac), 16)])
    return ciphertext + tag

def chacha20_poly1305_open(key, nonce, ciphertext_with_tag, aad=b""):
    """ChaCha20-Poly1305 open. Returns plaintext or raises ValueError."""
    require(len(ciphertext_with_tag) >= 16, "ciphertext too short")
    ciphertext, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
    poly_key = _poly1305_key(key, nonce)
    mac = _aead_mac_data(aad, ciphertext)
    expected = _poly1305_mac_blocks(poly_key, [mac[i:i+16] for i in range(0, len(mac), 16)])
    require(hmac.compare_digest(tag, expected), "authentication tag mismatch")
    return _chacha20_xor(key, nonce, ciphertext, counter=1)

# Domain separation: per-artifact-type prefixes prevent cross-artifact confusion.
DOMAINS = {
    "receipt": b"qwen4-protection/receipt/v1\n",
    "prompt": b"qwen4-protection/prompt/v1\n",
    "catalog_entry": b"qwen4-protection/catalog-entry/v1\n",
    "worker_offer": b"qwen4-protection/worker-offer/v1\n",
}

def derive_artifact_key(operator_key, artifact_type):
    """Derive per-artifact-type key from operator key (HKDF-like)."""
    require(artifact_type in DOMAINS, f"unknown artifact type {artifact_type}")
    return hmac.new(operator_key, DOMAINS[artifact_type], hashlib.sha256).digest()

def encrypt_artifact(artifact_type, data, operator_key, nonce):
    """Encrypt fleet artifact with domain separation. Returns ciphertext + tag."""
    require(len(operator_key) == 32, "operator key must be 32 bytes")
    require(len(nonce) == 12, "nonce must be 12 bytes")
    artifact_key = derive_artifact_key(operator_key, artifact_type)
    aad = DOMAINS[artifact_type]
    if isinstance(data, (bytes, bytearray)):
        plaintext = bytes(data)
    else:
        import json
        plaintext = json.dumps(data, sort_keys=True).encode("utf-8")
    return chacha20_poly1305_seal(artifact_key, nonce, plaintext, aad=aad)

def decrypt_artifact(artifact_type, ciphertext, operator_key, nonce):
    """Decrypt fleet artifact. Returns plaintext bytes or raises ValueError."""
    require(artifact_type in DOMAINS, f"unknown artifact type {artifact_type}")
    artifact_key = derive_artifact_key(operator_key, artifact_type)
    aad = DOMAINS[artifact_type]
    return chacha20_poly1305_open(artifact_key, nonce, ciphertext, aad=aad)

def encrypt_receipt(receipt_dict, operator_key, nonce):
    """F13: encrypt a receipt before onion transport."""
    return encrypt_artifact("receipt", receipt_dict, operator_key, nonce)

def decrypt_receipt(ciphertext, operator_key, nonce):
    """F13: decrypt a receipt after onion transport."""
    import json
    plaintext = decrypt_artifact("receipt", ciphertext, operator_key, nonce)
    return json.loads(plaintext.decode("utf-8"))

def encrypt_prompt(prompt_text, operator_key, nonce):
    """F13: encrypt a prompt before onion transport."""
    return encrypt_artifact("prompt", prompt_text.encode("utf-8"), operator_key, nonce)

def decrypt_prompt(ciphertext, operator_key, nonce):
    """F13: decrypt a prompt after onion transport."""
    return decrypt_artifact("prompt", ciphertext, operator_key, nonce).decode("utf-8")

def encrypt_catalog_entry(entry_dict, operator_key, nonce):
    """F13: encrypt a catalog entry before onion transport."""
    return encrypt_artifact("catalog_entry", entry_dict, operator_key, nonce)

def decrypt_catalog_entry(ciphertext, operator_key, nonce):
    """F13: decrypt a catalog entry after onion transport."""
    import json
    plaintext = decrypt_artifact("catalog_entry", ciphertext, operator_key, nonce)
    return json.loads(plaintext.decode("utf-8"))

def encrypt_worker_offer(offer_dict, operator_key, nonce):
    """F13: encrypt a worker offer before onion transport."""
    return encrypt_artifact("worker_offer", offer_dict, operator_key, nonce)

def decrypt_worker_offer(ciphertext, operator_key, nonce):
    """F13: decrypt a worker offer after onion transport."""
    import json
    plaintext = decrypt_artifact("worker_offer", ciphertext, operator_key, nonce)
    return json.loads(plaintext.decode("utf-8"))

# Group e2e (threshold membership)

GROUP_DOMAIN = b"qwen4-protection/group/v1\n"

@dataclasses.dataclass
class GroupPolicy:
    """Member keyring + required threshold for group e2e artifacts.

    This is a symmetric threshold envelope, NOT identity-based encryption:
    member keys are derived from the operator key, so the operator can
    always re-seal. Members prove membership with per-member HMAC tags
    bound to the payload digest; opening requires that at least
    `required` of the CURRENT keyring's tags verify. Membership churn
    (add/remove) takes effect on the next seal; old envelopes stay open
    as long as enough of their members remain in the keyring.
    """
    members: dict
    required: int

    def __post_init__(self):
        require(isinstance(self.members, dict), "members must be a dict")
        require(isinstance(self.required, int), "required must be an int")
        require(self.required >= 1, "required must be >= 1")
        require(self.required <= len(self.members), "required cannot exceed member count")
        for name, key in self.members.items():
            require(isinstance(name, str) and name, "member names must be non-empty strings")
            require(isinstance(key, (bytes, bytearray)) and len(key) == 32,
                    f"member key {name!r} must be 32 bytes")

    @classmethod
    def from_dict(cls, d):
        require(isinstance(d, dict), "group policy must be a dict")
        require(set(d.keys()) == {"members", "required"},
                f"group policy fields must be exactly members+required, got {sorted(d.keys())}")
        members = d["members"]
        require(isinstance(members, dict), "members must be an object")
        return cls({str(name): bytes.fromhex(str(key)) for name, key in members.items()},
                   int(d["required"]))

    def to_dict(self):
        return {"members": {name: bytes(key).hex() for name, key in sorted(self.members.items())},
                "required": self.required}

def member_key(operator_key, member_name):
    """Derive a member's 32-byte HMAC key from the operator key (domain-separated)."""
    require(len(operator_key) == 32, "operator key must be 32 bytes")
    require(isinstance(member_name, str) and member_name, "member name must be non-empty")
    return hmac.new(operator_key, GROUP_DOMAIN + member_name.encode("utf-8"), hashlib.sha256).digest()

def derive_member_keys(operator_key, names):
    """Derive the full member keyring from one operator key (membership churn helper)."""
    return {name: member_key(operator_key, name) for name in names}

def seal_group(payload, policy, operator_key, nonce):
    """Seal a JSON-serializable payload for the group.

    The envelope carries the AEAD ciphertext (operator key) PLUS one
    HMAC-SHA256 tag per current member over the payload digest. Any
    consumer holding `required` member keys can verify membership;
    opening additionally requires the operator key to decrypt.
    """
    require(len(operator_key) == 32, "operator key must be 32 bytes")
    require(len(nonce) == 12, "nonce must be 12 bytes")
    data = json.dumps(payload, sort_keys=True).encode("utf-8")
    blob = chacha20_poly1305_seal(operator_key, nonce, data, aad=GROUP_DOMAIN)
    digest = hashlib.sha256(data).hexdigest().encode("ascii")
    return {
        "cipher": "chacha20-poly1305-rfc8439",
        "ciphertext": base64.b64encode(blob).decode("ascii"),
        "payload_digest": digest.decode("ascii"),
        "member_tags": {name: hmac.new(key, digest, hashlib.sha256).hexdigest()
                        for name, key in sorted(policy.members.items())},
        "required": policy.required,
    }

def open_group(envelope, policy, operator_key, nonce):
    """Open a sealed group envelope. Returns the decoded payload.

    Raises ValueError when the AEAD tag fails, when fewer than `required`
    current member tags verify, or when the envelope is malformed.
    """
    require(isinstance(envelope, dict), "envelope must be a dict")
    blob = base64.b64decode(envelope.get("ciphertext", ""), validate=True)
    data = chacha20_poly1305_open(operator_key, nonce, blob, aad=GROUP_DOMAIN)
    digest = hashlib.sha256(data).hexdigest().encode("ascii")
    if envelope.get("payload_digest") != digest.decode("ascii"):
        raise ValueError("group envelope payload digest mismatch")
    tags = envelope.get("member_tags", {})
    require(isinstance(tags, dict), "envelope member_tags must be an object")
    matches = sum(1 for name, key in policy.members.items()
                  if hmac.compare_digest(str(tags.get(name, "")),
                                         hmac.new(key, digest, hashlib.sha256).hexdigest()))
    required = envelope.get("required", policy.required)
    require(isinstance(required, int) and required >= 1, "envelope required must be an int >= 1")
    require(matches >= required, f"only {matches} member tag(s) verify, need {required}")
    return json.loads(data.decode("utf-8"))
