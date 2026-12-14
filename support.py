"""Shared fixtures for substrate tests. Strict builders, no hidden state."""
import hashlib
from adapter import RunProfile
from catalog import digest_bytes
from hostcap import HostCapability

WEIGHTS = b"QW4-TEST-WEIGHTS-BYTES\n"
MODEL_SHA = digest_bytes(WEIGHTS)
PROFILE_DIGEST = hashlib.sha256(b"qwen4-profile-digest").hexdigest()
ONION = "a" * 56 + ".onion"

def make_manifest(**over):
    m = {"schema": 1, "provider": "huggingface", "repo_id": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
         "upstream_revision": "a" * 40, "published_at": 1765000000, "mirror_signer": "staccs-mirror",
         "license": "Apache-2.0", "redistribution": "allowed",
         "entries": [{"path": "model.gguf", "byte_length": len(WEIGHTS), "sha256": MODEL_SHA,
                      "torrent_descriptor_hash": None}]}
    m.update(over)
    return m

def make_profile(**over):
    p = RunProfile(profile_id="qwen4-abliterated-ud-v1", model_digest=PROFILE_DIGEST,
                   quant="Q4_K_M", context_tokens=4096, required_files=("model.gguf",),
                   tokenizer="tokenizer.json", template="chatml", adapter_ids=("tensorfold",))
    return _replace(p, over)

def _replace(obj, over):
    from dataclasses import replace
    return replace(obj, **over) if over else obj

def make_capability(**over):
    c = HostCapability(host_class="linux-x64", adapters=("tensorfold",), disk_free_gib=100.0,
                       bandwidth_mbps=100, lan=True, onion=True, ui=True)
    return _replace(c, over)

def make_anchor(**over):
    a = {"network": "qwencoin", "block_ref": 123456, "confirmations": 12,
         "required_confirmations": 6, "reorg_policy": "standard", "reorged": False,
         "trust": "validating_node"}
    a.update(over)
    return a

def make_offer(secret, **over):
    import workers
    fields = {"schema": 1, "offer_id": "offer-1", "worker_key": "b" * 64, "onion_endpoint": ONION,
              "run_profile_id": "qwen4-abliterated-ud-v1", "adapter_id": "tensorfold",
              "adapter_version": "1", "model_digest": PROFILE_DIGEST, "tools": [], "context": 4096,
              "price": {"amount": 5, "currency": "usd"}, "payout_address": "addr-1",
              "verification_profile": "standard", "expires_at": 2_000_000_000, "concurrency": 2}
    fields.update(over)
    return workers.make_offer(secret, **fields)

def make_request(**over):
    r = {"model_digest": PROFILE_DIGEST, "context_budget": 8192, "tool_schema_tokens": 512,
         "past_turns_tokens": 1024, "output_reserve": 512, "price_ceiling": 10,
         "queue": "interactive", "verification_mode": "standard", "session_worker": None}
    r.update(over)
    return r