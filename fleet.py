#!/usr/bin/env python3
"""fleet.py: defensive substrate CLI: mode capabilities, host capability,
catalog manifest digest/validate, model fallback chain, worker offer
sign/verify, e2e seal/open, egress policy/drill, and identity resolution.
Prints exactly one JSON object; exit 2 on explicit failure.
"""
import argparse
import json
import os
import secrets
import sys
import time
from dataclasses import replace
from pathlib import Path

from adapter import REGISTRY
from catalog import manifest_digest, validate_manifest
from crypto_env import (encrypt_artifact, decrypt_artifact,
                        seal_group, open_group, GroupPolicy, derive_member_keys)
from egress import EgressPolicy, run_drill, verify_trace
from hostcap import HOST_CLASSES, probe
from identity import parse_enrolled, parse_hints, resolve, write_gate
from mode import Mode, capabilities
from models import fallback_chain
from workers import make_offer, verify_offer

def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)

def emit(obj):
    print(json.dumps(obj, sort_keys=True))

def cmd_mode(o):
    mode = Mode(o.mode)
    emit({"mode": mode.value, "capabilities": sorted(capabilities(mode)),
          "adapters": sorted(REGISTRY)})

def cmd_host(o):
    cap = probe(Path(o.path), host_class=o.host_class, adapters=tuple(o.adapters))
    emit(cap.to_dict())

def cmd_digest(o):
    manifest = validate_manifest(load_json(o.manifest))
    emit({"status": "valid", "repo_id": manifest["repo_id"],
          "manifest_digest": manifest_digest(manifest)})

def cmd_validate(o):
    manifest = validate_manifest(load_json(o.manifest))
    emit({"status": "valid", "entries": len(manifest["entries"])})

def cmd_chain(o):
    cap = probe(Path(o.path), host_class=o.host_class, adapters=tuple(o.adapters))
    if o.disk_free_gib is not None:
        cap = replace(cap, disk_free_gib=o.disk_free_gib)
    chain = fallback_chain(cap, workers=tuple(f"w{i}" for i in range(o.workers)))
    emit({"rungs": list(chain), "capability": cap.to_dict()})

def cmd_offer_sign(o):
    secret = os.environ.get(o.secret_env, "").encode()
    if not secret:
        raise ValueError(f"secret env {o.secret_env} empty or unset")
    offer = make_offer(secret, **load_json(o.json))
    if o.seal:
        # F13: signature proves origin; the transport envelope hides content
        # from onion mirrors/relays. Both compose (spec_v2 F13).
        emit(seal_envelope("worker_offer", offer, load_e2e_key(o.key_env)))
    else:
        emit(offer)

def cmd_offer_verify(o):
    secret = os.environ.get(o.secret_env, "").encode()
    if not secret:
        raise ValueError(f"secret env {o.secret_env} empty or unset")
    data = load_json(o.json)
    if str(data.get("transport", "")).startswith("qwen4-protection-e2e"):
        # F13: auto-detect a sealed transport envelope and open it first.
        data = open_envelope(data, load_e2e_key(o.key_env))["payload"]
    ok, reason = verify_offer(data, secret, int(time.time()))
    emit({"ok": ok, "reason": reason})
    if not ok:
        sys.exit(2)

E2E_TRANSPORT = "qwen4-protection-e2e/v1"
E2E_GROUP_TRANSPORT = "qwen4-protection-e2e-group/v1"
E2E_BUNDLE_TRANSPORT = "qwen4-protection-e2e-bundle/v1"
E2E_CIPHER = "chacha20-poly1305-rfc8439"
# Slots a sealed loop bundle may carry (protection.py publish hook, F13).
E2E_BUNDLE_SLOTS = ("receipts",)
E2E_ARTIFACT_TYPES = ("receipt", "prompt", "catalog_entry", "worker_offer")

def _b64decode(s):
    import base64
    try:
        return base64.b64decode(s, validate=True)
    except Exception as err:
        raise ValueError(f"invalid base64: {err}") from err

def load_e2e_key(env_name):
    """F13 operator key: 32 bytes as 64 hex chars in an env var."""
    raw = os.environ.get(env_name, "").strip()
    if len(raw) != 64:
        raise ValueError(f"e2e key env {env_name} must be 64 hex chars (32 bytes)")
    try:
        return bytes.fromhex(raw)
    except ValueError as err:
        raise ValueError(f"e2e key env {env_name} is not hex") from err

def seal_envelope(artifact_type, payload, key, group_members=None, group_required=None):
    """F13: seal a fleet artifact for onion transport. Random nonce per seal,
    carried inside the envelope so the opener needs only the operator key."""
    import base64
    if artifact_type not in E2E_ARTIFACT_TYPES:
        raise ValueError(f"unknown artifact type {artifact_type}")
    nonce = secrets.token_bytes(12)
    if group_members:
        names = [n.strip() for n in group_members.split(",") if n.strip()]
        if not names:
            raise ValueError("--group-members is empty")
        required = len(names) if group_required is None else int(group_required)
        policy = GroupPolicy(derive_member_keys(key, names), required)
        return {"transport": E2E_GROUP_TRANSPORT, "cipher": E2E_CIPHER,
                "artifact_type": artifact_type, "nonce": nonce.hex(),
                "envelope": seal_group(payload, policy, key, nonce)}
    blob = encrypt_artifact(artifact_type, payload, key, nonce)
    return {"transport": E2E_TRANSPORT, "cipher": E2E_CIPHER,
            "artifact_type": artifact_type, "nonce": nonce.hex(),
            "ciphertext": base64.b64encode(blob).decode("ascii")}

def open_envelope(envelope, key):
    """F13: open a sealed transport envelope. Raises ValueError on tamper,
    wrong key/nonce, missing threshold membership, or malformed envelope."""
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a JSON object")
    transport = str(envelope.get("transport", ""))
    artifact_type = str(envelope.get("artifact_type", ""))
    if artifact_type not in E2E_ARTIFACT_TYPES:
        raise ValueError(f"unknown artifact type {artifact_type}")
    try:
        nonce = bytes.fromhex(str(envelope.get("nonce", "")))
    except ValueError as err:
        raise ValueError("envelope nonce must be hex") from err
    if len(nonce) != 12:
        raise ValueError("envelope nonce must be 12 bytes")
    if transport == E2E_TRANSPORT:
        data = decrypt_artifact(artifact_type, _b64decode(envelope.get("ciphertext", "")), key, nonce)
        # The CLI seals JSON values (from --json), so the payload is parsed
        # back uniformly; prompt included (its payload may be any JSON).
        return {"artifact_type": artifact_type, "payload": json.loads(data.decode("utf-8"))}
    if transport == E2E_GROUP_TRANSPORT:
        inner = envelope.get("envelope", {})
        names = sorted(inner.get("member_tags", {}))
        if not names:
            raise ValueError("group envelope carries no member tags")
        # The operator key re-derives the sealed keyring; members prove
        # membership via their out-of-band member keys (threshold tags).
        policy = GroupPolicy(derive_member_keys(key, names), int(inner.get("required", 1)))
        return {"artifact_type": artifact_type,
                "payload": open_group(inner, policy, key, nonce)}
    raise ValueError(f"unknown transport {transport!r}")

def open_bundle(bundle, key):
    """Open a sealed loop bundle (F13): every slot is a standard transport
    envelope opened under its own domain AAD. Bundle-level metadata
    (generated_at, report_sha256) stays plaintext; the sealed slots hold
    fleet artifacts (receipt trail)."""
    if bundle.get("bundle") != E2E_BUNDLE_TRANSPORT:
        raise ValueError("not an e2e bundle envelope")
    artifacts = {}
    for slot in E2E_BUNDLE_SLOTS:
        if slot in bundle:
            artifacts[slot] = open_envelope(bundle[slot], key)
    return {"bundle": E2E_BUNDLE_TRANSPORT,
            "generated_at": bundle.get("generated_at"),
            "report_sha256": bundle.get("report_sha256"),
            "artifacts": artifacts}


def cmd_e2e_seal(o):
    emit(seal_envelope(o.type, load_json(o.json), load_e2e_key(o.key_env),
                       group_members=o.group_members, group_required=o.group_required))

def cmd_e2e_open(o):
    data = load_json(o.json)
    key = load_e2e_key(o.key_env)
    if isinstance(data, dict) and data.get("bundle") == E2E_BUNDLE_TRANSPORT:
        emit(open_bundle(data, key))  # sealed loop bundle (protection.py --e2e-out)
        return
    emit(open_envelope(data, key))

def cmd_egress_decide(o):
    pol = EgressPolicy(o.mode)
    d = pol.decide(o.endpoint, purpose=o.purpose, tor_down=o.tor_down)
    emit({"endpoint": o.endpoint, "kind": d.kind, "allowed": d.allowed,
          "reason": d.reason, "mode": d.mode, "tor_down": bool(o.tor_down)})
    sys.exit(0 if d.allowed else 2)

def cmd_egress_verify(o):
    res = verify_trace(Path(o.trace))
    emit(res)
    sys.exit(0 if res["verified"] else 2)

def cmd_egress_drill(o):
    res = run_drill(Path(o.trace), mode=o.mode) if o.mode else run_drill(Path(o.trace))
    emit(res)
    sys.exit(0 if res["verified"] else 2)

def cmd_identity_resolve(o):
    """F3: stable asset identities; hints join enrolled keys, IP stays a hint."""
    enrolled = parse_enrolled(load_json(o.enrolled))
    hints = parse_hints(load_json(o.hints))
    records = resolve(hints, enrolled)
    summary = {"resolved": 0, "unresolved": 0, "ambiguous": 0}
    for r in records:
        summary[r["status"]] += 1
    out = {"status": "identity_resolved", "records": records, "summary": summary}
    if o.grant_until is not None:
        now = o.now if o.now is not None else int(time.time())
        grant = type("G", (), {"valid_until": o.grant_until})()
        out["gates"] = [write_gate(r, grant, now) for r in records]
        out["gate_now"] = now
    emit(out)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("mode-capabilities", help="defensive feature set")
    p.add_argument("--mode", choices=("defen",), default="defen")
    p.set_defaults(fn=cmd_mode)

    p = sub.add_parser("host-capability", help="measured/declared host envelope (R-INV-07)")
    p.add_argument("--path", default=".")
    p.add_argument("--host-class", default=None, choices=(*HOST_CLASSES, None))
    p.add_argument("--adapters", nargs="*", default=[])
    p.set_defaults(fn=cmd_host)

    p = sub.add_parser("catalog-digest", help="domain-separated manifest digest (R-CAT-03)")
    p.add_argument("--manifest", required=True)
    p.set_defaults(fn=cmd_digest)

    p = sub.add_parser("catalog-validate", help="fail-closed manifest validation")
    p.add_argument("--manifest", required=True)
    p.set_defaults(fn=cmd_validate)

    p = sub.add_parser("models-chain", help="fallback rungs for this host (R-MODEL-03)")
    p.add_argument("--path", default=".")
    p.add_argument("--host-class", default=None)
    p.add_argument("--adapters", nargs="*", default=[])
    p.add_argument("--disk-free-gib", type=float, default=None)
    p.add_argument("--workers", type=int, default=0)
    p.set_defaults(fn=cmd_chain)

    p = sub.add_parser("offer-sign", help="sign a worker offer (R-INF-01)")
    p.add_argument("--json", required=True)
    p.add_argument("--secret-env", default="QW4_FLEET_SECRET")
    p.add_argument("--seal", action="store_true",
                   help="F13: e2e-seal the signed offer for onion transport")
    p.add_argument("--key-env", default="QW4_E2E_KEY")
    p.set_defaults(fn=cmd_offer_sign)

    p = sub.add_parser("offer-verify", help="verify a signed worker offer")
    p.add_argument("--json", required=True)
    p.add_argument("--secret-env", default="QW4_FLEET_SECRET")
    p.add_argument("--key-env", default="QW4_E2E_KEY",
                   help="F13: operator key env used when --json is a sealed envelope")
    p.set_defaults(fn=cmd_offer_verify)

    p = sub.add_parser("e2e-seal", help="F13: e2e-seal a fleet artifact for onion transport")
    p.add_argument("--type", required=True, choices=E2E_ARTIFACT_TYPES)
    p.add_argument("--json", required=True, help="artifact payload JSON file")
    p.add_argument("--key-env", default="QW4_E2E_KEY")
    p.add_argument("--group-members", default=None,
                   help="comma-separated member names -> threshold group envelope")
    p.add_argument("--group-required", type=int, default=None)
    p.set_defaults(fn=cmd_e2e_seal)

    p = sub.add_parser("e2e-open", help="F13: open an e2e-sealed fleet artifact")
    p.add_argument("--json", required=True, help="sealed transport envelope JSON file")
    p.add_argument("--key-env", default="QW4_E2E_KEY")
    p.set_defaults(fn=cmd_e2e_open)

    p = sub.add_parser("egress-decide", help="F9: onion-only egress decision for a dial")
    p.add_argument("--endpoint", required=True)
    p.add_argument("--purpose", required=True)
    p.add_argument("--mode", default="onion_only",
                   choices=("onion_only", "onion_with_lan_discovery"))
    p.add_argument("--tor-down", action="store_true")
    p.set_defaults(fn=cmd_egress_decide)

    p = sub.add_parser("egress-verify", help="F9: audit an egress trace for direct egress")
    p.add_argument("--trace", required=True)
    p.set_defaults(fn=cmd_egress_verify)

    p = sub.add_parser("egress-drill", help="F9/§14.1: Tor-down drill + no-direct-egress trace audit")
    p.add_argument("--trace", required=True)
    p.add_argument("--mode", default=None,
                   choices=("onion_only", "onion_with_lan_discovery"))
    p.set_defaults(fn=cmd_egress_drill)

    p = sub.add_parser("identity-resolve",
                       help="F3: stable asset identities; IP is a discovery hint")
    p.add_argument("--enrolled", required=True, help="JSON array of {stable_id,key}")
    p.add_argument("--hints", required=True, help="JSON array of {ip,key?,mac?}")
    p.add_argument("--grant-until", type=int, default=None,
                   help="also evaluate write_gate against a grant valid until this epoch")
    p.add_argument("--now", type=int, default=None)
    p.set_defaults(fn=cmd_identity_resolve)

    # installer-friendly: bare invocation shows defensive capabilities for this host
    o = parser.parse_args(sys.argv[1:] or ["mode-capabilities", "--mode", "defen"])
    try:
        o.fn(o)
    except (OSError, ValueError) as err:
        print(json.dumps({"status": "error", "error": str(err)}), file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())