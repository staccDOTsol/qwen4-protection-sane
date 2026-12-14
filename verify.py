"""Four separate verification badges (R-VER-01..04). No generic 'all verified'.

catalog anchored | file verified | worker identity verified | replay verified.
Each badge states what it is NOT proof of. Replay is only earned against a
pinned determinism envelope; non-conforming backends get replay_unavailable,
never a silent pass.
"""
import hashlib
from catalog import anchor_state, leaf_included, VerifiedStore

REPLAY_FIELDS = ("adapter_build_hash", "host_class_tag", "quant", "batching",
                 "parallelism", "seed", "sampling_params")
TOLERANCE_TYPES = ("token_exact", "top_k")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def badge_catalog_anchored(manifest_digest, anchor, leaf=None, proof=None, root=None):
    """Badge 1: trusted manifest included in a Qwencoin commitment (R-VER-01).

    States: pending/confirmed/stale/reorged/unproven. Records network, block
    ref, confirmation depth, reorg policy, and the trust label. Leaf->anchor
    inclusion requires an explicit root (R-CAT-04).
    """
    state = anchor_state(anchor)
    out = {"badge": "catalog_anchored", "state": state,
           "network": anchor["network"], "block_ref": anchor["block_ref"],
           "confirmations": anchor["confirmations"], "reorg_policy": anchor["reorg_policy"],
           "trust": anchor["trust"],
           "not_proof_of": "weight provenance, safety, or what a remote worker used"}
    if leaf is not None:
        require(root is not None, "leaf inclusion requires an explicit anchor root")
        if leaf_included(leaf, root, proof or []):
            out["leaf_included"] = True
        else:
            out.update(state="unproven", leaf_included=False)
    return out

def badge_file_verified(store, manifest):
    """Badge 2: this device checked bytes against that manifest (R-VER-01)."""
    checked, bad = [], []
    for entry in manifest["entries"]:
        try:
            data = store.read(entry["sha256"])
        except (FileNotFoundError, ValueError):
            bad.append(entry["path"])
            continue
        if hashlib.sha256(data).hexdigest() != entry["sha256"] or len(data) != entry["byte_length"]:
            bad.append(entry["path"])
        else:
            checked.append(entry["path"])
    status = "file_verified" if not bad and checked else ("not_verified" if not checked else "partial")
    return {"badge": "file_verified", "status": status, "verified": checked, "failed": bad,
            "not_proof_of": "weight provenance, safety, or what a remote worker used"}

def badge_worker_identity(offer_ok, offer, membership_ok=None):
    """Badge 3: signed offer matches selected key and declared adapter/build.

    Proves authorship, not uptime, execution, or physical box identity.
    """
    ok, reason = offer_ok
    out = {"badge": "worker_identity_verified",
           "status": "worker_identity_verified" if ok else "invalid",
           "worker_key": offer.get("worker_key"), "adapter": offer.get("adapter_id"),
           "adapter_version": offer.get("adapter_version"),
           "not_proof_of": "correct execution or physical box identity"}
    if not ok:
        out["reason"] = reason
    if membership_ok is not None:
        out["membership"] = "on_record" if membership_ok else "not_on_record"
    return out

def _check_envelope(profile):
    """R-VER-03: envelope must name every pinned dimension plus a determinism
    declaration; anything else is replay_unavailable, not a silent pass."""
    missing = [f for f in REPLAY_FIELDS if f not in profile]
    require(not missing, f"determinism envelope missing {missing}")
    det = profile.get("determinism")
    require(type(det) is dict and "mode" in det, "envelope lacks determinism declaration")
    if det["mode"] == "attested":
        return "attested"
    if det["mode"] == "declared_tolerance":
        tol = det.get("tolerance")
        require(type(tol) is dict and tol.get("type") in TOLERANCE_TYPES, "invalid tolerance")
        if tol["type"] == "top_k":
            require(type(tol.get("bound")) is int and tol["bound"] > 0, "invalid top_k bound")
        return "tolerance"
    return "non_deterministic"

def badge_replay(evidence_profile, run_record, *, strong=False, signers=()):
    """Badge 4: authorized peers reran the same profile and matched evidence.

    Strong mode requires deterministic/reproducible profiles + explicit signer
    sets. Heterogeneous backends that can't meet the contract are labeled,
    not silently passed.
    """
    try:
        mode = _check_envelope(evidence_profile)
    except ValueError as err:
        return {"badge": "replay_verified", "status": "replay_unavailable", "reason": str(err),
                "not_proof_of": "silent pass for non-conforming backends"}
    if mode == "non_deterministic":
        return {"badge": "replay_verified", "status": "replay_unavailable",
                "reason": "backend_declared_non_deterministic"}
    if strong and (mode != "attested" or not signers):
        return {"badge": "replay_verified", "status": "replay_unavailable",
                "reason": "strong_mode_requires_attested_profile_and_signers"}
    mismatch = [f for f in REPLAY_FIELDS if f in run_record and run_record[f] != evidence_profile[f]]
    if mismatch:
        return {"badge": "replay_verified", "status": "replay_failed", "mismatched": mismatch}
    matched = all(f in run_record for f in REPLAY_FIELDS)
    return {"badge": "replay_verified",
            "status": "replay_verified" if matched else "replay_unavailable",
            "determinism": mode, "signers": list(signers),
            "not_proof_of": "anything beyond the pinned evidence profile"}

def four_badges():
    """The only aggregate allowed: four distinct badges, never 'all verified'."""
    return ("catalog_anchored", "file_verified", "worker_identity_verified", "replay_verified")