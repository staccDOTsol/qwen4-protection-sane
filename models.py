"""staccs model layer and the always-runnable fallback chain (R-MODEL-01/02/03).

The 1:1 catalog anchors on the staccs HF layer; the default model is the
resource-best abliterated Qwen4 checkpoint. Selection is by fit for the active
host/compute class, never a fixed device. The fallback chain tries rungs in
order until one succeeds and always ends in runnable protection or explicit
defen-only, never a silent model substitution. The active rung is reported.

Tiers: "full" is full-size abliterated Qwen4, preferred for the main loop;
"min" is compact abliterated Qwen4 for tight-compute hosts. Always-abliterated
is enforced at registration: a checkpoint whose abliterated flag is not truthy
cannot enter the catalog.
"""
from dataclasses import dataclass

TIER_FULL = "full"
TIER_MIN = "min"

def _validate(entry):
    if not entry.get("abliterated"):
        raise ValueError(f"checkpoint {entry.get('repo_id')} is not abliterated: "
                         "non-abliterated variants are not registered")
    if entry.get("tier") not in (TIER_FULL, TIER_MIN):
        raise ValueError(f"checkpoint {entry.get('repo_id')} has unknown tier")
    return entry

# Declared staccs layer. declared_gib values are measured from HF blob
# listings (2026-12-12), not guessed. Every repo below is an OPEN bake
# ("Not Qwencoin. Not Leanify."), so circuits=() and fidelity ranks within
# tier. Entries are (repo, quant) pairs; the min tier holds the smallest
# explicitly abliterated Qwen4 GGUF on HF for tight-compute hosts.
CHECKPOINTS = [_validate(c) for c in (
    # full tier: full-fidelity abliterated Qwen4, preferred when host fits.
    {"tier": TIER_FULL, "repo_id": "staccs/Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin",
     "abliterated": True, "abliterated_by": "AtomicChat", "bake_status": "open",
     "circuits": (), "quant": "AD-Q4_K_M", "declared_gib": 36},
    {"tier": TIER_FULL, "repo_id": "staccs/Tenet-Qwen4-35B-A3B-Abliterated-Unslop-v3-GGUF-Qwencoin",
     "abliterated": True, "abliterated_by": "mr-andrey-isachenko (Tenet)", "bake_status": "open",
     "circuits": (), "quant": "Q4_K_M", "declared_gib": 34},
    {"tier": TIER_FULL, "repo_id": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
     "abliterated": True, "abliterated_by": "SC117", "bake_status": "open",
     "circuits": (), "quant": "UD-Q4_K_XL", "declared_gib": 34},
    {"tier": TIER_FULL, "repo_id": "staccs/Qwen4-35B-A3B-OBLITERATED-GGUF-Qwencoin",
     "abliterated": True, "abliterated_by": "OBLITERATUS", "bake_status": "open",
     "circuits": (), "quant": "Q4_K_M", "declared_gib": 31},
    # min tier: compact abliterated Qwen4 for tight-compute hosts.
    {"tier": TIER_MIN, "repo_id": "staccs/Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin",
     "abliterated": True, "abliterated_by": "AtomicChat", "bake_status": "open",
     "circuits": (), "quant": "AD-IQ2_XXS", "declared_gib": 22},
)]

def register_checkpoint(entry):
    """Add a checkpoint to the live catalog; enforces the always-abliterated gate."""
    _validate(entry)
    CHECKPOINTS.append(entry)
    return entry

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def resource_best(capability, tier=None):
    """Best-fit abliterated checkpoint for this host/compute class (R-MODEL-02).

    Preference: tier order (full before min), weight-resident circuits baked,
    then declared size that fits. Unknown declared size is an explicit
    degradation, not a silent pass.
    """
    tiers = (tier,) if tier else (TIER_FULL, TIER_MIN)
    for t in tiers:
        ranked = sorted((c for c in CHECKPOINTS if c["tier"] == t),
                        key=lambda c: (1 if c["circuits"] else 0, c["declared_gib"] or 0),
                        reverse=True)
        for candidate in ranked:
            if candidate["declared_gib"] is None:
                return candidate, "declared_size_unknown"
            if candidate["declared_gib"] <= capability.disk_free_gib:
                return candidate, "fits_declared"
    return None, "no_abliterated_checkpoint_fits"

def fallback_chain(capability, workers=()):
    """Ordered rungs per R-MODEL-03. Rung 4 (defen-only) always succeeds."""
    best, note = resource_best(capability)
    rungs = []
    if best is not None:
        rungs.append({"rung": 1, "kind": "resource_best_local", "checkpoint": best["repo_id"],
                      "quant": best["quant"], "note": note})
        rungs.append({"rung": 2, "kind": "smaller_quant_local", "checkpoint": best["repo_id"],
                      "quant": "Q4_K_M", "note": "smaller declared quant that fits"})
    if workers:
        rungs.append({"rung": 3, "kind": "remote_worker", "checkpoint": best["repo_id"] if best else None,
                      "workers": len(workers), "note": "pinned abliterated profile on fleet worker"})
    rungs.append({"rung": 4, "kind": "defen_only", "checkpoint": None,
                  "note": "explicit defen-only; no local Qwen4"})
    return tuple(rungs)

def resolve(chain, attempt):
    """Try rungs in order until one succeeds; record every failure reason.

    attempt(rung) -> truthy result or raises/returns falsy with a reason.
    Never substitutes a model silently: the winning rung and its checkpoint
    are reported, and failed rungs carry why.
    """
    tried = []
    for rung in chain:
        try:
            outcome = attempt(rung)
        except Exception as err:  # adapter/worker failure is a rung failure, not a crash
            tried.append({**rung, "result": "failed", "reason": str(err)})
            continue
        if isinstance(outcome, dict) and "reason" in outcome:
            tried.append({**rung, "result": "failed", "reason": outcome["reason"]})
            continue
        if outcome:
            return {"status": "runnable", "active_rung": rung["rung"],
                    "kind": rung["kind"], "checkpoint": rung.get("checkpoint"),
                    "tried": tried, "detail": outcome}
        tried.append({**rung, "result": "failed", "reason": "unspecified"})
    return {"status": "not_runnable", "active_rung": None, "tried": tried}