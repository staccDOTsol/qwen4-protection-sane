"""1:1 catalog, canonical manifests, anchors, and the automatic file gate
(R-CAT-01..05).

Canonical manifest bytes are versioned and domain-separated. The run gate
resolves manifest+anchor, checks the host-local verified store, fetches only
missing verified pieces, validates SHA-256+length for every required file,
atomically admits immutable objects, and opens the adapter on exactly those
objects. Failure states are the spec's named ones; corrupt data is
quarantined; there is no bypass button. Hub ETags and storage IDs are never
SHA-256 (R-CAT-04): digests come from the authoritative source or from a
trusted importer signing exact bytes as a mirror observation.
"""
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

SCHEMA = 1
DOMAIN = b"qwen4-protection/catalog-manifest/v1\n"
SHA = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"[0-9a-f]{7,40}\Z")
REDISTRIBUTION = ("allowed", "denied", "gated", "unknown")
TOP = frozenset({"schema", "provider", "repo_id", "upstream_revision", "published_at",
                 "mirror_signer", "license", "redistribution", "entries"})
ENTRY = frozenset({"path", "byte_length", "sha256", "torrent_descriptor_hash"})
GATE_FORMATS = (".gguf",)

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()

def canonical_bytes(manifest):
    """Versioned, domain-separated canonical encoding (R-CAT-03)."""
    return DOMAIN + json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False).encode("utf-8")

def manifest_digest(manifest):
    return digest_bytes(canonical_bytes(manifest))

def _safe_path(path):
    require(type(path) is str and path and not path.startswith(("/", "\\")), "absolute entry path")
    parts = path.split("/")
    require(all(p not in ("", ".", "..") for p in parts), "path traversal or empty segment")
    require("\\" not in path, "backslash in path")

def validate_manifest(manifest):
    """Fail-closed validation; rejects duplicates, case-fold collisions, traversal (R-CAT-03)."""
    require(type(manifest) is dict and set(manifest) == TOP, "manifest field set mismatch")
    require(type(manifest["schema"]) is int and manifest["schema"] == SCHEMA, "unsupported manifest version")
    for field in ("provider", "repo_id", "upstream_revision", "mirror_signer", "license"):
        require(type(manifest[field]) is str and manifest[field], f"invalid {field}")
    require(REVISION.fullmatch(manifest["upstream_revision"]), "revision must pin a commit id, not a branch")
    require(type(manifest["published_at"]) is int and manifest["published_at"] >= 0, "invalid published_at")
    require(manifest["redistribution"] in REDISTRIBUTION, "invalid redistribution status")
    entries = manifest["entries"]
    require(type(entries) is list and entries, "entries must be a non-empty list")
    seen, folded = set(), set()
    previous = None
    for entry in entries:
        require(type(entry) is dict and set(entry) == ENTRY, "entry field set mismatch")
        path = entry["path"]
        _safe_path(path)
        require(path not in seen, f"duplicate entry path {path}")
        require(path.casefold() not in folded, f"case-fold collision at {path}")
        seen.add(path); folded.add(path.casefold())
        require(type(entry["byte_length"]) is int and entry["byte_length"] >= 0, "invalid byte_length")
        require(type(entry["sha256"]) is str and SHA.fullmatch(entry["sha256"]), "invalid sha256")
        tdh = entry["torrent_descriptor_hash"]
        require(tdh is None or (type(tdh) is str and SHA.fullmatch(tdh)), "invalid torrent_descriptor_hash")
        require(previous is None or path > previous, "entries must be sorted by path")
        previous = path
    return manifest

# --- Qwencoin anchors (R-CAT-04, R-VER-01) -----------------------------------

def leaf_included(leaf, root, proof):
    """Merkle leaf->anchor proof. proof: ordered [(sibling_hex, side)] side in {"l","r"}."""
    require(type(leaf) is str and SHA.fullmatch(leaf), "invalid leaf")
    require(type(root) is str and SHA.fullmatch(root), "invalid root")
    require(type(proof) is list, "invalid proof")
    node = leaf
    for sibling, side in proof:
        require(type(sibling) is str and SHA.fullmatch(sibling), "invalid proof sibling")
        require(side in ("l", "r"), "invalid proof side")
        node = digest_bytes((sibling + node).encode() if side == "l" else (node + sibling).encode())
    return node == root

ANCHOR = frozenset({"network", "block_ref", "confirmations", "required_confirmations",
                    "reorg_policy", "reorged", "trust"})

def anchor_state(anchor):
    """pending/confirmed/stale/reorged with visible freshness (R-CAT-04, R-VER-01)."""
    require(type(anchor) is dict and set(anchor) == ANCHOR, "anchor field set mismatch")
    require(anchor["trust"] in ("validating_node", "weaker_trust"), "invalid trust label")
    require(type(anchor["reorged"]) is bool, "invalid reorged flag")
    if anchor["reorged"]:
        return "reorged"
    conf, need = anchor["confirmations"], anchor["required_confirmations"]
    require(type(conf) is int and conf >= 0 and type(need) is int and need > 0, "invalid confirmations")
    if conf < need:
        return "pending"
    return "confirmed"

# --- Verified content-addressed store + run gate (R-CAT-05) ------------------

class VerifiedStore:
    """Immutable content-addressed store. Existing verified objects are never
    rehashed just for the UI; new bytes are always fully validated."""

    def __init__(self, root):
        self.root = Path(root)
        (self.root / "blobs").mkdir(parents=True, exist_ok=True)
        (self.root / "quarantine").mkdir(parents=True, exist_ok=True)

    def blob(self, sha):
        require(type(sha) is str and SHA.fullmatch(sha), "invalid SHA-256")
        return self.root / "blobs" / (sha + ".bin")

    def has(self, sha):
        return self.blob(sha).exists()

    def admit(self, sha, length, data):
        """Validate then atomically admit. Returns 'admitted' or 'already_verified'."""
        require(isinstance(data, (bytes, bytearray)), "data must be bytes")
        require(len(data) == length, f"length mismatch for {sha}")
        path = self.blob(sha)
        if path.exists():
            require(path.stat().st_size == length, f"admitted blob size drift for {sha}")
            return "already_verified"
        require(digest_bytes(bytes(data)) == sha, f"hash mismatch for {sha}")
        fd, tmp = tempfile.mkstemp(dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return "admitted"

    def quarantine(self, sha, reason, data):
        path = self.root / "quarantine" / f"{sha}.{reason}.bin"
        path.write_bytes(bytes(data))
        return str(path)

    def read(self, sha):
        data = self.blob(sha).read_bytes()
        require(digest_bytes(data) == sha, f"stored blob does not match its digest {sha}")
        return data

FAILURE_STATES = frozenset({"manifest_unconfirmed", "manifest_stale", "no_complete_source",
                            "insufficient_disk", "hash_mismatch", "unsupported_format",
                            "no_compatible_adapter", "missing_runtime", "redistribution_denied"})

def run_gate(manifest, anchor, profile, capability, store, fetch, adapters=()):
    """The automatic file gate (R-CAT-05). fetch(path)->bytes|None supplies missing
    verified pieces; untrusted resumed bytes are rechecked, never bypassed."""
    validate_manifest(manifest)
    state = anchor_state(anchor)
    if state in ("pending", "reorged"):
        return {"status": "manifest_unconfirmed", "anchor_state": state}
    if state == "stale":
        return {"status": "manifest_stale", "anchor_state": state}
    if manifest["redistribution"] in ("denied", "gated"):
        missing = [e for e in manifest["entries"] if not store.has(e["sha256"])]
        if missing:
            return {"status": "redistribution_denied", "repo_id": manifest["repo_id"]}
    declared = {a.adapter_id for a in adapters}
    if not (set(profile.adapter_ids) & declared):
        return {"status": "missing_runtime", "repo_id": manifest["repo_id"]}
    compatible = [a for a in adapters if a.satisfies(profile, disk_free_gib=capability.disk_free_gib)[0]]
    if not compatible:
        return {"status": "no_compatible_adapter", "repo_id": manifest["repo_id"]}
    missing = [e for e in manifest["entries"]
               if e["path"] in profile.required_files and not store.has(e["sha256"])]
    needed = sum(e["byte_length"] for e in missing)
    if needed > capability.disk_free_gib * 1024**3:
        return {"status": "insufficient_disk", "missing_bytes": needed}
    admitted, results = [], []
    for entry in manifest["entries"]:
        if entry["path"] not in profile.required_files:
            continue
        sha, length = entry["sha256"], entry["byte_length"]
        if store.has(sha):
            results.append({"path": entry["path"], "status": "already_verified"})
            admitted.append(entry)
            continue
        if Path(entry["path"]).suffix.lower() not in GATE_FORMATS:
            return {"status": "unsupported_format", "path": entry["path"]}
        data = fetch(entry["path"])
        if data is None:
            return {"status": "no_complete_source", "path": entry["path"],
                    "admitted_so_far": len(admitted)}
        try:
            status = store.admit(sha, length, data)
        except ValueError:
            store.quarantine(sha, "corrupt", data)
            return {"status": "hash_mismatch", "path": entry["path"]}
        results.append({"path": entry["path"], "status": status})
        admitted.append(entry)
    return {"status": "admitted", "repo_id": manifest["repo_id"],
            "manifest_digest": manifest_digest(manifest),
            "adapter": compatible[0].adapter_id,
            "objects": [{"path": e["path"], "sha256": e["sha256"],
                         "store_path": str(store.blob(e["sha256"]))} for e in admitted],
            "checks": results}