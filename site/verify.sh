#!/usr/bin/env sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
LOG="${1:-site/p-h1-drift-revert.jsonl}"
MANIFEST="${2:-site/p-h1-drift-SHA256SUMS}"
python3 - "$LOG" "$MANIFEST" <<'PY'
import hashlib, json, sys
from pathlib import Path

log_path = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
lines = log_path.read_text(encoding="utf-8").splitlines()
meta = json.loads(lines[0])
assert meta.get("kind") == "meta"
trials = [json.loads(ln) for ln in lines[1:] if json.loads(ln).get("kind") == "trial"]
lat = sorted(t["detection_to_revert_ms"] for t in trials)
n = len(lat)
mid = n // 2
median = lat[mid] if n % 2 else (lat[mid - 1] + lat[mid]) / 2.0
missed = sum(1 for t in trials if t.get("missed"))
assert meta["trials"] == n, (meta["trials"], n)
assert meta["missed"] == missed, (meta["missed"], missed)
assert abs(meta["median_detection_to_revert_ms"] - round(median, 3)) < 0.001
assert meta["max_detection_to_revert_ms"] == round(max(lat), 3)
for line in manifest_path.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    digest, name = line.split(None, 1)
    data = Path(name).read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != digest:
        raise SystemExit(f"hash mismatch for {name}")
print(json.dumps({"verified": True, "trials": n, "median_ms": round(median, 3),
                  "max_ms": round(max(lat), 3), "missed": missed}, sort_keys=True))
PY