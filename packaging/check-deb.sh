#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
arch=${1:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}
testroot=$(mktemp -d)
trap 'rm -rf "$testroot"' EXIT HUP INT TERM
sh packaging/build-deb.sh "$testroot/artifact" "$arch"
(cd "$testroot/artifact"; sha256sum -c ./*.deb.sha256)
dpkg-deb -x "$testroot"/artifact/*.deb "$testroot/extracted"
# Snapshot the shipped payload BEFORE running launchers: running them makes
# python write __pycache__ next to the modules (-I ignores PYTHONDONTWRITEBYTECODE).
ls -A "$testroot/extracted/usr/lib/qwen4-protection-sane" > "$testroot/modules.txt"
prog="$testroot/extracted/usr/bin/qwen4-protection-sane"
fleet="$testroot/extracted/usr/bin/qwen4-fleet"
state="$testroot/state"
"$fleet" > "$testroot/fleet.json"
"$prog" --state-dir "$state" --count 1 > "$testroot/first.json"
chmod 666 "$state/settings.json"
"$prog" --state-dir "$state" --count 2 --interval 0.05 > "$testroot/repaired.jsonl"
python3 - "$testroot" <<'PY'
import json, stat, sys
from pathlib import Path

root = Path(sys.argv[1])
expected_modules = {
    "actions.py",
    "adapter.py",
    "catalog.py",
    "crypto_env.py",
    "daemon.py",
    "egress.py",
    "fleet.py",
    "hostcap.py",
    "identity.py",
    "inventory.py",
    "lan.py",
    "mode.py",
    "models.py",
    "nashism.py",
    "pilot.py",
    "protection.py",
    "ratios.py",
    "scope.py",
    "verify.py",
    "version.py",
    "workers.py",
}
actual_modules = set((root / "modules.txt").read_text().split())
assert actual_modules == expected_modules, (
    f"module allowlist mismatch: extra={sorted(actual_modules - expected_modules)} "
    f"missing={sorted(expected_modules - actual_modules)}"
)

fleet = json.loads((root / "fleet.json").read_text())
assert fleet.get("mode") == "defen", f"unexpected fleet mode: {fleet}"

first = json.loads((root / "first.json").read_text())
assert first.get("mode") == "defen", f"unexpected loop mode: {first}"
repaired, second = map(json.loads, (root / "repaired.jsonl").read_text().splitlines())
setting = lambda r: r["scope"]["managed"]["settings.json"]
assert setting(first)["status"] == "verified"
assert [c["status"] for c in setting(repaired)["checks"]] == ["fixed_verified", "fixed_verified"]
assert [c["status"] for c in setting(second)["checks"]] == ["pass", "pass"]
assert stat.S_IMODE((root / "state/settings.json").stat().st_mode) == 0o600
assert not (root / "extracted/usr/lib/systemd").exists()
assert repaired["paid_operations"] == 0
PY
echo "PASS Debian package integrity, module allowlist, and extracted-launcher smoke test"
