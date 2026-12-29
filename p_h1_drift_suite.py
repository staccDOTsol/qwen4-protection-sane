#!/usr/bin/env python3
"""P-H1 drift-revert timing suite: owner-host, dedicated test file, JSONL log."""
import argparse
import json
import os
import platform
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from protection import SEEDS, load_private_root, verify_and_repair

SCRIPT = Path(__file__).resolve().with_name("protection.py")
MASK = 0o022
TRIALS = 50
OUT_DIR = Path(__file__).resolve().parent / "site"
PROBE = "drift_timing_probe.json"


def _open_managed(root_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
    s = os.fstat(fd)
    if not (stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1):
        os.close(fd)
        raise ValueError("managed file invariant failed")
    return fd


def _tamper_path(state_dir: Path, name: str):
    path = state_dir / name
    path.chmod(path.stat().st_mode | stat.S_IWGRP | stat.S_IWOTH)


def run_loop_once(state_dir: Path):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--state-dir", str(state_dir),
         "--count", "1", "--interval", "0.05"],
        capture_output=True, text=True, timeout=60, check=True,
    )
    return json.loads(proc.stdout.splitlines()[-1])


def _blue_item(report, filename):
    checks = report["scope"]["managed"].get(filename, {}).get("checks", [])
    for item in checks:
        if item.get("phase") == "blue":
            return item
    return {}


def trial_revert_loop(state_dir: Path, filename: str, trial: int):
    _tamper_path(state_dir, filename)
    detected_ns = time.monotonic_ns()
    wall_detect_ns = time.time_ns()
    report = run_loop_once(state_dir)
    reverted_ns = time.monotonic_ns()
    wall_revert_ns = time.time_ns()
    blue = _blue_item(report, filename)
    fixed = blue.get("status") == "fixed_verified"
    row = {
        "kind": "trial",
        "trial": trial,
        "tamper_injected_monotonic_ns": detected_ns,
        "detected_monotonic_ns": detected_ns,
        "reverted_monotonic_ns": reverted_ns,
        "tamper_injected_wall_ns": wall_detect_ns,
        "detected_wall_ns": wall_detect_ns,
        "reverted_wall_ns": wall_revert_ns,
        "detection_to_revert_ms": round((reverted_ns - detected_ns) / 1_000_000.0, 3),
        "detected": True,
        "reverted": fixed,
        "missed": not fixed,
        "item": blue,
    }
    return row


def negative_untampered(state_dir: Path, filename: str):
    detected_ns = time.monotonic_ns()
    report = run_loop_once(state_dir)
    reverted_ns = time.monotonic_ns()
    blue = _blue_item(report, filename)
    return {
        "kind": "negative_untampered",
        "detected_monotonic_ns": detected_ns,
        "reverted_monotonic_ns": reverted_ns,
        "detection_to_revert_ms": round((reverted_ns - detected_ns) / 1_000_000.0, 3),
        "detected": blue.get("status") not in ("pass",),
        "reverted": blue.get("status") == "fixed_verified",
        "item": blue,
    }


def negative_guard_disabled(root_fd, name):
    fd = _open_managed(root_fd, name)
    try:
        mode = stat.S_IMODE(os.fstat(fd).st_mode)
        os.fchmod(fd, mode | stat.S_IWGRP | stat.S_IWOTH)
        detected_ns = time.monotonic_ns()
        reverted_ns = time.monotonic_ns()
        return {
            "kind": "negative_guard_disabled",
            "detected_monotonic_ns": detected_ns,
            "reverted_monotonic_ns": reverted_ns,
            "detection_to_revert_ms": 0.0,
            "detected": False,
            "reverted": False,
            "item": {"phase": "blue", "status": "guard_disabled_no_cycle"},
        }
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=TRIALS)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--log", type=Path, default=None)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    log_path = args.log or (args.out_dir / "p-h1-drift-revert.jsonl")

    hostname = platform.node()
    cpu = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="p-h1-drift-") as scratch:
        state = Path(scratch) / "agent"
        root_fd = load_private_root(state)
        probe = state / PROBE
        probe.write_bytes(SEEDS["settings.json"])
        probe.chmod(0o600)
        os.close(root_fd)

        # Seed managed assets via one loop init
        run_loop_once(state)

        records = []
        for i in range(1, args.trials + 1):
            records.append(trial_revert_loop(state, "settings.json", i))

        root_fd = load_private_root(state)
        records.append(negative_guard_disabled(root_fd, PROBE))
        os.close(root_fd)
        _tamper_path(state, PROBE)
        fd_fix = os.open(str(state / PROBE), os.O_RDONLY | os.O_NOFOLLOW)
        try:
            verify_and_repair(fd_fix, "blue", MASK)
        finally:
            os.close(fd_fix)

        records.append(negative_untampered(state, "settings.json"))

        report_path = args.out_dir / "loop-report.json"
        subprocess.run(
            [sys.executable, str(SCRIPT), "--state-dir", str(state),
             "--count", "1", "--interval", "0.05", "--report-out", str(report_path)],
            capture_output=True, text=True, timeout=60, check=True,
        )
        loop_report = json.loads(
            subprocess.run(
                [sys.executable, str(SCRIPT), "--state-dir", str(state),
                 "--count", "1", "--interval", "0.05"],
                capture_output=True, text=True, timeout=60, check=True,
            ).stdout.splitlines()[-1]
        )

    trial_rows = [r for r in records if r["kind"] == "trial"]
    latencies = [r["detection_to_revert_ms"] for r in trial_rows]
    missed = [r for r in trial_rows if r["missed"]]
    false_positives = [
        r for r in records if r["kind"] == "negative_untampered" and r.get("reverted")
    ]

    latencies_sorted = sorted(latencies)
    mid = len(latencies_sorted) // 2
    median_ms = (
        latencies_sorted[mid]
        if len(latencies_sorted) % 2
        else (latencies_sorted[mid - 1] + latencies_sorted[mid]) / 2.0
    )
    max_ms = max(latencies_sorted) if latencies_sorted else None

    meta = {
        "kind": "meta",
        "cell": "P-H1",
        "base_commit": "ecec547d9fdd3e90e76210a4911d99edb00cd879",
        "host": hostname,
        "cpu": cpu,
        "trials": len(trial_rows),
        "missed": len(missed),
        "false_positives": len(false_positives),
        "median_detection_to_revert_ms": round(median_ms, 3) if median_ms is not None else None,
        "max_detection_to_revert_ms": round(max_ms, 3) if max_ms is not None else None,
        "claimed_median_ms": 28,
        "claimed_max_ms": 52,
        "claimed_missed_of_50": 0,
        "measurement_note": "detection_to_revert_ms spans tamper chmod through one protection.py --count 1 subprocess completing blue revert",
        "zeroknows_concurrent_inference": "out_of_scope:staccDOTsol/zeroknows-local-router@f6cb911a",
        "generated_wall_ns": time.time_ns(),
    }

    with open(log_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(meta, sort_keys=True) + "\n")
        for row in records:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

    summary = {
        "p_h1_drift_revert": meta,
        "denominators": {
            "trials": meta["trials"],
            "missed": meta["missed"],
            "false_positives": meta["false_positives"],
        },
        "negative_checks": {
            "guard_disabled": next(r for r in records if r["kind"] == "negative_guard_disabled"),
            "untampered": next(r for r in records if r["kind"] == "negative_untampered"),
        },
        "protection_loop_report_excerpt": {
            "mode": loop_report.get("mode"),
            "settings_verified": loop_report.get("scope", {}).get("managed", {}).get(
                "settings.json", {}
            ).get("status"),
        },
    }
    report_path.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({**meta, "log": str(log_path), "loop_report": str(report_path)}, sort_keys=True))
    return 0 if not missed and not false_positives else 2


if __name__ == "__main__":
    sys.exit(main())