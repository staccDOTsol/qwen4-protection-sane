#!/usr/bin/env python3
"""Cross-platform packager for qwen4-protection-sane (multi-arch).

Builds per-target defensive artifacts from the stdlib-only Python source tree:
  linux-x64 / linux-arm64 / macos-universal -> tar.gz (POSIX sh launcher)
  windows-x64 / windows-arm64               -> zip   (cmd launcher)

Each artifact ships: bin/<launcher> + lib/qwen4-protection-sane/<allowlisted
runtime modules> + README.txt, plus a .sha256 sidecar. Two launchers ship:
the defensive protection loop (protection.py) and the substrate CLI
(fleet.py). Only modules listed in RUNTIME_MODULES are packaged so test
helpers and local scripts can never leak into shipped archives.

Byte determinism: every archive member carries fixed metadata (mtime=EPOCH,
uid/gid=0, empty names; zip date_time fixed) and the gzip stream uses a
fixed mtime, so the same source tree produces identical bytes on any builder.

Usage: python packaging/build.py --target <target> --out dist/
"""
import argparse
import gzip
import hashlib
import json
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

PRODUCT = "qwen4-protection-sane"
VERSION = "1.0.0"
# Fixed metadata epoch (matches packaging/build-deb.sh SOURCE_DATE_EPOCH).
EPOCH = 1797033600
ZIP_DATE = (1980, 1, 1, 0, 0, 0)

ROOT = Path(__file__).resolve().parent.parent

# Explicit defensive runtime module allowlist. Never use *.py globs so
# support.py, test_*.py, and local scripts cannot leak into archives.
RUNTIME_MODULES = (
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
)

TARGETS = {
    "linux-x64": "tar",
    "linux-arm64": "tar",
    "macos-universal": "tar",
    "windows-x64": "zip",
    "windows-arm64": "zip",
}

PROTECTION_LAUNCHER = """#!/bin/sh
set -eu
lib="$(dirname "$0")/../lib/qwen4-protection-sane"
exec "${QW4_PYTHON:-python3}" -I -c 'import runpy,sys; path=sys.argv.pop(1); sys.path.insert(0,path); runpy.run_path(path+"/protection.py", run_name="__main__")' "$lib" "$@"
"""

FLEET_LAUNCHER = """#!/bin/sh
set -eu
lib="$(dirname "$0")/../lib/qwen4-protection-sane"
exec "${QW4_PYTHON:-python3}" -I -c 'import runpy,sys; path=sys.argv.pop(1); sys.path.insert(0,path); runpy.run_path(path+"/fleet.py", run_name="__main__")' "$lib" "$@"
"""

WIN_LAUNCHER = """@echo off
setlocal
set "LIB=%~dp0..\\lib\\qwen4-protection-sane"
where python >nul 2>nul
if errorlevel 1 (
  echo qwen4-protection-sane: python not found on PATH >&2
  exit /b 1
)
python -I -c "import runpy,sys; path=sys.argv.pop(1); sys.path.insert(0,path); runpy.run_path(path+'/protection.py', run_name='__main__')" "%LIB%" %*
"""

WIN_FLEET_LAUNCHER = """@echo off
setlocal
set "LIB=%~dp0..\\lib\\qwen4-protection-sane"
where python >nul 2>nul
if errorlevel 1 (
  echo qwen4-fleet: python not found on PATH >&2
  exit /b 1
)
python -I -c "import runpy,sys; path=sys.argv.pop(1); sys.path.insert(0,path); runpy.run_path(path+'/fleet.py', run_name='__main__')" "%LIB%" %*
"""

README = """qwen4-protection-sane {version} ({target})

Defensive-only build of the Qwen4 Protection loop (protection.py, defen
mode with authenticated grants) plus the substrate CLI (fleet.py), bundled
as portable stdlib-only Python. No compiled code, no background services,
no sudo.

Run the launchers in bin/ as a regular user:

    {run_line}                                 defensive loop (runs until stopped)
    {run_line} --state-dir <dir> --count 1     one defensive cycle
    {run_line} version status                  spec version (offline)

Substrate CLI (capabilities, catalog, worker offers, e2e, egress, identity):

    {fleet_run_line}                           defensive capabilities for this host
    {fleet_run_line} host-capability
    {fleet_run_line} egress-drill --trace <trace.jsonl>

Default runs touch strictly the local host. Passive neighbour-table reads
(--lan-scan), inventory controllers (--controller-url), and online release
checks (--online) are strictly opt-in. Egress policy is onion-only (no
clearnet fallback, Tor-down drill included).

Requires Python 3.10+ on PATH (POSIX: python3, overridable via QW4_PYTHON).
The protection loop requires a POSIX host (macOS/Linux); the substrate CLI
runs anywhere (on Windows the loop exits 2 with a clean JSON error).
The launcher manages only files under the state dir. See SPEC.md in the
source repo: https://github.com/staccDOTsol/qwen4-protection-sane
"""


def runtime_modules():
    """Return the explicit allowlist of sane runtime modules (fail-closed)."""
    mods = []
    missing = []
    for name in RUNTIME_MODULES:
        p = ROOT / name
        if not p.is_file():
            missing.append(name)
        else:
            mods.append(p)
    if missing:
        raise SystemExit(
            f"missing allowlisted runtime modules: {', '.join(missing)}"
        )
    return mods


def stage_dir(target):
    root = Path(tempfile.mkdtemp(prefix="qwen4-pack-"))
    base = root / f"{PRODUCT}-{VERSION}-{target}"
    (base / "bin").mkdir(parents=True)
    (base / "lib" / PRODUCT).mkdir(parents=True)
    return root, base


def write_posix(base, target):
    """Write both POSIX launchers; return (run_line, fleet_run_line, execs)."""
    execs = set()
    for name, script in ((PRODUCT, PROTECTION_LAUNCHER),
                         ("qwen4-fleet", FLEET_LAUNCHER)):
        launcher = base / "bin" / name
        launcher.write_text(script, encoding="utf-8", newline="\n")
        launcher.chmod(
            launcher.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        execs.add(launcher.relative_to(base.parent).as_posix())
    run = f"bin/{PRODUCT}"
    fleet_run = "bin/qwen4-fleet"
    (base / "README.txt").write_text(
        README.format(version=VERSION, target=target, run_line=run,
                      fleet_run_line=fleet_run), encoding="utf-8")
    return run, fleet_run, execs


def write_windows(base, target):
    """Write both cmd launchers; return (run_line, fleet_run_line, execs)."""
    execs = set()
    for name, script in ((f"{PRODUCT}.cmd", WIN_LAUNCHER),
                         ("qwen4-fleet.cmd", WIN_FLEET_LAUNCHER)):
        launcher = base / "bin" / name
        launcher.write_text(script, encoding="utf-8", newline="\r\n")
        execs.add(launcher.relative_to(base.parent).as_posix())
    run = f"bin\\{PRODUCT}.cmd"
    fleet_run = "bin\\qwen4-fleet.cmd"
    (base / "README.txt").write_text(
        README.format(version=VERSION, target=target, run_line=run,
                      fleet_run_line=fleet_run), encoding="utf-8")
    return run, fleet_run, execs


def add_modules(base):
    lib = base / "lib" / PRODUCT
    for mod in runtime_modules():
        (lib / mod.name).write_bytes(mod.read_bytes())
    staged = {p.name for p in lib.iterdir()}
    expected = set(RUNTIME_MODULES)
    if staged != expected:
        raise SystemExit(
            f"staged modules mismatch: extra={sorted(staged - expected)} "
            f"missing={sorted(expected - staged)}"
        )


def _tarinfo(base, path, execs):
    # POSIX separators ALWAYS: building on Windows must not leak backslashes
    # into tar names (POSIX tar would extract flat '\\'-named files).
    rel = path.relative_to(base.parent).as_posix()
    info = tarfile.TarInfo(rel)
    info.mtime = EPOCH
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if path.is_dir():
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
    else:
        info.type = tarfile.REGTYPE
        info.mode = 0o755 if rel in execs else 0o644
        info.size = path.stat().st_size
    return info


def build_tar(base, out_path, execs):
    with open(out_path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                           mtime=EPOCH, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
                for p in sorted(base.rglob("*")):
                    info = _tarinfo(base, p, execs)
                    if info.isfile():
                        with p.open("rb") as fh:
                            tf.addfile(info, fh)
                    else:
                        tf.addfile(info)


def build_zip(base, out_path, execs):
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(base.rglob("*")):
            if p.is_dir():
                continue
            rel = str(p.relative_to(base.parent)).replace("\\", "/")
            info = zipfile.ZipInfo(rel, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # unix mode bits in external_attr everywhere
            info.external_attr = ((0o755 if rel in execs else 0o644) << 16)
            zf.writestr(info, p.read_bytes())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, choices=sorted(TARGETS))
    ap.add_argument("--out", default="dist")
    args = ap.parse_args()
    kind = TARGETS[args.target]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    root, base = stage_dir(args.target)
    try:
        if kind == "tar":
            run, fleet_run, execs = write_posix(base, args.target)
        else:
            run, fleet_run, execs = write_windows(base, args.target)
        add_modules(base)
        name = f"{PRODUCT}_{VERSION}_{args.target}" + (
            ".tar.gz" if kind == "tar" else ".zip")
        artifact = out / name
        if kind == "tar":
            build_tar(base, artifact, execs)
        else:
            build_zip(base, artifact, execs)
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        sidecar = out / (name + ".sha256")
        sidecar.write_text(f"{digest}  {name}\n", encoding="utf-8", newline="\n")
        print(json.dumps({"status": "packed", "target": args.target,
                          "version": VERSION, "modules": len(RUNTIME_MODULES),
                          "artifact": str(artifact), "sha256": digest},
                         sort_keys=True))
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
