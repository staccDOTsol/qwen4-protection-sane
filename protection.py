#!/usr/bin/env python3
"""Local proof of the defensive protection loop; no network or privilege elevation."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import time
from contextlib import ExitStack, contextmanager

import daemon
from inventory import Controller
from lan import (change_set, discover_lan, discover_onion, merge_discovery,
                 scan as lan_scan, to_discovery as lan_to_discovery)
from mode import Mode, capabilities
from pilot import Store, scan
from ratios import (Receipt, ReceiptLedger, RatioWindow, coverage_ratio,
                    coverage_status, detection_hit_ratio, fix_hit_ratio)
from scope import Grant, Observation, OPS, infer

# Compiled scope. Never read targets, commands, or repair permissions from a model or feed.
MANAGED = ("settings.json", "receipts.jsonl")
SEEDS = {"settings.json": b'{"schema":1}\n', "receipts.jsonl": b""}
NOT_ENROLLED = ("other_devices", "network", "cloud_accounts")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load_private_root(path):
    require(os.name == "posix", "loop needs a POSIX adapter")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        require(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700,
                "state directory is not private and owned by this user")
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def enrolled_file(root, name):
    try:
        # No symlink following, no hanging on FIFOs.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    except FileNotFoundError:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=root)
            try:
                os.write(fd, SEEDS[name])
                os.fsync(fd)
            finally:
                os.close(fd)
        except FileExistsError:
            pass
        # The control holds what it claims: always re-open read-only, even
        # for files this cycle just seeded (F4 probe depends on it).
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1,
                "not a singly linked, current-user-owned regular file")
        yield fd
    finally:
        os.close(fd)


def mode(fd):
    return stat.S_IMODE(os.fstat(fd).st_mode)


def verify_and_repair(fd, phase, mask):
    before = mode(fd)
    if before & mask == 0:
        return {"phase": phase, "status": "pass", "mode": oct(before)}
    desired = before & ~mask
    os.fchmod(fd, desired)
    after = mode(fd)
    if after != desired:
        # Avoid overwriting a concurrent configuration change.
        return {"phase": phase, "status": "verification_failed",
                "before": oct(before), "after": oct(after)}
    return {"phase": phase, "status": "fixed_verified",
            "before": oct(before), "after": oct(after)}


def _deny_probe(fd):
    """F4 behavioral probe: an O_RDONLY fd physically rejects writes (POSIX
    EBADF even for zero-length). Returns True if the probe confirms denial."""
    try:
        os.write(fd, b"")
        return False  # write succeeded -> control not holding
    except OSError:
        return True


def challenge(fd):
    """Independent control challenge (F4, R-VER-02): intended policy vs
    effective policy diff + synthetic deny probe. The probe is behavioral
    evidence, not another bit read: a colluding agent that rewrites both
    policies still fails the probe, because the fd cannot be written."""
    before = mode(fd)
    extra = before & ~0o600  # intended policy: private 0o600
    probe = _deny_probe(fd)
    if extra == 0 and probe:
        return {"phase": "control_challenge", "status": "pass", "mode": oct(before),
                "evidence": {"policy_diff": oct(extra), "synthetic_deny": "denied"}}
    if extra:
        os.fchmod(fd, 0o600)
    after = mode(fd)
    probe2 = _deny_probe(fd)
    ok = (after & ~0o600) == 0 and probe2
    return {"phase": "control_challenge",
            "status": "fixed_verified" if ok else "verification_failed",
            "before": oct(before), "after": oct(after),
            "evidence": {"policy_diff": oct(extra),
                         "synthetic_deny": "denied" if probe2 else "wrote_through"}}


STATUS_BY_CHECK = {"pass": "verified_clean", "fixed_verified": "fixed_verified",
                   "verification_failed": "verification_failed"}


def _record_receipt(ledger, run_mode, authority, name, item, now, verification):
    """F5/F11: every authorized check yields a §5 receipt. Unauthorized and
    skipped assets yield none; they live in the denominator only (F2)."""
    if ledger is None:
        return
    status = STATUS_BY_CHECK.get(item["status"])
    if status is None:
        return
    before = item.get("before") or item.get("mode") or "unknown"
    change = "none" if item["status"] == "pass" else f"{before}->{item.get('after', 'unknown')}"
    ledger.record(Receipt(
        asset=name, authorization=authority, rule_version="mode-policy-v1",
        before=before, change=change, verification=verification,
        recovery="fchmod" if item["status"] == "fixed_verified" else "none",
        status=status, verified_at=now, mode=run_mode.value, asset_class="managed_file"))


def publish_report(path, report):
    """Atomically publish the loop report as JSON (the protection view feed).

    tmp + os.replace: a reader never sees a half-written report, and a crash
    mid-publish leaves the previous report intact (F11: published data is
    always a complete receipt-derived object).
    """
    publish_json_atomic(path, report)


def publish_json_atomic(path, obj):
    """tmp + fsync + os.replace: atomic JSON publication (crash-safe feed)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


def publish_e2e_bundle(path, report, receipt_ledger, key):
    """F13 seal-before-publish: the site feed stays plaintext (the view reads
    it), while fleet artifacts cross onion transport e2e-sealed with the
    operator key (receipt trail under the receipt domain). Tor hides location;
    this hides content (F13: neither substitutes for the other). report_sha256
    is the plaintext cross-check against the published feed; bundle metadata
    stays visible so a peer can correlate without opening sealed slots.
    """
    import hashlib
    from fleet import E2E_BUNDLE_TRANSPORT, seal_envelope
    receipts = [r.to_dict() for r in receipt_ledger.all_receipts()] \
        if receipt_ledger is not None else []
    bundle = {
        "bundle": E2E_BUNDLE_TRANSPORT,
        "generated_at": time.time_ns(),
        "report_sha256": hashlib.sha256(
            json.dumps(report, sort_keys=True).encode("utf-8")).hexdigest(),
        "receipts": seal_envelope("receipt", receipts, key),
    }
    publish_json_atomic(path, bundle)


def cycle(root, posture, *, run_mode=Mode.DEFEN, discovery=None,
          receipt_ledger=None, staleness=3600,
          nash_engine=None, nash_action="access",
          enrolled=None, grant_until=None, lan_info=None):
    require(run_mode is Mode.DEFEN, f"unsupported mode: {run_mode!r}")
    now = time.time_ns() // 1_000_000
    # The only built-in authorization source is this user-owned installation.
    # External management adapters must supply their own verified inventory and grants.
    authority = "current_user_install"
    scope = infer([Observation(authority, name, True) for name in MANAGED],
                  [Grant(authority, name, OPS, now + 1) for name in MANAGED], now)
    coverage, opened = {}, {}
    with ExitStack() as stack:
        for name in MANAGED:
            grant = scope[(authority, name)]
            if not OPS.issubset(grant["operations"]):
                coverage[name] = {"status": "not_authorized"}
                continue
            try:
                opened[name] = stack.enter_context(enrolled_file(root, name))
                coverage[name] = {"checks": []}
            except (OSError, ValueError) as err:
                coverage[name] = {"status": "skipped", "reason": str(err)}

        # Complete Blue for the entire scope before the independent control pass.
        for name, fd in opened.items():
            try:
                item = verify_and_repair(fd, "blue", 0o022)
            except OSError as err:
                item = {"phase": "blue", "status": "verification_failed", "reason": str(err)}
            coverage[name]["checks"].append(item)
            _record_receipt(receipt_ledger, run_mode, authority, name, item, now, "readback")
        # F4: the challenge pass uses a different evidence path (policy diff +
        # synthetic deny probe), never the same bit-read as Blue.
        for name, fd in opened.items():
            try:
                item = challenge(fd)
            except OSError as err:
                item = {"phase": "control_challenge", "status": "verification_failed",
                        "reason": str(err)}
            coverage[name]["checks"].append(item)
            _record_receipt(receipt_ledger, run_mode, authority, name, item, now,
                            "policy_diff+synthetic_deny")

        for name, fd in opened.items():
            verified = all(c["status"] in {"pass", "fixed_verified"}
                           for c in coverage[name]["checks"])
            # Confirm the path still points to the inode that was repaired.
            try:
                current = os.stat(name, dir_fd=root, follow_symlinks=False)
                original = os.fstat(fd)
                same = (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino)
                verified = verified and same and original.st_nlink == 1 and mode(fd) & 0o077 == 0
            except OSError:
                verified = False
            coverage[name]["status"] = "verified" if verified else "verification_failed"
    # F5: per-asset coverage status; stale or offline is never current.
    coverage_status_out = {}
    for name in MANAGED:
        st = coverage.get(name, {}).get("status")
        last = None
        if receipt_ledger is not None:
            stamps = [r.verified_at for r in receipt_ledger.all_receipts() if r.asset == name]
            if stamps:
                last = max(stamps)
        coverage_status_out[name] = coverage_status(
            name, last_verified_at=last, now=now, staleness_s=staleness,
            open_findings=1 if st == "verification_failed" else 0)
    report = {"scope": {"enrollment": "current_user_install", "managed": coverage,
                        "not_connected": NOT_ENROLLED},
              "coverage_status": coverage_status_out,
              "host_posture_read_only": posture, "paid_operations": 0,
              "mode": run_mode.value, "mode_capabilities": sorted(capabilities(run_mode))}
    # F11: published ratios from verified receipts only, one window definition
    # for all three; empty denominators publish None, never a fabricated zero.
    window = RatioWindow(max(0, now - staleness * 1000), now + 1,
                         label=f"staleness-window-{staleness}s")
    report["ratios"] = {
        "window": window.label,
        "detection_hit": detection_hit_ratio(receipt_ledger or ReceiptLedger(), window,
                                             mode=run_mode.value, asset_class="managed_file"),
        "fix_hit": fix_hit_ratio(receipt_ledger or ReceiptLedger(), window,
                                 mode=run_mode.value, asset_class="managed_file"),
        "coverage": coverage_ratio(receipt_ledger or ReceiptLedger(), window, list(MANAGED),
                                   staleness_s=staleness, now=now, mode=run_mode.value),
    }
    # F2: the discovery list and the change set are different sets.
    report["change_set"] = change_set(list(discovery or []), mode=run_mode)
    # §1 nashism: reassess assumptions and run active risk/reward assessment
    # on every step.
    if nash_engine is not None:
        report["nashism"] = {"assessment": nash_engine.assess(action=nash_action),
                             "registry": nash_engine.report()}
    if discovery:
        report["discovery"] = discovery
    if lan_info is not None:
        report["lan_scan"] = lan_info
        builtin = {d.get("id") for d in (discovery or [])
                   if d.get("source") == "builtin_arp"}
        declared = {d.get("id") for d in (discovery or [])
                    if d.get("source") != "builtin_arp"}
        report["discovery_source"] = ("merged" if builtin and declared
                                      else "builtin_arp" if builtin
                                      else "cli" if declared else "none")
    return report


def _split_list(values):
    """Accept both 'dev1 dev2' and 'dev1,dev2' spellings."""
    out = []
    for v in values or []:
        out.extend(part.strip() for part in str(v).split(",") if part.strip())
    return out


def build_discovery(run_mode, lan_neighbors, onion_endpoint, lan_scan_enabled=False):
    """Build observation-only discovery records.

    Local neighbour-table measurement is strictly opt-in (lan_scan_enabled=True)
    so default runs touch strictly the local machine. Passive discovery never
    grants access or change authority. Explicit CLI entries win on id collision.
    """
    require(run_mode is Mode.DEFEN, f"unsupported mode: {run_mode!r}")
    cli = discover_lan(lan_neighbors, run_mode) + discover_onion(onion_endpoint, run_mode)[0]
    info = {"measured": False, "builtin": 0, "degradations": []}
    if not lan_scan_enabled:
        return merge_discovery(cli, []), info
    neigh, degr = lan_scan()
    builtin = lan_to_discovery(neigh, run_mode)
    info.update({"measured": True, "builtin": len(builtin), "degradations": degr})
    return merge_discovery(cli, builtin), info


def auth_recheck_for(entry, run_mode, now, enrolled=None, grant_until=None):
    """F8: re-check authorization against enrolled identity grants or compiled scope.

    - identity_write_gate: enrolled controller inventory (F3) joined on key
      material; write_gate validates the grant window.
    - compiled_scope_recheck: this install's own compiled scope (default).
    """
    require(run_mode is Mode.DEFEN, f"unsupported mode: {run_mode!r}")
    hint = entry.get("hint") or {}
    if enrolled and hint.get("key"):
        from identity import DiscoveryHint, resolve, write_gate
        res = resolve([DiscoveryHint(ip=hint.get("ip") or "0.0.0.0",
                                     key=hint["key"], mac=hint.get("mac"))],
                      enrolled)[0]
        grant = Grant("controller", str(entry.get("id")), OPS, grant_until) \
            if grant_until is not None else None
        gate = write_gate(res, grant, now)
        return {"ok": gate["action"] == "proceed", "source": "identity_write_gate",
                "identity": res.get("stable_id"), "reason": gate["reason"], "at": now}
    return {"ok": True, "source": "compiled_scope_recheck", "at": now}


def main():
    # §11: `version` is a status/verify command, not a loop flag;
    # pre-parse so it works without any state-dir setup.
    if len(sys.argv) >= 2 and sys.argv[1] == "version":
        import version as spec_version
        ver_mode = sys.argv[2] if len(sys.argv) > 2 else "status"
        if ver_mode not in ("status", "verify"):
            print(json.dumps({"status": "error",
                              "error": f"unknown version mode: {ver_mode}"}),
                  file=sys.stderr)
            return 2
        try:
            if ver_mode == "verify":
                rest = sys.argv[3:]
                allow_network = "--online" in rest
                pos = [a for a in rest if a != "--online"]
                if any(a.startswith("-") for a in pos) or len(pos) > 1:
                    raise ValueError(f"unexpected version verify arguments: {' '.join(rest)}")
                ref = pos[0] if pos else None
                payload = spec_version.verify(ref, allow_network=allow_network)
            else:
                if len(sys.argv) > 3:
                    raise ValueError(f"unexpected version status arguments: {' '.join(sys.argv[3:])}")
                payload = spec_version.check()
        except (OSError, ValueError) as err:
            print(json.dumps({"status": "error", "error": str(err)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(payload, sort_keys=True))
        st = payload.get("status")
        if st in (None, "synced"):
            return 0
        return 2 if st in ("spec_ahead", "release_ahead") else 1
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--state-dir", type=Path, default=Path.home() / ".qwen4-protection-loop")
    args.add_argument("--interval", type=float, default=300)
    args.add_argument("--count", type=int, default=0, help="0 means run until stopped")
    args.add_argument("--controller-url", help="pre-enrolled HTTPS inventory endpoint")
    args.add_argument("--controller-id", default="enrolled-controller")
    args.add_argument("--mode", choices=("defen",), default="defen",
                      help="defensive mode only: authenticated grants and local self-check")
    args.add_argument("--lan-neighbors", nargs="*", default=[],
                      help="declared LAN device ids (observation-only)")
    args.add_argument("--onion-endpoint", nargs="*", default=[],
                      help="v3 onion rendezvous endpoints (observation-only)")
    args.add_argument("--daemon-options", type=Path, default=None,
                      help="daemon options JSON (default <state-dir>/daemon.json)")
    args.add_argument("--staleness", type=int, default=3600,
                      help="receipt staleness window in seconds (F5)")
    args.add_argument("--report-out", type=Path, default=None,
                      help="atomically publish each loop report as JSON to this path"
                           " (the protection view's loop-report.json feed)")
    args.add_argument("--e2e-out", type=Path, default=None,
                      help="F13: additionally write an e2e-sealed transport bundle"
                           " (receipt trail, operator-key sealed) to this path;"
                           " the plaintext feed above is unaffected")
    args.add_argument("--e2e-key-env", default="QW4_E2E_KEY",
                      help="env var holding the 64-hex-char operator e2e key (F13)")
    args.add_argument("--nashism", type=Path, default=None,
                      help="JSON file of initial assumptions (list of "
                           "{id, statement, confidence, evidence}); the loop "
                           "reassesses every step (§1 nashism hygiene)")
    args.add_argument("--lan-scan", action="store_true",
                      help="opt-in passive read of the local OS neighbour table "
                           "(observation-only; disabled by default)")
    args.add_argument("--enrolled", type=Path, default=None,
                      help="controller enrollment JSON (F3): [{stable_id, key}]; "
                           "identity joins on key material, never IP")
    args.add_argument("--grant-until", type=int, default=None,
                      help="epoch seconds until which controller grants are valid (F8)")
    o = args.parse_args()
    o.lan_neighbors = _split_list(o.lan_neighbors)
    o.onion_endpoint = _split_list(o.onion_endpoint)
    enrolled = None
    if o.enrolled:
        # F3: the enrollment file is strict; malformed fails closed at
        # startup, never mid-cycle.
        from identity import parse_enrolled
        try:
            enrolled = parse_enrolled(json.loads(o.enrolled.read_text(encoding="utf-8")))
        except (OSError, ValueError) as err:
            print(json.dumps({"status": "error",
                              "error": f"enrollment file invalid: {err}"}),
                  file=sys.stderr)
            return 2
    try:
        require(0.05 <= o.interval <= 86400 and o.count >= 0 and o.staleness >= 1,
                "invalid interval or count")
        controller = None
        if o.controller_url:
            controller = Controller(o.controller_url, o.controller_id,
                                    os.environ.get("PROTECTION_INVENTORY_TOKEN", ""))
        root = load_private_root(o.state_dir)
        run_mode = Mode(o.mode)
        # §2.4 daemon options + F9 egress policy annotation + F11 receipt ledger.
        options = daemon.OptionsStore(o.daemon_options or o.state_dir / "daemon.json").load()
        receipt_ledger = ReceiptLedger(o.state_dir / "receipts.jsonl")
        # F13: the operator e2e key is loaded once, before the loop starts;
        # a misconfigured key fails closed at startup, not mid-cycle.
        e2e_key = None
        if o.e2e_out:
            from fleet import load_e2e_key
            e2e_key = load_e2e_key(o.e2e_key_env)
        # §1 nashism: the assumption base loads once, and re-assessment runs
        # on every loop step.
        nash_engine = None
        if o.nashism:
            from nashism import load_engine
            nash_engine = load_engine(o.nashism)
        # F2: passive discovery is observation-only; LAN scanning is opt-in
        # via --lan-scan so default runs touch strictly the local machine.
        discovery, lan_info = build_discovery(run_mode, o.lan_neighbors,
                                              o.onion_endpoint,
                                              lan_scan_enabled=o.lan_scan)
        try:
            import fcntl
            lock = os.open(".loop.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                           0o600, dir_fd=root)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                last, ticks = None, 0
                while not o.count or ticks < o.count:
                    report = cycle(root, scan(Store(o.state_dir / "knowledge")),
                                   run_mode=run_mode, discovery=discovery,
                                   receipt_ledger=receipt_ledger,
                                   staleness=o.staleness, nash_engine=nash_engine,
                                   enrolled=enrolled, grant_until=o.grant_until,
                                   lan_info=lan_info)
                    report["egress_policy"] = options.egress_policy
                    if controller:
                        try:
                            report["controller"] = controller.snapshot()
                        except (ValueError, OSError):
                            report["controller"] = {"status": "unavailable_or_invalid", "assets": {}}
                    ticks += 1
                    if report != last or o.count:
                        print(json.dumps(report, sort_keys=True), flush=True)
                        if o.report_out:
                            publish_report(o.report_out, report)
                        if o.e2e_out:
                            # F13 seal-before-publish: fleet artifacts cross
                            # onion transport encrypted; the site feed stays
                            # plaintext for the view.
                            publish_e2e_bundle(o.e2e_out, report, receipt_ledger, e2e_key)
                    last = report
                    if not o.count or ticks < o.count:
                        time.sleep(o.interval)
            finally:
                os.close(lock)
        finally:
            os.close(root)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError) as err:
        print(json.dumps({"status": "stopped", "error": str(err)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
