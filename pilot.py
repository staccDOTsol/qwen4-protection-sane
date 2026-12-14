#!/usr/bin/env python3
"""User-local defensive posture monitor. No external traffic or host changes."""
import argparse, ctypes, hashlib, json, os, platform, re, stat, subprocess, sys, tempfile, time
from pathlib import Path

MAX = 65536
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CHECKS = {
    "firewall": "Review the OS firewall in its settings.",
    "disk_encryption": "Review disk encryption and recovery-key backups in OS settings.",
    "aslr": "Review kernel ASLR configuration against your distribution baseline.",
    "home_permissions": "Review write permissions on your home directory.",
}
SEVERITIES = {"info", "low", "medium", "high"}

def require(pred, msg):
    if not pred:
        raise ValueError(msg)

def decode(data):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    try:
        return json.loads(data, object_pairs_hook=unique)
    except RecursionError as err:
        raise ValueError("JSON nested too deeply") from err

def read(path):
    with path.open("rb") as fh:
        data = fh.read(MAX + 1)
    require(len(data) <= MAX, "record exceeds size limit")
    return data

def digest(data):
    return hashlib.sha256(data).hexdigest()

def parse(data):
    require(len(data) <= MAX, "record exceeds size limit")
    p = decode(data)
    require(type(p) is dict and set(p) == {"schema", "version", "checks"}, "unexpected feed shape")
    require(type(p["schema"]) is int and p["schema"] == 1, "unsupported schema")
    require(type(p["version"]) is int and 1 <= p["version"] <= 2**53 - 1, "invalid version")
    require(type(p["checks"]) is dict and 0 < len(p["checks"]) <= len(CHECKS), "invalid checks")
    for key, value in p["checks"].items():
        require(key in CHECKS and isinstance(value, str) and value in SEVERITIES, "unknown check or severity")
    return p

def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

class Store:
    def __init__(self, root):
        self.root = root
        self.pointer = root / "state.json"

    def blob(self, h):
        require(type(h) is str and DIGEST.fullmatch(h), "invalid SHA-256")
        return self.root / "blobs" / (h + ".json")

    def stage(self, data):
        p = parse(data)
        h = digest(data)
        atomic(self.blob(h), data)
        return {"version": p["version"], "sha256": h, "status": "staged_not_active"}

    def state(self):
        try:
            p = decode(read(self.pointer))
        except FileNotFoundError:
            return {"active": None, "previous": None, "watermark": 0}
        require(type(p) is dict and set(p) == {"active", "previous", "watermark"}, "invalid promotion state")
        require(type(p["watermark"]) is int and 1 <= p["watermark"] <= 2**53 - 1, "invalid watermark")
        for key in ("active", "previous"):
            require(p[key] is None or (type(p[key]) is str and DIGEST.fullmatch(p[key])), "invalid state digest")
        require(p["active"] is not None, "missing active pointer")
        return p

    def verified(self, h):
        data = read(self.blob(h))
        require(digest(data) == h, "content does not match pinned SHA-256")
        return parse(data)

    def active(self):
        try:
            s = self.state()
        except (ValueError, OSError):
            return "builtin_invalid_state", BUILTIN, None
        for key in ("active", "previous"):
            if s[key] is not None:
                try:
                    p = self.verified(s[key])
                    v = p["version"]
                    require(v == s["watermark"] if key == "active" else v < s["watermark"], "version mismatch")
                    return key, p, s[key]
                except (ValueError, OSError):
                    continue
        return ("builtin_invalid_active" if s["watermark"] else "builtin"), BUILTIN, None

    def promote(self, h):
        # OS-held lock: process crashes do not leave a permanent lock.
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (self.root / ".lock").open("a+b") as lock:
            if os.name == "nt":
                import msvcrt
                if lock.tell() == 0:
                    lock.write(b"\0")
                    lock.flush()
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                p = self.verified(h)
                s = self.state()
                require(p["version"] > s["watermark"], "rollback or replay rejected")
                _, _, last = self.active()
                atomic(self.pointer, json.dumps({
                    "active": h, "previous": last, "watermark": p["version"]
                }, sort_keys=True).encode())
            finally:
                if os.name == "nt":
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(lock, fcntl.LOCK_UN)
        return {"status": "active", "version": p["version"], "sha256": h}

BUILTIN = {"version": 0, "checks": {"firewall": "high", "disk_encryption": "medium", "aslr": "medium", "home_permissions": "medium"}}

def probe(command):
    try:
        p = subprocess.run(command, capture_output=True, text=True, timeout=5, check=False, errors="replace")
        return p.stdout.lower() if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""

def result(status, evidence):
    return {"status": status, "evidence": evidence}

def observes(system, check):
    if check == "home_permissions" and system in {"Linux", "Darwin"}:
        writable = bool(stat.S_IMODE(Path.home().stat().st_mode) & 0o022)
        return result("review" if writable else "pass", "group/other write bit " + ("set" if writable else "clear"))
    if check == "aslr" and system == "Linux":
        value = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
        return result("pass" if value == "2" else "review", "randomize_va_space=" + value if value in {"0", "1", "2"} else "nonstandard value")
    if check == "disk_encryption" and system == "Darwin":
        out = probe(["/usr/bin/fdesetup", "status"])
        if "filevault is on" in out:
            return result("pass", "FileVault on")
        if "filevault is off" in out:
            return result("review", "FileVault off")
    if check == "firewall" and system == "Darwin":
        out = probe(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        if "enabled" in out:
            return result("pass", "macOS application firewall enabled")
        if "disabled" in out:
            return result("review", "macOS application firewall disabled")
    if check == "firewall" and system == "Windows":
        # Use the OS-provided system directory, not a user environment variable or PATH.
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if 0 < n < len(buf):
            exe = str(Path(buf.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe")
            out = probe([exe, "-NoProfile", "-NonInteractive", "-Command",
                         "$ErrorActionPreference='Stop'; $p=@(Get-NetFirewallProfile); if($p.Count -ne 3){exit 1}; if(@($p | Where-Object {-not $_.Enabled}).Count){'CH_REVIEW'}else{'CH_PASS'}"])
            if out.strip() in {"ch_review", "ch_pass"}:
                passed = out.strip() == "ch_pass"
                return result("pass" if passed else "review", "all Windows firewall profiles enabled" if passed else "a Windows firewall profile is disabled")
    return result("unknown", "not observable by this pilot on this host")

def scan(store):
    system = platform.system()
    source, policy, h = store.active()
    checks = {}
    for key, severity in sorted(policy["checks"].items()):
        try:
            v = observes(system, key)
        except (OSError, ValueError):
            v = result("unknown", "native posture signal unavailable")
        checks[key] = dict(v, severity=severity, recommended_review=CHECKS[key] if v["status"] == "review" else None)
    return {"source": source, "version": policy["version"], "sha256": h, "platform": system, "checks": checks}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state-dir", type=Path, default=Path.home() / ".qwen4-protection-pilot")
    sub = p.add_subparsers(dest="verb", required=True)
    sub.add_parser("scan")
    w = sub.add_parser("watch", help="foreground periodic scan; does not install persistence")
    w.add_argument("--interval", type=int, default=300)
    w.add_argument("--count", type=int, default=0, help="0 means until interrupted")
    sub.add_parser("status")
    s = sub.add_parser("stage")
    s.add_argument("file", type=Path)
    a = sub.add_parser("promote")
    a.add_argument("--trusted-sha256", required=True, help="exact SHA-256 from an independent trusted source")
    o = p.parse_args(argv)
    store = Store(o.state_dir)
    def emit(value):
        print(json.dumps(value, sort_keys=True), flush=True)
    try:
        if o.verb == "scan":
            emit(scan(store))
        elif o.verb == "watch":
            require(1 <= o.interval <= 86400 and o.count >= 0, "invalid interval or count")
            last, ticks = None, 0
            while o.count == 0 or ticks < o.count:
                now = scan(store)
                if now != last:
                    emit(now)
                last, ticks = now, ticks + 1
                if o.count == 0 or ticks < o.count:
                    time.sleep(o.interval)
        elif o.verb == "status":
            source, policy, h = store.active()
            emit({"source": source, "version": policy["version"], "sha256": h})
        elif o.verb == "stage":
            emit(store.stage(read(o.file)))
        elif o.verb == "promote":
            emit(store.promote(o.trusted_sha256))
        return 0
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError) as err:
        emit({"status": "rejected", "error": str(err)})
        return 2

if __name__ == "__main__":
    sys.exit(main())
