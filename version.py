"""version.py: spec version, changelog, and release-vs-spec sync verification.

Maintains a semver spec version and changelog, and verifies whether a release
tag matches the spec. Strictly offline by default: verify() never spawns
ambient CLI tools and only contacts GitHub HTTPS when explicitly opted in via
allow_network=True (or --online on the CLI).

Versioning rules (semver):
- MAJOR: breaking change to the spec contract;
- MINOR: new requirement, new capability, or new failure-mode handling;
- PATCH: clarification, typo, or example with no observable behavior change.

stdlib only; fail-closed.
"""
import json
import re
import urllib.error
import urllib.request

SPEC_VERSION = "1.0.0"

REPO_RELEASES_URL = (
    "https://api.github.com/repos/"
    "staccDOTsol/qwen4-protection-sane/releases/latest"
)

# The changelog is the record itself: newest first, one entry per released
# version. bump() refuses to run without the entry for the version it is
# about to create (a changelog-gated bump is a fail-closed bump).
VERSIONS = [
    {"version": "1.0.0", "date": "2026-12-14", "changes": [
        "Initial defensive-only baseline for qwen4-protection-sane: local POSIX protection loop, opt-in LAN observation, onion-only egress policy, offline-by-default release sync verification",
    ]},
]


def _semver(text):
    """Parse 'MAJOR.MINOR.PATCH' -> tuple, or None when malformed."""
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(text).strip())
    return tuple(int(g) for g in m.groups()) if m else None


def spec_semver(text):
    """Classify a spec change as 'major' | 'minor' | 'patch' | 'unknown'."""
    parsed = _semver(text)
    if not parsed:
        return "unknown"
    major, minor, _patch = parsed
    if major == 0 and minor == 0:
        return "patch"
    if minor == 0:
        return "major"
    return "minor"


def bump(kind, *, date=None, changes=()):
    """Create the next version per semver rules. Fail-closed: unknown kind,
    non-semver current version, missing date, or an empty changes list all
    raise. The changelog entry is recorded newest-first and SPEC_VERSION
    advances with it so the two never diverge."""
    global SPEC_VERSION
    if kind not in ("major", "minor", "patch"):
        raise ValueError(f"unknown bump kind: {kind!r}")
    parsed = _semver(SPEC_VERSION)
    if not parsed:
        raise ValueError(f"current SPEC_VERSION is not semver: {SPEC_VERSION!r}")
    if not str(date or "").strip():
        raise ValueError("bump requires a date (ISO 8601)")
    if not changes:
        raise ValueError("bump requires a non-empty changes list")
    major, minor, patch = parsed
    if kind == "major":
        major, minor, patch = major + 1, 0, 0
    elif kind == "minor":
        minor, patch = minor + 1, 0
    else:
        patch += 1
    new = f"{major}.{minor}.{patch}"
    VERSIONS.insert(0, {"version": new, "date": str(date),
                        "changes": list(changes)})
    SPEC_VERSION = new
    return new


def _release_tags():
    """Fetch the latest release tag via HTTPS from the GitHub API (opt-in only)."""
    req = urllib.request.Request(
        REPO_RELEASES_URL,
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": "qwen4-protection-sane"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode())
    return str(data.get("tag_name", ""))


def verify(release_ref=None, allow_network=False):
    """Compare a release tag against SPEC_VERSION. Fail-closed: offline by
    default (never invokes subprocesses or network unless allow_network=True);
    an unresolvable or malformed tag yields status 'unknown', never a silent
    'synced'."""
    ref = release_ref
    if ref is None:
        if not allow_network:
            return {"status": "unknown", "spec_version": SPEC_VERSION,
                    "release_version": None,
                    "detail": "offline by default; pass a release tag or --online (allow_network=True)"}
        try:
            ref = _release_tags()
        except (OSError, ValueError, urllib.error.URLError) as err:
            return {"status": "unknown", "spec_version": SPEC_VERSION,
                    "release_version": None,
                    "detail": f"release lookup failed: {err}"}
    if not ref:
        return {"status": "unknown", "spec_version": SPEC_VERSION,
                "release_version": None, "detail": "no release tag found"}
    base = {"spec_version": SPEC_VERSION, "release_version": str(ref)}
    rel = _semver(str(ref).lstrip("v").split("-", 1)[0].split("+", 1)[0])
    spec = _semver(SPEC_VERSION)
    if rel is None:
        return {**base, "status": "unknown",
                "detail": f"release tag is not semver: {ref}"}
    if rel == spec:
        return {**base, "status": "synced", "detail": "release matches spec"}
    if spec > rel:
        return {**base, "status": "spec_ahead",
                "detail": "spec is ahead of the release; cut a release"}
    return {**base, "status": "release_ahead",
            "detail": "release is ahead of the spec; spec drift, bump and update the changelog"}


def check():
    """The version payload the loop/report stamps (no network)."""
    return {"spec_version": SPEC_VERSION, "versions": len(VERSIONS),
            "latest": VERSIONS[0]["version"], "date": VERSIONS[0]["date"]}


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    mode = args[0] if args else "status"
    code = 0
    try:
        if mode == "verify":
            rest = args[1:]
            allow_network = "--online" in rest
            pos = [a for a in rest if a != "--online"]
            if any(a.startswith("-") for a in pos) or len(pos) > 1:
                raise ValueError(f"unexpected verify arguments: {' '.join(rest)}")
            ref = pos[0] if pos else None
            payload = verify(ref, allow_network=allow_network)
            st = payload.get("status")
            code = 0 if st == "synced" else (2 if st in ("spec_ahead", "release_ahead") else 1)
        elif mode == "status":
            if len(args) > 1:
                raise ValueError(f"unexpected status arguments: {' '.join(args[1:])}")
            payload = check()
        else:
            raise ValueError(f"unknown mode: {mode}")
    except ValueError as err:
        print(json.dumps({"status": "error", "error": str(err)}), file=sys.stderr)
        code = 2
        payload = None
    if payload is not None:
        print(json.dumps(payload, sort_keys=True))
    sys.exit(code)
