# Multi-arch packaging (`qwen4-protection-sane`)

Built by `.github/workflows/build.yml` on every push to `main`, on `v*` tags
(which publish a GitHub release with all artifacts plus `SHA256SUMS`), and via
`workflow_dispatch` for `staccDOTsol/qwen4-protection-sane`.

## Matrix

| target | runner | artifact | notes |
|---|---|---|---|
| linux-x64 | ubuntu-latest | `.deb` (amd64) + `.tar.gz` | `check-deb.sh` allowlist + smoke gate |
| linux-arm64 | ubuntu-24.04-arm | `.deb` (arm64) + `.tar.gz` | `check-deb.sh` allowlist + smoke gate |
| macos-universal | macos-latest | `.tar.gz` | portable Python; Apple silicon and Intel |
| windows-x64 | windows-latest | `.zip` | `.cmd` launchers |
| windows-arm64 | windows-11-arm | `.zip` | `.cmd` launchers |

Every CI job runs the Python unittest suite and the site checks
(`node --check` and `node --test`) before packaging. Linux jobs additionally
run `packaging/check-deb.sh`, which builds, verifies the SHA-256 sidecar,
extracts the `.deb`, enforces the exact 21-module runtime allowlist, verifies
defensive mode on `qwen4-fleet` and `qwen4-protection-sane`, checks `0600`
permission repair, and confirms zero systemd units and zero paid operations.

## Runtime module allowlist

Both `packaging/build.py` and `packaging/build-deb.sh` package only the
explicit 21-module defensive runtime allowlist (`actions.py`, `adapter.py`,
`catalog.py`, `crypto_env.py`, `daemon.py`, `egress.py`, `fleet.py`,
`hostcap.py`, `identity.py`, `inventory.py`, `lan.py`, `mode.py`, `models.py`,
`nashism.py`, `pilot.py`, `protection.py`, `ratios.py`, `scope.py`,
`verify.py`, `version.py`, `workers.py`). Neither script globs `*.py`, so
`support.py`, `test_*.py`, and local helper scripts cannot leak into archives.

## Local builds

```sh
sh packaging/build-deb.sh dist [amd64|arm64]   # Debian family hosts with dpkg-deb
sh packaging/check-deb.sh [amd64|arm64]
python3 packaging/build.py --target linux-x64 --out dist   # any OS
```

`packaging/build.py` produces deterministic `.tar.gz` (POSIX `sh` launchers)
or `.zip` (Windows `.cmd` launchers) archives with fixed timestamps and sorted
members, plus a `.sha256` sidecar.

## Artifact scope

The Python source is portable, so "multi-arch" means a platform launcher and
archive format verified on each CI runner, not per-CPU native compilation.
The `.deb` sets a per-arch `Architecture:` field; the `.tar.gz` and `.zip`
contents are architecture-independent stdlib Python. No APT repository, no
background services, no maintainer scripts, and no `sudo` required.

Install-free usage after unpacking:

```sh
bin/qwen4-protection-sane --state-dir <dir> --count 1
bin/qwen4-fleet
```

## Signing and provenance

| surface | mechanism | status |
|---|---|---|
| **all artifacts** | SHA-256 sidecars + `SHA256SUMS` | wired by default in CI and local packagers |
| **all artifacts** | Sigstore keyless (`*.sigstore.json` via `cosign sign-blob`) + GitHub SLSA attestations (`actions/attest-build-provenance`) | wired in `.github/workflows/build.yml` with in-step OIDC `cosign verify-blob` and `SHA256SUMS` signing/attestation |
| **`SHA256SUMS`** | SSH detached signature (`SHA256SUMS.sig` + `allowed_signers`) | signed locally during release via `ssh-keygen -Y sign` |
| **all artifacts** | GPG detached signature (`.asc` via `gpg --detach-sign`) | optional in CI; activates automatically when `LINUX_GPG_PRIVATE_KEY` (and optional `LINUX_GPG_PASSPHRASE`) repo secrets are set |
| **macOS** | Developer ID codesign + notarization | N/A for `.tar.gz` of Python scripts (requires `.pkg`/`.app`/`.dmg` wrapper + Developer ID cert) |
| **Windows** | Authenticode (`signtool`) | N/A for `.zip`/`.cmd` (requires signed `.exe`/`.msi` or `.ps1` + code-signing cert) |
| **iOS** | App Store distribution | N/A; companion app only, not a host archive |
