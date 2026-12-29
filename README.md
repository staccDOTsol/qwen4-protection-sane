> **Support independent research (one-time or monthly):** [Sponsor on GitHub Sponsors](https://github.com/sponsors/staccDOTsol)

<a href="https://fullstacc.fun"><img src="https://fullstacc.fun/hero.svg" alt="FullStacc Radio — Night Shift 24/7. Listen live." width="100%"></a>

▶ **[Listen live — FullStacc Radio 24/7](https://fullstacc.fun)** · [Embed the player](https://fullstacc.fun/embed) · [Stream URL](https://fullstacc.fun/stream)

---

# qwen4-protection-sane

Defensive-only public edition of the Qwen4 Protection loop and fleet substrate (`https://github.com/staccDOTsol/qwen4-protection-sane`). See [SPEC.md](SPEC.md) for the specification and failure-mode acceptance criteria.

## Quick start

Run on Linux or macOS (Python 3.10+, stdlib only):

```sh
python3 protection.py --count 1
```

Without `--count`, the loop checks immediately and repeats every five minutes until stopped with Ctrl-C.

Useful flags for `protection.py`:

- `--state-dir <dir>`: managed state directory (default `~/.qwen4-protection-loop`)
- `--count <n>` / `--interval <seconds>`: cycle limit (`0` runs until stopped) and period
- `--controller-url <https://...>` / `--controller-id <id>`: optional read-only HTTPS inventory controller (bearer token in `PROTECTION_INVENTORY_TOKEN`)
- `--enrolled <path>` / `--grant-until <epoch>`: controller identity enrollment JSON (F3) and grant validity deadline
- `--lan-scan`: opt-in passive local OS neighbour-table read (disabled by default; default runs inspect strictly the local host; observation-only, never grants write authority)
- `--lan-neighbors <ids>` / `--onion-endpoint <v3.onion>`: optional observation-only endpoints
- `--daemon-options <path>` / `--staleness <seconds>`: daemon options store and receipt staleness window (F5)
- `--report-out <path>`: atomically publish each cycle report as JSON (never commit live host reports)
- `--e2e-out <path>` / `--e2e-key-env <var>`: optional RFC 8439 ChaCha20-Poly1305 sealed receipt bundle (F13)
- `--nashism <path>`: optional assumption-staleness reassessment input
- `python3 protection.py version status`: offline spec version status
- `python3 protection.py version verify [tag] [--online]`: compare spec version against a release tag (offline by default; `--online` queries GitHub releases)

## Defensive substrate modules

The packaged runtime allowlist ships exactly these 21 stdlib-only modules (excluding `support.py`, `test_*.py`, and local helper scripts):

- `protection.py`: local POSIX defensive loop managing two user-owned files (`settings.json`, `receipts.jsonl`) under `--state-dir` (`0o700`, `O_NOFOLLOW`), blue pass plus independent `O_RDONLY` write-deny challenge pass, receipts, ratios, and optional JSON/e2e output.
- `mode.py`: defensive-only capability contract (`Mode.DEFEN`, authenticated grants required, no lateral movement, no self-replication, no credential harvesting).
- `scope.py`: grant-vs-observation intersection over allowlisted operations (`observe`, `challenge_controls`, `repair`).
- `identity.py`: enrolled key-based asset resolution and pre-write grant expiry gate (F3).
- `inventory.py`: opt-in read-only HTTPS inventory controller client with TLS verification and no redirects.
- `lan.py`: opt-in passive local OS neighbour-table parser (`ip neigh`, `arp`); strictly `observation_only` with empty operations (F2).
- `ratios.py`: verified-only receipt schema, corrupt-line-tolerant JSONL ledger, and detection/fix/coverage ratio calculators with denominators and staleness windows (F5, F11).
- `actions.py`: closed defensive action registry and recursive model-context credential/shell sanitizer (F6).
- `daemon.py`: validated daemon options store with atomic JSON writes and audit trail.
- `egress.py`: pure endpoint classifier (`onion_v3`, `lan`, `loopback`, `clearnet`), `is_v3` validator, onion-only egress policy, and trace/Tor-down drill verifier (F9).
- `crypto_env.py`: stdlib RFC 8439 ChaCha20-Poly1305 AEAD and HMAC threshold envelopes with domain separation for receipts, prompts, catalog entries, and worker offers (F13).
- `catalog.py`: canonical manifests, SHA-256 Merkle inclusion proofs, immutable `VerifiedStore`, and fail-closed `run_gate` with quarantine (F10).
- `adapter.py`: compute adapter contract and reference registry (`tensorfold`).
- `hostcap.py`: measured local disk usage and declared host capability envelope with explicit degradations.
- `models.py`: defensive checkpoint catalog, `resource_best`, and ordered fallback chain ending in `defen_only`.
- `workers.py`: HMAC-signed worker offers, replay board, scheduler, salted prompt commitments, and capped fixed-price `PayRail` state machine.
- `verify.py`: four separate verification badges (`catalog_anchored`, `file_verified`, `worker_identity_verified`, `replay_verified`).
- `nashism.py`: opt-in assumption-staleness tracker and risk/reward posture scorer.
- `pilot.py`: standalone read-only local host posture monitor with SHA-256-pinned JSON rule feed staging (`feed-v1.json`, `feed-v2.json`).
- `version.py`: semver spec version, changelog, and offline-by-default release/spec sync verifier.
- `fleet.py`: JSON CLI over the defensive substrate (`mode-capabilities`, `host-capability`, `catalog-digest`, `catalog-validate`, `models-chain`, `offer-sign`, `offer-verify`, `e2e-seal`, `e2e-open`, `egress-decide`, `egress-verify`, `egress-drill`, `identity-resolve`).

## What works today

- The built-in adapter enrolls only the current user's own application state under `--state-dir`. Blue removes unintended non-owner write permissions on `settings.json` and `receipts.jsonl`; the independent challenge pass verifies non-owner read/execute removal and tests `O_RDONLY` write denial. Each change is checked against the OS with file-identity verification. Files outside the managed set are untouched.
- Scope evaluation intersects reachable inventory and current asset-specific grants. Authority never arises from network visibility. The optional authenticated HTTPS connector reports reachable assets and current grants; remote repair is not implemented.
- Host posture checks (`pilot.py`) are read-only and support pinned SHA-256 JSON severity feed staging without restarting.
- Zero paid operations, zero privileged host modifications, and zero outbound network traffic by default.

## Connect an inventory controller

Run with `--controller-url https://your-controller/inventory --controller-id your-controller` and supply the read-only bearer token in `PROTECTION_INVENTORY_TOKEN` from your local secret store. No controller is contacted by default. TLS certificates are verified and redirects are never followed. Response contract:

```json
{"schema":1,"expires_at":1797033900,"assets":[{"id":"managed-device","reachable":true,"operations":["observe"]}]}
```

Omit grants (empty `operations`) for devices the credential cannot administer. The connector reports grants and does not modify remote assets. Tested against an authenticated loopback HTTPS server, not a live vendor controller.

## Not shipped in this build

- Vendor-native remote controller adapters and remote repair execution.
- Live Qwen4 runtime integration and paid worker billing (this build cannot bill).
- Native 24/7 background service installers and Windows/iPhone fleet operation.

## Testing and packaging

Run `sh check.sh` from the checkout with Python 3.10+, Node 20+, and OpenSSL. This runs the Python unittest suite, JS syntax checks, and site manifest/view tests.

For multi-arch packaging and Debian verification, see [packaging/README.md](packaging/README.md). For static site deployment checks, see [site/DEPLOY.md](site/DEPLOY.md).
