# Qwen4 Protection Sane: End-to-End Defensive Specification

Canonical defensive specification for `staccDOTsol/qwen4-protection-sane`. Architecture and acceptance criteria, not a release claim.

## 0. Failure modes (read first)

Every mechanism below exists because of a failure mode. If a mechanism is missing from an implementation, this section is the acceptance criterion.

| # | Failure mode | Mechanism that must exist |
|---|---|---|
| F2 | **Discovery/authority confusion.** Network visibility mistaken for write authority. | Visibility never grants authority. Reachable devices appear as `observation_only` with zero permitted operations unless an authenticated, current grant authorizes specific operations. |
| F3 | **IP-address identity churn.** DHCP, roaming, and multi-homing make "that device" ambiguous. | Stable asset identities (enrolled keys, not IPs) from controller inventory; IP is a discovery hint only. Re-check the grant before any write; expiry, ambiguity, or identity change pauses writes. |
| F4 | **Blue/challenge collusion.** The challenge pass repeats Blue's conclusion and hides drift. | Challenge pass must use an independent evidence path (intended-vs-effective policy diff, synthetic deny test, low-privilege probe). Same conclusion from the same check is a test failure. |
| F5 | **Stale coverage shown as current.** Offline endpoint reported Protected. | Every receipt carries a verification timestamp; stale becomes "Not covered (stale)". Offline endpoints must never show current protection. |
| F6 | **Unbounded model actions.** The model executes arbitrary actions or accesses secrets. | Closed registry of defensive actions enforced outside the model (`actions.py`). Model proposes only from registered defensive actions; grants, action schemas, verification, and spend are enforced outside the model. No shell, credentials, or payment details in model context. |
| F9 | **Clearnet leak in the means layer.** Stock torrent discovery (trackers, DHT, uTP, LAN peer exchange, resolver fallback) dials clearnet. | Egress policy enforced inside and outside the app (`egress.py`); onion-only bootstrap and peer lookup; network trace and Tor-down drill proving zero direct egress. |
| F10 | **Unverified artifact runs.** Corrupt or untrusted bytes reach the runner. | Run gate (`catalog.py`): trusted manifest and anchor, full-file SHA-256 and byte-length validation, atomic admit. No bypass button; quarantine on mismatch. |
| F11 | **Hit/miss ratio gaming.** Ratios computed from unverified self-reports. | Ratios (`ratios.py`) computed exclusively from verified receipts; denominators and time windows always published alongside numerators. |
| F12 | **UI collapse.** Protection status, coverage gaps, and daemon controls buried or merged. | Protected, Needs action, and Not covered never collapse into each other; daemon options and defensive mode contracts stay explicit and visible. |
| F13 | **Transport is not encryption.** Tor hides metadata and location, not payload content. | All fleet artifacts (receipts, prompts, catalog entries, worker offers) are e2e-encrypted with operator keys (`crypto_env.py`) before onion transport. Transport obfuscation and content privacy compose; neither substitutes for the other. |

## 1. Product and invariants

Two cooperating layers on one codebase. **Qwen4 Protection** is the user-facing defensive loop: check authorized state, repair pre-authorized low-risk drift, independently challenge controls, and verify readback. **Carl Fleet** is the optional distribution and verification substrate: onion transport, content-addressed catalog, worker offers, and cryptographic verification plumbing.

- A user can discover, fetch, verify, run, and reseed without creating an account or buying a token. Nobody compares hashes manually.
- The user chooses local or remote inference explicitly. Never silently switch backends, change model revisions, downgrade verification, or start paid work.
- All fleet discovery, catalog assets, torrent traffic, chat streams, rendezvous, receipt lookups, and checkout use onion services. No tracker-only Tor mode, exits, clearnet fallback, public DNS, third-party scripts, analytics, or remote image fetches. Tor connects to its own relay network.
- Anyone can run a mirror, seed, worker, or verifier. No single operator holds an exclusive right to serve inference.
- First launch reports **Protected / Needs action / Not covered** with concrete reasons. Never collapse an unavailable, undiscovered, or unsupported asset into Protected.
- Default execution touches strictly the local host. Passive local LAN observation, inventory controllers, online release checks, and assumption reassessment (`nashism.py`) are strictly opt-in.
- Defensive scope only: no lateral movement, no self-replication, no privilege escalation, and no credential harvesting.

## 2. Defensive feature set

### 2.1 Discovery and authority separation

- **Local-first default:** default runs inspect only the enrolled local application state under `--state-dir` with zero network probes.
- **Opt-in passive visibility:** when explicitly enabled (`--lan-scan`), the host reads only its local OS neighbour table (`ip neigh` or `arp`) without sending network packets. Every discovered peer is labeled `observation_only` with empty `operations` (F2).
- **Authenticated authority:** operations beyond local state require an enrolled controller's authenticated inventory and current per-asset grants (`inventory.py`, `scope.py`, `identity.py`). Unreachable or ungranted devices remain visible as not covered rather than silently promoted (F2, F3).

### 2.2 Single defensive mode (`defen`)

| Mode | Posture | Behavior |
|---|---|---|
| **defen** | Blue-team defensive | Runs the protection loop on authorized scope. Discovers, inspects, challenges, reports, and fixes only pre-authorized low-risk drift with OS readback verification. Never replicates or moves laterally. |

- `mode.py` exposes `Mode.DEFEN` exclusively with `requires_authenticated_grants() == True`.

### 2.3 Daemon options and operator surface

- Daemon options (`daemon.py`) persist validated operator configuration atomically with an append-only audit trail of changes: host resource knobs, lane/model selection, egress policy, and receipt export.
- Host resource limits are explicit operator controls. No unrequested background service is installed by unpacking or running the CLI.

## 3. Model policy

- **Host and compute agnostic:** nothing in this spec binds to one host class or compute backend. Any runtime implementing the adapter contract (`adapter.py`: TensorFold, llama.cpp-family, MLX, ONNX, vLLM-style servers, NPU runtimes, or paired remote workers) is evaluated against the contract and test evidence. TensorFold is the reference adapter.
- **Pinned checkpoints and fallback chain:** select the best-fitting eligible checkpoint for measured host resources (`models.py`) and disclose any substitution. The ordered fallback chain always terminates cleanly in runnable deterministic `defen_only` checks when local or remote inference is unavailable.
- **Closed action boundary (F6):** the model interprets evidence and proposes strictly from registered defensive actions (`actions.py`). It never receives a shell, credentials, payment details, or authority to install new action types. Grants, action schemas, verification, and spend limits are enforced outside the model.
- **Working knowledge updates:** refresh pinned rule feeds (`pilot.py`, `feed-v1.json`, `feed-v2.json`) verified by SHA-256 without altering permissions or model weights; preserve rollback to the last known valid policy.

## 4. Scope, discovery, and authority

- Start with the current user's enrolled local state. When an authenticated HTTPS controller is explicitly configured (`--controller-url`), intersect its current grants with reachable inventory (`scope.py`).
- Expand or shrink scope dynamically when authenticated inventory, connectivity, or permissions change. Resolve assets by stable enrolled keys, never IP addresses alone (F3).
- Re-check grant validity before every write (`identity.py` `write_gate`); expiry, ambiguity, or identity change pauses writes immediately.
- Make each controller adapter's coverage exact: supported device families, permitted operations, verifiable checks, and blind spots. Uncovered assets stay visible as Not covered.

## 5. The protection loop

1. **Refresh:** load current inventory, grants, allowed operations, and the last known safe policy.
2. **Blue pass:** on authorized assets, check configuration and rule applicability. Fix eligible drift using allowlisted, reversible changes, then read back actual OS state.
3. **Independent challenge pass:** on the same authorized scope, verify expected controls through a separate evidence path (intended-vs-effective policy diff, `O_RDONLY` write-deny probe, or low-privilege test context). This pass cannot repeat Blue's check (F4) and never attempts penetration or lateral spread.
4. **Fix and verify again:** findings from either pass follow the same repair policy. Verify postconditions and file identity, record outcomes, and roll back when safe; if concurrent modifications make rollback unsafe, stop without overwriting.
5. **Repeat:** run on schedule, resume cleanly after interruption, deduplicate repair jobs, and flag stale coverage once outside the staleness window (F5). Destructive or lockout-prone changes require explicit operator approval.

Every action receipt records asset, authorization, rule version, before-state, change, verification, and recovery status. Raw sensitive evidence stays local by default. Statuses separate unknown, skipped, fixed, verification failed, and rolled back.

### 5.1 Hit/miss ratios

- **Detection hit ratio** = verified catches / (verified catches + verified misses) over a published window.
- **Fix hit ratio** = fixes verified on readback / all attempted fixes. Rolled-back and verification-failed attempts count as misses.
- **Coverage ratio** = assets with a non-stale verification inside the staleness window / all discovered assets. Discovered-but-unauthorized assets count in the denominator as not covered (F2, F5).
- Ratios are computed strictly from verified receipts (F11) and displayed with explicit denominators and window definitions.

## 6. Roles and network boundaries

- **Catalog importer:** the only component permitted to fetch public metadata and redistributable artifacts from Hugging Face. Runs independently from client loops and worker processes; offline signed snapshot handoff is supported when zero clearnet HF egress is required.
- **Onion mirror and seed:** serves signed snapshots, canonical manifests, torrent descriptors, and verified pieces (including policy packs and advisory bundles). Multiple independent mirrors can re-serve the same signed metadata.
- **Fleet daemon and UI:** network-isolated daemon supervises Tor, storage, manifest and receipt verification, model runner, and defensive loop workers over OS-ACL-protected local IPC. Renderers hold no direct network capability; runners do not inherit operator secrets or browser sessions. Do not claim protection against a compromised host OS, compromised Tor daemon, or what a selected remote inference worker observes in a prompt.

## 7. Catalog, manifests, and the run gate

Replicate upstream repo IDs, public cards, license metadata, immutable Git commit revisions, file paths, and byte sizes. Search and filtering are local/onion; cards never execute scripts or trigger third-party fetches. Catalog inclusion never grants redistribution rights for gated or restricted content.

Canonical manifests (`catalog.py`) use versioned domain-separated encoding covering provider, `repo_id`, immutable `upstream_revision`, `published_at`, `mirror_signer`, license and redistribution status, and sorted file entries (path, byte length, SHA-256, torrent descriptor hash). Run profiles bind required files, runner/build ID, tokenizer, template, quantization, context limits, and test evidence. Qwencoin anchors commit manifest digests or batch Merkle roots with explicit `pending`, `confirmed`, `stale`, and `reorged` states.

**Run gate (F10):** resolve trusted manifest and anchor, reuse verified local files when present, fetch missing pieces, verify full-file SHA-256 and byte length for every required file, atomically admit immutable objects, and launch the runner only on verified objects. Never execute scripts from model repositories. Corrupt bytes are quarantined or discarded with zero bypass button.

## 8. Torrents and reseeding

Audit supported metainfo versions before claiming BEP 52 compatibility; content SHA-256 is distinct from a torrent infohash. Existing verified local files may be registered as seeds only after verifying descriptor piece mappings.

Bootstrap and peer lookup are onion-only returning validated v3 onion endpoints (`egress.py` `is_v3`), never compact IP lists. Disable public trackers, DHT, uTP, LAN peer exchange, clearnet web seeds, and direct DNS fallback. Enforce egress boundaries both in-process and at the OS/network layer (F9).

## 9. Inference, workers, and payments

- **Advertise (`workers.py`):** any operator may sign a short-lived worker offer (worker key, v3 onion endpoint, `run_profile_id`, model digest, supported tools and context, price and currency, payout address, verification profile, expiration, concurrency). No wallet or reputation tier is required for free or local modes.
- **Schedule:** honor explicit model and verification mode; filter by context budget, capabilities, capacity, and price ceiling; return a structured capacity error rather than silently changing models or double-paying.
- **Request:** bind each job ID to a canonical salted prompt commitment, model profile, quote, deadline, and verification mode. Never publish raw prompts to a chain or discovery service.
- **Pay:** local and free modes remain free. Paid workers use an opt-in capped fixed-price rail (`PayRail`): reserve authorization before execution, settle at most once on verified completion receipt, and enforce defined release/refund paths on failure, cancellation, timeout, or dispute. Route settlement calls over onion or keep the rail disabled.

## 10. Verification and user-facing claims

Four independent badges (`verify.py`), never collapsed into a single generic label:

1. **Catalog anchored:** manifest included in a validated Qwencoin commitment (`pending`, `confirmed`, `stale`, `reorged`).
2. **File verified:** local device verified exact bytes against the manifest.
3. **Worker identity verified:** signed offer matches the selected worker key.
4. **Replay verified:** authorized verifier reran the pinned checkpoint, input, tokenizer, template, runtime profile, and decoding policy and matched output evidence.

Protection receipts cite earned badges; hit/miss ratios cite receipt classes (F11).

## 11. Desktop, iPhone, and UX

Three fleet views (**Discover**, **Chat**, **Library**) plus a **Protection** view displaying Protected / Needs action / Not covered counts with concrete reasons, defensive mode contract, coverage list, ratio badges with denominators, and opt-in discovery provenance (F12).

Default to a compatible pinned build; keep advanced quantization and verification settings out of the main flow. Show concrete state ("verifying", "waiting for a seed", "queued") instead of indeterminate spinners. Billing is strictly opt-in with explicit caps and receipts. No account wall for catalog browsing, local inference, or seeding.

Desktop targets: Linux x64 and ARM64, macOS Apple silicon and Intel, Windows x64 and ARM64. iPhone is labeled Companion until a verified App Store build and device test exist; never relabel remote inference as local.

## 12. Multi-arch targets and current evidence

| Target | Intended role | Current evidence |
|---|---|---|
| Linux x64 | Resident defensive protection worker | Multi-arch `.deb` and `.tar.gz` verified by `packaging/check-deb.sh` on CI runner; not installed as a systemd service |
| Linux ARM64 | Resident defensive protection worker | Multi-arch `.deb` and `.tar.gz` verified by `packaging/check-deb.sh` on ARM64 CI runner; not installed as a systemd service |
| macOS Apple silicon / Intel | Resident defensive protection worker | Portable Python `.tar.gz` tested on macOS CI runner; no signed `.pkg`/`.app` installer yet |
| Windows x64 / ARM64 | Fleet CLI and future protection worker | Portable Python `.zip` tested on Windows CI runners; protection loop requires POSIX |
| iPhone | Companion for coverage, approvals, and status | Planned; no native build or App Store distribution yet |

Verify each target independently on its native OS/CPU before marking a release downloadable. Offline endpoints must never display current protection (F5).

## 13. Pricing and spend

Local single-device protection is free. Optional shared coverage, paired workers, or managed fleet plans never gate basic local protection behind a paywall.

Paid compute is strictly opt-in with owner-configured hard caps, approved providers, and explicit approval rules. Settlement reserves against the cap before work starts, settles actual cost at most once, and halts paid work at the cap without interrupting basic local protection. Payment credentials never enter model context (F6).

## 14. Delivery sequence and launch gates

1. **Transport:** onion-only bootstrap and peer lookup, zero clearnet egress trace, and Tor-down drill (F9).
2. **Catalog and reuse:** immutable HF revisions over onion, two independent seeds, zero-byte local reuse, and quarantine on corrupt bytes (F10).
3. **Defensive protection loop MVP:** one real controller integration, blue plus independent challenge passes on authorized scope, reversible fixes with readback, verified receipts, and ratio badges with denominators (F2, F3, F4, F5, F11).
4. **Desktop slice and open fleet:** package and test multi-arch desktop targets, run stock models across conforming adapters, and verify replay mismatch detection.
5. **Payments:** non-value tests across two independent workers covering quotes, caps, duplicates, cancellations, timeouts, and disputes before any live value rail.
6. **iPhone:** verified App Store companion and optional local candidate with explicit remote-vs-local labeling.

### Launch gates

- **First product proof:** enroll one controller; confirm a provisioned asset enters scope without a separate install, an unmanaged neighbor stays untouched, and revocation halts writes before the next cycle.
- **First end-to-end proof:** introduce permitted drift on a managed asset; verify Blue and challenge catch distinct evidence, repair holds on readback, rollback works, and stale/offline states report accurately.
- **First 24/7 proof:** native background service on one supported target with crash recovery, safe restart, stale coverage reporting, clean stop, and clean uninstall.
- **First model proof:** run a pinned model on real telemetry; prove the model cannot expand scope, authorize ungranted changes, or spend; prove a pinned knowledge feed updates detections without restart.
- **Release gate:** publish per-target verified release links, SHA-256 checksums, and signatures only after native acceptance checks pass. Never expose placeholder or unverified binaries as installers.

## 15. Primary references

- [qwen4-protection-sane](https://github.com/staccDOTsol/qwen4-protection-sane)
- [Carl Tor seeding documentation](https://github.com/vincenzopalazzo/carl/blob/main/docs/tor-hidden-service.md)
- [Tor onion services](https://community.torproject.org/onion-services/setup/) and [SOCKS extensions](https://spec.torproject.org/socks-extensions)
- [BitTorrent v2 / BEP 52](https://github.com/bittorrent/bittorrent.org/blob/master/beps/bep_0052.rst)
- [Hugging Face Hub download and revision pinning](https://huggingface.co/docs/huggingface_hub/guides/download)
- [Qwencoin](https://github.com/staccDOTsol/qwencoin), [Pay4VerifiableInference](https://huggingface.co/spaces/staccs/pay4inference), and [batch commitments](https://github.com/staccDOTsol/triple-node/blob/main/BATCH.md)
- [x402 protocol](https://github.com/x402-foundation/x402)
- [Apple App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/)
