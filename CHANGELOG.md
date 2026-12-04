# Changelog

Notable changes to `xqua`. Sections are Added, Changed, Fixed, and Removed.

## 0.2.0

### Added

- **Deterministic simulation**:
  - `xqua-rs`: portable `std`-only deterministic simulation primitives (`#![forbid(unsafe_code)]`, zero default external deps, `BTreeMap`/`BTreeSet`, ppm probabilities, optional `tokio_shim`/`kimojio_shim`/`dual_runtime`).
  - `xqua-sim` and `xqua-sim-packs`: `xqua sim` campaign runner (`--suite qa|integration|security|all`, `xqua.config.json` defaults, `--check-determinism`, `--json`).
- **OS seam, home layout, CAS, and unified run journal**:
  - `xqua-os` and dev-only `xqua-os-sim`: injected `Host { fs, clock, fp }` seam, kernel-blocking ranked file locks (`10`..`90`), process-group supervision, `spawn_probe`, and I/O stats (`io_stats`).
  - `xqua-home`: home resolution (`XQUA_HOME` / `~/.xqua`), network-FS refusal, `config.toml`, and version-2 forward-only home migration (`xqua home path`, `xqua doctor`).
  - `xqua-cas`: BLAKE3 blobs, trees, record packs with 84-byte incarnation nonce headers, verified durable floors, outbox pack-cut notices, roots, mark-and-sweep GC, and the append-only `<home>/journal/` segment store (`xqua store add|get|ls|verify|release|gc` including `--repair-journal`).
  - W1 write-ahead barrier (`WriteAhead`, `WalFs`, `Deferred`) and overlapped identical-root confirmation (`RootConfirm`), keeping warm no-op engine runs at 2 fsyncs (`B6`).
- **Workspaces, git stores, sessions, evidence, and events**:
  - `xqua-git`: canonical origin repository IDs, per-source bare mirrors (`<home>/git/<repo_id>.git`), and hardened plumbing (`xqua repo add|ls`).
  - `xqua-workspace`: strict `xqua.toml` schema (`workspace`, `sessions`, `gates`) preserving reserved tables via `toml_edit`, and checkout tracking (`xqua workspace init|add|ls|status|remove`).
  - `xqua-session`: work and review sessions, total state machine, `pending.json` write-ahead transitions, `recover`, and fast-forward gated landing (`xqua session new|ls|open|status|gate|land|abandon|recover`).
  - `xqua-record`: sealed evidence hash chain with private approval constructors (`xqua evidence ls|show|verify|approve`) and durable event log (`xqua events --since v1:<seq> [--follow] [--kind]`).
- **Action scheduler and optional daemon**:
  - `xqua-build`: framed BLAKE3 action keys (`platform`, `task`, `action`), CAS result records, cross-process slot budgeting, and `xqua run` (including `--gate`).
  - `xqua-daemon`: optional `xquad` Unix-socket scheduler with lock-based liveness, `data_hex` streaming, and per-session round-robin fairness (`xqua daemon ensure|start|stop|status`).
- **Rust ecosystem, `--via cargo` bridge, and native build/test engine**:
  - `xqua-eco-rust`: Cargo workspace discovery, `Cargo.lock` v3/v4 byte-identical I/O (`xqua lock [--check]`), strict `xqua.lock`, and toolchain adoption (`xqua toolchain resolve|show`).
  - `xqua-fetch`: bounded sparse crates.io client with dual SHA-256 verification and hardened tar extraction into CAS trees (`xqua fetch`).
  - `xqua-bridge`: `--via cargo` compatibility bridge for `build`, `check`, `test`, and `clippy` with read-only vendor directories and per-checkout cargo build directories.
  - `xqua-engine`: native content-keyed `xqua build`, `xqua check`, and `xqua test` engine with unit graph planning, Resolver 2 feature unification, capacity grants, FIFO jobserver, compile-window race detection, unit/vendor/toolchain stat caches, cross-checkout shared registry output store (`build/shared/`), doctests, sequential test suites, binary uplift, and `make dogfood` self-dogfooding.
- **CLI distribution and documentation**:
  - `xqua-cli`: unified JSON envelope (`v: 1`), `scripts/install/install.sh`, `scripts/install/install.ps1`, `scripts/release.sh`, `xqua upgrade [--major]`, and `docs/`.

### Changed

- Expanded from the initial 4-crate simulation layout to the 19-crate toolchain under `crates/`, guarded by `crates/xqua-cas/tests/dag.rs`.
- Reorganized end-to-end scripts (`scripts/e2e/foundation.sh`, `scripts/e2e/toolchain.sh`), benchmarks (`scripts/bench/bench.sh`, `scripts/bench/report.py`), and CLI integration tests (`crates/xqua-cli/tests/*.rs`).
