# xqua Agents and Contributors Guide

Repository law for `InTacht/xqua`. Zero em dashes (`\u2014`) in prose, comments, or specs. When opened standalone, `./AGENTS.md` binds this repository.

## Repository Role

`xqua` is InTacht's developer toolchain (`xqua` CLI, optional `xquad` daemon, and 22 workspace crates). Public binaries ship via GitHub Releases of `InTacht/xqua`; there is no hosted control plane or package registry, and no hosting credentials belong in this repository.

## Workspace Crates

- **Simulation**: `xqua-rs` (zero-dep deterministic primitives), `xqua-sim` (campaign runner), `xqua-sim-packs` (simulated service packs).
- **Platform and Storage**: `xqua-os` (single OS seam, ranked locks, process supervision, write-ahead barrier), `xqua-os-sim` (dev-only deterministic seam), `xqua-home` (home layout v2, `config.toml`), `xqua-cas` (BLAKE3 CAS, record packs, run journal), `xqua-record` (evidence chain, event log, receipts).
- **Workspaces and Sessions**: `xqua-git` (canonical repo IDs, bare mirrors), `xqua-workspace` (`xqua.toml`, checkouts), `xqua-session` (worktrees, total transition table, gated landing), `xqua-loops` (content-addressed loop pack store, byte-budget enforcement, deterministic workspace agent projections).
- **Execution and Rust Toolchain**: `xqua-build` (action keys, scheduler, ephemeral runner), `xqua-daemon` (`xquad` Unix-socket scheduler), `xqua-eco-rust` (manifests, `Cargo.lock` v3/v4, `xqua.lock`, toolchains), `xqua-fetch` (sparse registry fetch, safe tar extraction), `xqua-bridge` (`--via cargo` bridge), `xqua-engine` (native `build`/`check`/`test`/`clippy` engine + shared registry store), `xqua-intel` (offline per-commit Rust symbol index, in-memory overlay, and conservative affected-test analysis).
- **Agent Protocol, CLI, and Fixtures**: `xqua-mcp` (pure deterministic stdio MCP protocol/catalog crate, `#![forbid(unsafe_code)]`, zero workspace deps), `xqua-cli` (`xqua` binary), `xqua-test-support` (test-only homes and HTTP/1.1 fixture registry).

See [docs/architecture.md](docs/architecture.md) for the complete crate table and dependency graph.

## Hard Invariants

1. **Deterministic simulation (`xqua-rs`)**:
   - `#![forbid(unsafe_code)]` at crate root; `[dependencies]` stays empty (`std` only; optional `tokio_shim`, `kimojio_shim`, `dual_runtime` adapters off by default).
   - Zero `f32`/`f64` and zero `HashMap`/`HashSet` (`RandomState`) on simulation paths; use `BTreeMap`/`BTreeSet` and integer parts-per-million (`u32 <= 1_000_000`).
2. **Single OS seam (`xqua-os`)**:
   - Production crates perform all file, clock, lock, and fault operations through `xqua_os::Host { fs, clock, fp }` (`RealFs`/`RealClock`/`NoFailpoints` in production; `SimFs`/`SimClock`/`SimFaults` in dev-only `xqua-os-sim`).
   - Production fsyncs go through `sync_handle`, `sync_dir_path`, or `Fs` (`test_fsync_only_through_os`). Read-only probes go through `xqua_os::spawn_probe` (`test_spawn_sites_enumerated`).
3. **Global lock rank order (`10`..`90`)**:
   - Ranked locks (`std::fs::File`) are derived from path in `crates/xqua-os/src/lock.rs` and acquired in strictly ascending order:
     `10` `.migrate.lock`, `15` `registry/locks/crate/*`, `19` `build/shared/turnstile.lock`, `20` `state/roots.lock`, `21` `build/vendor/locks/*`, `22` `state/xqua-lock.lock`, `23` `build/shared/store.lock`, `24` `registry/locks/index/*`, `25` `state/registry.lock`, `26` `build/engine/locks/*`, `27` `build/cargo/locks/*`, `28` `build/actions/*/lock`, `30` `cas/gc.lock`, `31` `intel/locks/gc.lock`, `32` `intel/locks/<2-hex>.lock`, `33` `loops/locks/store.lock`, `34` `loops/locks/<2-hex>.lock`, `35` `run/slots/*`, `50` `cas/locks/*/*`, `60` `cas/packs/*.lock`, `70` `sessions/*/.lock`, `80` `evidence/log.lock`, `90` `events/log.lock`.
   - Engine worker threads enforce `rank_floor(28)`. Shared claims and daemon locks (`run/xquad.instance.lock`, `run/xquad.lock`) are unranked try-only locks.
4. **Dependency DAG guard (`crates/xqua-cas/tests/dag.rs`)**:
   - `test_dag_no_sim_in_production` verifies every crate's `Cargo.toml` against a closed allowlist: `xqua-rs` has zero dependencies, `xqua-os-sim` is dev-only, `xqua-fetch` is the only library crate with a network client (`xqua-cli` also uses `ureq`, for `xqua upgrade` alone), and `xqua-git`/`xqua-eco-rust` use `xqua-cas` only for hashing.
   - New direct crates.io dependencies must be exact-pinned in `[workspace.dependencies]`.
5. **Write-ahead barrier and a 2-fsync warm no-op**:
   - Dev engine runs wrap `RealFs` in `WalFs` backed by `WriteAhead` (owned solely in `crates/xqua-cli/src/build.rs`); `host.barrier()?` flushes deferred journal frames before any run side effect (unit spawn, uplift, trash/GC move, eviction).
   - Gate runs forbid deferred appends (`journal.deferred_gate`) and forward zero caller environment variables.
   - `Cas::retain_deferred` overlaps identical-root directory confirmation on `xqua-root-confirm` (`Confirmed` witness before receipt seal), keeping warm no-op builds at 2 fsyncs (`test_noop_fsync_budget`).
6. **Zero `XQUA_TEST_*` hooks in release builds**:
   - Test fault/crash hooks (`XQUA_TEST_HOOKS`, `XQUA_TEST_RESULT_WINDOW_MS`, `XQUA_TEST_ATTACH_NOTIFY_DIR`, `XQUA_TEST_DAEMON_RESULT_WINDOW_MS`, `XQUA_TEST_WORKER_PANIC`, `XQUA_TEST_WAL_FAIL`, `XQUA_TEST_DEV_KILL_AFTER`) live behind opt-in `test-hooks` features (off by default).
   - The release workflow, `scripts/release.sh`, and `test_release_build_ignores_result_window_hook` reject any release binary containing those hook names.
7. **No `xqua.lock` at repository root**:
   - Never commit `xqua.lock` to the root of `InTacht/xqua` (`.gitignore` lists it).
8. **Strict self-dogfooding (`xqua` only for self-gates)**:
   - Hard ban on raw `cargo` for self-verification: contributors, agents, builders, reviewers, and self-gates on `InTacht/xqua` MUST run `xqua` (`xqua lock --check`, `xqua fetch`, `xqua fmt`, `xqua clippy`, `xqua check`, `xqua build`, `xqua test`, `xqua sim`). Never prescribe or execute raw `cargo test`, `cargo clippy`, `cargo check`, `cargo build`, or `cargo fmt` as normal verification gates for `xqua` itself.
   - Raw `cargo` is permitted ONLY for: (a) paired benchmark and Cargo-oracle comparison scripts and tests that explicitly measure or compare against Cargo (`scripts/bench/bench.sh`, `scripts/e2e/toolchain.sh` oracle steps, `corpus_oracle*` tests), (b) one-time cold bootstrap on a host where no `xqua` binary exists yet (install from GitHub Releases or run `make bootstrap` once, then switch immediately to `xqua`), or (c) an explicitly documented ceiling below where `xqua` itself cannot yet execute the command (never a silent fallback).
   - Never set `RUSTC_WRAPPER` (such as `sccache`) or `RUSTC` when running `xqua` native engine gates (`xqua` refuses both with `conformance.rustc_override`).

## Build, Test, E2E, Bench, and Dogfood Commands

Run commands in the foreground with bounded timeouts. Every self-gate uses `xqua` with an isolated `XQUA_HOME` outside `/tmp` and outside `~/.xqua` (for example `$HOME/.xqua-dev` or `/home/utt/igi-target/xqua-dogfood-home`):

```sh
# One-time cold bootstrap ONLY if no `xqua` binary exists on PATH
# (prefer installing the latest release via https://xqua.dev/install.sh)
make bootstrap

# Prepare isolated home and validate Cargo.lock
export XQUA_HOME=/home/utt/igi-target/xqua-dogfood-home
xqua lock --check --json
xqua fetch

# Maintainer fast loop and static checks (all via xqua)
make dev
make test
make check

# Formatting, native clippy, and feature checks (included in `make check`)
xqua fmt --toolchain nightly --all --check
xqua clippy --workspace --all-targets -- -D warnings
xqua check --workspace --all-targets
xqua check -p xqua-cli --no-default-features
xqua check -p xqua-rs --features tokio_shim --all-targets
xqua check -p xqua-rs --features dual_runtime --all-targets

# Workspace tests and opt-in test-hooks crash/barrier suites (via xqua)
xqua test --workspace
xqua test -p xqua-cli --features test-hooks --test scheduler --test journal_wal --test capacity_bench
xqua test -p xqua-daemon --features test-hooks

# Third-party notices check (python) and deterministic simulation (xqua)
python3 scripts/notices.py --check
xqua sim --suite all --check-determinism --json

# Integration test suites under crates/xqua-cli/tests/:
# cli, scheduler, fetch_lock, cargo_bridge, engine, engine_portable,
# shared_cache, perf_budget, capacity_bench, journal_wal, native_test,
# native_clippy, cargoless_toolchain, ergonomics, exec, fmt, intel,
# lock_update, loops, mcp, sandbox, scope_gate

# Full self-dogfood pass (native fetch, fmt, clippy, check, build, test)
make dogfood

# End-to-end suites (cumulative slices; a fresh isolated XQUA_HOME per invocation)
XQUA_HOME=$HOME/.xqua-e2e/run1-a scripts/e2e/foundation.sh --slice a
XQUA_HOME=$HOME/.xqua-e2e/run1-b scripts/e2e/foundation.sh --slice b
XQUA_HOME=$HOME/.xqua-e2e/run1-c scripts/e2e/foundation.sh --slice c --daemon down
XQUA_HOME=$HOME/.xqua-e2e/run1-cd scripts/e2e/foundation.sh --slice c --daemon up
# toolchain.sh slices continue one home in order
for s in lock bridge engine shared test; do
  XQUA_HOME=$HOME/.xqua-e2e/run2 scripts/e2e/toolchain.sh --slice "$s"
done

# Benchmark harness (paired runs of xqua and cargo; prints verdicts and
# writes $XQUA_HOME/results/bench-<utc>.json; report.py is its helper)
XQUA_HOME=$HOME/.xqua-e2e/bench XQUA_BIN=./target/release/xqua scripts/bench/bench.sh
```

Active dogfood ceilings (tracked, never silent):
- `ceiling: xqua 0.2.0 native build/test on crates depending on xqua-intel (including xqua-cli) hits graph.rs::share() merging Host quote with Normal quote despite mismatched proc-macro2 features (span-locations vs default), revisit: dedicated xqua-engine share() closure-key fix PR and release`.
- `ceiling: xqua fmt delegates internally to the resolved toolchain cargo-fmt/rustfmt under Landlock isolation because xqua does not re-implement rustfmt, revisit: if xqua ever embeds a native Rust formatter`.
- `ceiling: .github/workflows/ci.yml keeps cargo-nextest / cargo release-build legs until the xqua-engine share() fix ships in a published xqua binary, revisit: post-v0.2.1 CI dogfood migration`.

Exit codes across CLI commands: `0` ok, `1` usage, `2` operational, `3` home refusal, `4` invariant violation. The workspace builds with stable Rust (CI pins the exact release in `.github/workflows/ci.yml`). The native engine and the `--via cargo` bridge are verified on Linux `x86_64` against the `1.97.1` toolchain; on macOS and Windows `xqua build|check|test` refuse with `conformance.platform_unsupported`, and the remaining commands are unverified there.

## Documentation

- [docs/architecture.md](docs/architecture.md): Crate layout, DAG, OS seam, `xqua-rs`, content IDs, lock ranks, and `xquad`.
- [docs/storage-and-journal.md](docs/storage-and-journal.md): BLAKE3 CAS, record packs, run journal, write-ahead barrier, repair, and home v2 migration.
- [docs/build-engine.md](docs/build-engine.md): Manifests, `Cargo.lock`, sparse fetch, `xqua.lock`, `--via cargo`, native engine, shared store, and ceilings.
- [docs/workspaces-and-sessions.md](docs/workspaces-and-sessions.md): `xqua.toml`, git bare stores, session state machine, gated landing, and evidence/event logs.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md): Contribution rules and security boundaries.
- [website/README.md](website/README.md): xqua.dev static site (`website/`). Every claim on the page must trace to this repository's docs; no performance numbers; unshipped work is labelled planned.
