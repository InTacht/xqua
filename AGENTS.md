# xqua Agents and Contributors Guide

Repository law for `InTacht/xqua`. Zero em dashes (`\u2014`) in prose, comments, or specs. When opened standalone, `./AGENTS.md` binds this repository.

## Repository Role

`xqua` is InTacht's developer toolchain (`xqua` CLI, optional `xquad` daemon, and 27 workspace crates). Public binaries ship via GitHub Releases of `InTacht/xqua`; there is no hosted control plane or package registry, and no hosting credentials belong in this repository.

## Workspace Crates

- **Simulation**: `xqua-rs` (zero-dep deterministic primitives), `xqua-sim` (campaign runner), `xqua-sim-packs` (simulated service packs).
- **Platform and Storage**: `xqua-os` (single OS seam, ranked locks, process supervision, write-ahead barrier), `xqua-os-sim` (dev-only deterministic seam), `xqua-home` (home layout v2, `config.toml`), `xqua-cas` (BLAKE3 CAS, record packs, run journal), `xqua-record` (evidence chain, event log, receipts).
- **Workspaces and Sessions**: `xqua-git` (canonical repo IDs, bare mirrors), `xqua-workspace` (`xqua.toml`, checkouts), `xqua-session` (worktrees, total transition table, gated landing), `xqua-loops` (content-addressed loop pack store, byte-budget enforcement, deterministic workspace agent projections).
- **Execution and Rust/JS/Python/Go Toolchains**: `xqua-build` (action keys, scheduler, ephemeral runner), `xqua-daemon` (`xquad` Unix-socket scheduler), `xqua-eco-rust` (manifests, `Cargo.lock` v3/v4, `xqua.lock`, toolchains), `xqua-eco-js` (`package.json`, `package-lock.json` v2/v3, `tsconfig.json`, `[[toolchain.js]]`), `xqua-eco-python` (`pyproject.toml`, `uv.lock`, `pylock.toml`, `[[toolchain.python]]`), `xqua-eco-go` (`go.mod`, `go.work`, `go.sum`, `[[toolchain.go]]`), `xqua-fetch` (sparse registry, npm CAS fetch, PyPI wheel fetch, and Go module proxy fetch with a safe ZIP reader), `xqua-bridge` (`--via cargo` bridge), `xqua-engine` (native Rust engine, JS/TS with virtual `node_modules`, Python with virtual `site-packages`, and Go with a read-only `GOMODCACHE`), `xqua-intel` (offline per-commit Rust, JS/TS, Python, and Go symbol index, in-memory overlay, and conservative affected-test analysis).
- **Agent Protocol, Remote CAS, CLI, and Fixtures**: `xqua-mcp` (pure deterministic stdio MCP protocol/catalog crate, `#![forbid(unsafe_code)]`, zero workspace deps), `xqua-remote` (4-transport zero-trust `RemoteCas` over `file://`, `https://`, `s3://`, `ssh://` plus self-hostable HTTP/1.1 & `--stdio` `xqua server`, `#![forbid(unsafe_code)]`), `xqua-cli` (`xqua` binary), `xqua-test-support` (test-only homes and HTTP/1.1 fixture registry).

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
     `10` `.migrate.lock`, `15` `registry/locks/crate/*` (including `npm-<hash16>.lock`), `16` `build/vendor/crates.lock`, `17` `bridge-workspaces/locks/*`, `18` `prove/locks/*`, `19` `build/shared/turnstile.lock`, `20` `state/roots.lock`, `21` `build/vendor/locks/*` and `build/js/nm/locks/*`, `22` `state/xqua-lock.lock` (acquired only after npm/`tsgo` fetch drops), `23` `build/shared/store.lock` and `build/js/store/locks/*`, `24` `registry/locks/index/*`, `25` `state/registry.lock`, `26` `build/engine/locks/*` and `build/js/locks/*`, `27` `build/cargo/locks/*`, `28` `build/actions/*/lock`, `29` `state/roots-publish.lock`, `30` `cas/gc.lock`, `31` `intel/locks/gc.lock`, `32` `intel/locks/<2-hex>.lock`, `33` `loops/locks/store.lock`, `34` `loops/locks/<2-hex>.lock`, `35` `run/slots/*`, `37` `state/test-quarantine/*.lock`, `38` `state/shim.lock`, `40` `registry/locks/root/*`, `50` `cas/locks/*/*`, `60` `cas/packs/*.lock`, `70` `sessions/*/.lock`, `74` `state/leases/queue-multi.lock`, `75` `state/leases/<repo_id>.lock`, `80` `evidence/log.lock`, `90` `events/log.lock`.
   - Engine worker threads enforce `rank_floor(28)`. Shared claims, daemon locks (`run/xquad.instance.lock`, `run/xquad.lock`), and `sessions/<id>/queue.lock` (queue drive lock) are unranked try-only locks.
4. **Dependency DAG guard (`crates/xqua-cas/tests/dag.rs`)**:
   - `test_dag_no_sim_in_production` verifies every crate's `Cargo.toml` against a closed allowlist: `xqua-rs` has zero dependencies, `xqua-os-sim` is dev-only, `xqua-fetch` and `xqua-remote` are the only library crates with network clients (`xqua-cli` also uses `ureq`, for `xqua upgrade`), `xqua-cas`/`xqua-build`/`xqua-engine`/`xqua-daemon`/`xqua-workspace`/`xqua-home` remain strictly network-free, and `xqua-git`/`xqua-eco-rust` use `xqua-cas` only for hashing.
   - New direct crates.io dependencies must be exact-pinned in `[workspace.dependencies]`.
5. **Write-ahead barrier and a 2-fsync warm no-op**:
   - Dev engine runs wrap `RealFs` in `WalFs` backed by `WriteAhead` (owned solely in `crates/xqua-cli/src/build.rs`); `host.barrier()?` flushes deferred journal frames before any run side effect (unit spawn, uplift, trash/GC move, eviction).
   - Gate runs forbid deferred appends (`journal.deferred_gate`) and forward zero caller environment variables.
   - `Cas::retain_deferred` overlaps identical-root directory confirmation on `xqua-root-confirm` (`Confirmed` witness before receipt seal), keeping warm no-op builds at 2 fsyncs (`test_noop_fsync_budget`).
6. **Zero `XQUA_TEST_*` hooks in release builds**:
   - Test fault/crash hooks (`XQUA_TEST_HOOKS`, `XQUA_TEST_RESULT_WINDOW_MS`, `XQUA_TEST_ATTACH_NOTIFY_DIR`, `XQUA_TEST_DAEMON_RESULT_WINDOW_MS`, `XQUA_TEST_WORKER_PANIC`, `XQUA_TEST_WAL_FAIL`, `XQUA_TEST_DEV_KILL_AFTER`, `XQUA_TEST_LOCAL_UNITS`, `XQUA_TEST_NO_BARRIER`, `XQUA_TEST_BOOT_ID`, `XQUA_TEST_FAIL_UNIT`, `XQUA_TEST_INCR_KILL`) live behind opt-in `test-hooks` features (off by default).
   - The release workflow, `scripts/release.sh`, and `test_release_build_ignores_result_window_hook` reject any release binary containing those hook names.
7. **No `xqua.lock` at repository root**:
   - Never commit `xqua.lock` to the root of `InTacht/xqua` (`.gitignore` lists it).
8. **Strict self-dogfooding (`xqua` only for self-gates) & Option A single home (`~/.xqua`)**:
   - Hard ban on raw `cargo` for self-verification: contributors, agents, builders, reviewers, and self-gates on `InTacht/xqua` MUST run `xqua` (`xqua lock --check`, `xqua fetch`, `xqua fmt`, `xqua clippy`, `xqua check`, `xqua build`, `xqua test`, `xqua sim`) directly against the default `~/.xqua` home (`env -u RUSTC_WRAPPER -u RUSTC`). Never prescribe or execute raw `cargo test`, `cargo clippy`, `cargo check`, `cargo build`, or `cargo fmt` as normal verification gates for `xqua` itself, and do not scatter `igi-target/xqua-*` or persistent `.xqua-e2e` homes.
   - Short-lived ephemeral directories under `$HOME/.cache/xqua-*` (deleted immediately afterward) are permitted ONLY for destructive E2E/crash-test suites (`scripts/e2e/*.sh`) and detached Gate 2 checkouts.
   - Raw `cargo` is permitted ONLY for: (a) paired benchmark and Cargo-oracle comparison scripts and tests that explicitly measure or compare against Cargo (`scripts/bench/bench.sh`, `scripts/bench/promote.sh`, `scripts/bench/bench_portable.py`, `scripts/bench/bench_oss.py`, `scripts/bench/bench_counts.py`, `scripts/e2e/toolchain.sh` oracle steps, `corpus_oracle*` tests), (b) one-time cold bootstrap on a host where no `xqua` binary exists yet (install from GitHub Releases or run `make bootstrap` once, then switch immediately to `xqua`), or (c) an explicitly documented ceiling below where `xqua` itself cannot yet execute the command (never a silent fallback).
   - Never set `RUSTC_WRAPPER` (such as `sccache`) or `RUSTC` when running `xqua` native engine gates (`xqua` refuses both with `conformance.rustc_override`).
9. **Backward compatibility, `~/.xqua` adoption, and breaking-change release notes**:
   - Every `xqua` release must stay maximally backward-compatible and adopt an existing `~/.xqua` home from any prior release without conflict.
   - Any unavoidable breaking change MUST include a `### Breaking Changes` section under `## [Unreleased]` in `CHANGELOG.md` explicitly documenting **Impact**, **Mitigation / Migration**, and **Rollback** guidance (`scripts/release_notes.py` enforces this before release packaging).

## Build, Test, E2E, Bench, and Dogfood Commands

Run commands in the foreground with bounded timeouts (`env -u RUSTC_WRAPPER -u RUSTC`). Self-gates run directly against the default `~/.xqua` home:

```sh
# One-time cold bootstrap ONLY if no `xqua` binary exists on PATH
# (prefer installing the latest release via https://xqua.dev/install.sh)
make bootstrap

# Prepare default ~/.xqua home and validate Cargo.lock
unset XQUA_HOME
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
xqua test -p xqua-cli --features test-hooks --test scheduler --test journal_wal --test capacity_bench --test native_test --test incremental
xqua test -p xqua-daemon --features test-hooks

# Python checks and unit tests (keep source clean of __pycache__)
PYTHONDONTWRITEBYTECODE=1 python3 scripts/notices.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -I -m unittest discover -s scripts -p 'test_*.py' -v
xqua sim --suite all --check-determinism --json

# Agentic Inner Loop (Dogfood Full `xqua` Capabilities, Option A `~/.xqua`)
# 1. Context & impact before broad file reads:
xqua intel context compute_impact --budget-bytes 4096 --json
xqua intel impact --json
# 2. Affected fast checks, lints, fixes, and tests:
xqua check --workspace --all-targets --affected --json
xqua clippy --workspace --all-targets --affected --json
xqua fix --machine-applicable --affected --json
xqua test --workspace --affected
# 3. Declarative root `xqua.toml` task pipelines (`WAIT` barriers + CAS caching):
xqua task ls
xqua task run verify --json

# Integration test suites under crates/xqua-cli/tests/:
# cli, scheduler, fetch_lock, cargo_bridge, engine, engine_portable,
# shared_cache, perf_budget, capacity_bench, clean, diag_and_fix,
# journal_wal, native_test, native_clippy, cargoless_toolchain, ergonomics,
# exec, fmt, incremental, intel, lock_update, loops, mcp, progress, readpatch, sandbox,
# scope_gate, signing_proof, task

# Full fresh-home dogfood pass (self-cleaning ephemeral dir)
make dogfood

# Destructive end-to-end suites (run inside an ephemeral scratch dir under $HOME/.cache/ and remove right after)
E2E=$(mktemp -d "$HOME/.cache/xqua-e2e-XXXXXX")
XQUA_HOME="$E2E/run1-a" scripts/e2e/foundation.sh --slice a
XQUA_HOME="$E2E/run1-b" scripts/e2e/foundation.sh --slice b
XQUA_HOME="$E2E/run1-c" scripts/e2e/foundation.sh --slice c --daemon down
XQUA_HOME="$E2E/run1-cd" scripts/e2e/foundation.sh --slice c --daemon up
for s in lock bridge engine shared test; do
  XQUA_HOME="$E2E/run2" scripts/e2e/toolchain.sh --slice "$s"
done
chmod -R u+w "$E2E" 2>/dev/null || true && rm -rf "$E2E"

# Benchmark harnesses (paired runs of xqua, cargo, and sccache; archive O_EXCL JSON before removing scratch homes)
BENCH_HOME=$(mktemp -d "$HOME/.cache/xqua-bench-XXXXXX")
XQUA_HOME="$BENCH_HOME" XQUA_BIN=./target/release/xqua scripts/bench/bench.sh
XQUA_HOME="${BENCH_HOME}-promote" XQUA_BIN=./target/release/xqua scripts/bench/promote.sh --allow-target-loss
XQUA_HOME="${BENCH_HOME}-portable" XQUA_BIN=./target/release/xqua PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_portable.py --suite promote
XQUA_BIN=./target/release/xqua PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_oss.py --out-dir "${BENCH_HOME}-oss"
XQUA_BIN=./target/release/xqua PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_counts.py --mode all --out-json "${BENCH_HOME}-counts.json"
chmod -R u+w "$BENCH_HOME" "${BENCH_HOME}-promote" "${BENCH_HOME}-portable" "${BENCH_HOME}-oss" 2>/dev/null || true
rm -rf "$BENCH_HOME" "${BENCH_HOME}-promote" "${BENCH_HOME}-portable" "${BENCH_HOME}-oss" "${BENCH_HOME}-counts.json"
```

Active dogfood ceilings (tracked, never silent):
- `ceiling: xqua fmt invokes the resolved toolchain rustfmt binary directly under OS sandbox isolation (Landlock on Linux, Seatbelt on macOS) because xqua does not re-implement rustfmt, revisit: if xqua ever embeds a native Rust formatter`.
- `ceiling: Windows enforces restricted primary token (DISABLE_MAX_PRIVILEGE | LUA_TOKEN, <= Medium integrity 0x2000, unconditional TokenDefaultDacl), suspended CreateProcessAsUserW with AssignProcessToJobObject before ResumeThread (KILL_ON_JOB_CLOSE, DIE_ON_UNHANDLED_EXCEPTION, UILIMIT_ALL, no breakaway), explicit PROC_THREAD_ATTRIBUTE_HANDLE_LIST, EnvSpec::Exact isolation, and safe process mitigations (HEAP_TERMINATE, BOTTOM_UP_ASLR, HIGH_ENTROPY_ASLR, EXTENSION_POINT_DISABLE) under sandbox = "auto" ("windows-restricted-v2") without NTFS path default-deny or TCP isolation, and fails closed under sandbox = "require" (sandbox.unsupported), revisit: if Windows adds non-ACL-mutating path/net sandboxing or an opt-in AppContainer workspace ACL mode`.
- `ceiling: live ReadPatch syscall tracing is Linux x86_64/aarch64 only (seccomp-trace-v1); macOS uses hybrid Seatbelt confinement local test caching (confined-seatbelt-v1, opt-in gate test_cache = "verified_or_confined", local CAS only, file-read-metadata/file-test-existence remain global existence oracles), and Windows degrades honestly to ReadPatchBackend::Unsupported, revisit: when unprivileged user-space FS tracing exists on macOS/Windows without root or DLL injection`.
- `ceiling: tasks with path grants are never cached, revisit: when ReadPatch can record external entries by content`.
- `ceiling: scripts/release.sh local macOS cross-target helper uses cargo zigbuild for non-macOS triples (bump, tag, and native macOS build_cli run on xqua natively), revisit: when xqua adds cross-linker packaging`.

Exit codes across CLI commands: `0` ok, `1` usage, `2` operational, `3` home refusal, `4` invariant violation. The workspace builds with stable Rust (CI pins the exact release in `.github/workflows/ci.yml`). The full native engine and `--via cargo` oracle suites are verified on Linux `x86_64` against the `1.97.1` toolchain, and the portable CLI, simulation, and native engine suites run on CI across Linux `aarch64`, macOS Apple Silicon (`aarch64-apple-darwin`), and Windows (`x86_64-pc-windows-msvc`); unsupported hosts fail closed with `conformance.platform_unsupported`.

## Documentation

- [docs/architecture.md](docs/architecture.md): Crate layout, DAG, OS seam, `xqua-rs`, content IDs, lock ranks, and `xquad`.
- [docs/storage-and-journal.md](docs/storage-and-journal.md): BLAKE3 CAS, record packs, run journal, write-ahead barrier, repair, and home v2 migration.
- [docs/build-engine.md](docs/build-engine.md): Manifests, `Cargo.lock`, sparse fetch, `xqua.lock`, `--via cargo`, native engine, shared store, and ceilings.
- [docs/workspaces-and-sessions.md](docs/workspaces-and-sessions.md): `xqua.toml` (including root `xqua.toml` self-dogfood configuration), git bare stores, session state machine, gated landing, signing, and evidence/event logs.
- [docs/benchmarks.md](docs/benchmarks.md): Benchmark methodology, rival fairness rules, CLI harnesses (`bench.sh`, `promote.sh`, `bench_portable.py`, `bench_oss.py`, `bench_counts.py`), and 3-OS Cloud VM runbooks.
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md): Contribution rules and security boundaries.
- [website/README.md](website/README.md): xqua.dev static site (`website/`). Every claim on the page must trace to this repository's docs; no performance numbers; unshipped work is labelled planned.

<!-- xqua:start -->
## xqua Agentic Workflow

Use `xqua` (CLI or stdio `xqua mcp`) as the primary build, code-intelligence, test, task, session, and verification toolchain in this workspace:

- **MCP facade**: Call `xqua_discover` first in `xqua mcp` (`xqua_intel`, `xqua_build`, `xqua_workspace`, `xqua_session`, `xqua_gate`) for token-bounded structured JSON instead of verbose shell logs.
- **Code intelligence before reading**: Run `xqua intel context <symbol_or_file> --budget-bytes 4096 --json`, `xqua intel symbols <query> --json`, or `xqua intel impact --json`.
- **Affected inner loop**: Run `xqua check --affected --json`, `xqua lint --affected --json`, `xqua fix --machine-applicable --affected --json`, and `xqua test --affected` (use `--why-rerun` when inspecting cache misses).
- **No raw `cargo` gates**: Never shell out to `cargo check`/`build`/`test`/`clippy`, and do not set `RUSTC_WRAPPER` or `RUSTC` on `xqua` gates.
- **Task DAGs, isolated sessions & determinism**: Run `xqua task ls` / `xqua task run <name> --json`, isolate parallel edits with `xqua session create|snapshot|restore|fork|stats|gate|land`, and run `xqua sim --suite all` where enabled.
<!-- xqua:end -->
