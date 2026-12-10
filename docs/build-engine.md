# Rust Build and Test Engine

`xqua` handles Rust workspaces from manifest discovery and lockfile serialization through sparse registry fetching, toolchain adoption, cargo compatibility bridging, and native content-keyed compilation and testing.

## Manifest Scope and `Cargo.lock` I/O (`xqua-eco-rust`)

- **Workspace discovery**: `xqua-eco-rust` locates the workspace root from `[workspace]` or `package.workspace`, expands member globs (`*`, `?`, `**`, `[...]` within a single path component), applies `exclude`, and resolves `[workspace.package]` and `[workspace.dependencies]` inheritance (`<key>.workspace = true`).
- **Refused manifest constructs**: Non-UTF-8 or BOM files, TOML parse errors, top-level `cargo-features`, `[replace]`, any `[patch]` table, unreadable path dependencies, duplicate member names, nested `[workspace]`, `package.workspace` outside the package tree, and invalid SemVer requirements exit `2`.
- **`Cargo.lock` v3/v4 byte-identical I/O**:
  - `CargoLock` parses packages, sources (`registry+`, `sparse+`, `git+` with typed `GitRef` and OID), dependencies, `replace`, `[[patch.unused]]`, and `[metadata]`; `path+` sources refuse.
  - Serialization reproduces `cargo` 1.97.1 byte for byte: preserving leading `#` comments and marker lines, ordering packages by `(name, SemVer, source kind, URL)`, ordering dependency strings identically (disambiguating version/source only when collisions exist), emitting `[[patch.unused]]`, and trimming trailing blank lines.
  - `xqua lock [--check]` checks or rewrites `Cargo.lock` preserving Unix file mode (`0644` when new). `xqua fetch` adds semantic validation (members are path packages, registry source + checksum present, no git or locked replacements, direct requirements satisfied), failing with `lock.stale` on mismatch.
  - `xqua lock --update [--manifest-path <P>] [-p|--package <SPEC>...] [--precise <VER>] [--offline] [--sandbox auto|require|off] [--json]` generates or updates `Cargo.lock` from `Cargo.toml` by delegating `cargo generate-lockfile` (when `Cargo.lock` is absent; `-p` requires an existing lockfile and refuses with `lock.missing`) or `cargo update` to the adopted toolchain's `bin/cargo` with an ephemeral isolated `CARGO_HOME` (`<home>/build/scratch/ephemeral/<rand16>`). On Linux, Landlock mounts only the workspace root and ephemeral scratch read-write, the adopted toolchain read-only (never `~/.cargo` or `$HOME`), and sets `network = !offline` (blocking TCP `bind`/`connect` on ABI >= 4 when `--offline`). After Cargo exits `0`, `xqua` reloads, validates (`Workspace::validate_lock`), and writes canonical v3/v4 bytes to `Cargo.lock`, rolling back `Cargo.lock` on any validation, write, or dirty nonzero-exit failure (`lock.rollback_failed`, exit `4`, if restore fails). It reads `xqua.lock` read-only (enforcing any pin for the host), never mutates `xqua.lock`, and refuses Cargo-less toolchains before spawning with `toolchain.component_missing` (exit `2`).

## Sparse Registry Fetch and Safe Extraction (`xqua-fetch`)

`xqua fetch` validates `Cargo.lock` and materializes every locked crates.io package into the CAS:

- **Sparse index & `config.json`**: Cached under `registry/index/<host>/...` and `registry/config/<host>.json` alongside `.meta.json` (`ETag`, `Last-Modified`, fetch timestamp, status, body SHA-256). Torn bodies count as cache misses. Supports `--offline` (`registry.offline_miss`) and `--refresh`.
- **Network trust boundary**: HTTPS only (except literal loopback test registries), index host must equal registry host, download host must equal registry host or `static.crates.io` (loopback download allowed only for loopback registries). Credentials, proxies, `file:`, `ext::`, and HTTP redirects are refused.
- **Bounded worker pool**: `min(--jobs or [jobs].cpu, 8)` workers run index fetches, streaming downloads (100 MiB cap), dual checksum checks (index SHA-256 `registry.checksum_mismatch`, then lock SHA-256 `registry.lock_index_mismatch`), and extraction in parallel under rank `15` (`registry/locks/crate/<name>-<version>.lock`), then serialize publishing CAS blobs, tree, `pkgs/<k[..2]>/<k>`, and `state/roots/fetch-<lock_root_id>` under rank `20`.
- **Safe tar extraction**: Extracts into `<32 hex>@<name>@<version>` staging dirs (stale dirs older than 1 h cleaned under rank-15 `try_lock`). Accepts regular files and directories only. Refuses symlinks, hardlinks, devices, FIFOs, GNU sparse files, absolute/traversal paths, backslashes, NUL bytes, drive/UNC prefixes, Windows reserved device names, trailing dots/spaces, setuid/setgid/sticky bits, duplicate or case-colliding paths, file/directory conflicts, malformed/duplicate PAX headers, or files exceeding 256 MiB per file, 1 GiB total, 100,000 entries, 4096-byte paths, or depth 64.
- **Events**: Emits `fetch.requested`, `fetch.completed`, `fetch.failed`, and `fetch.yanked` (when a locked version is marked yanked in the index).

## Toolchain Adoption (`xqua.lock`)

`xqua toolchain resolve|show` discovers the active Rust toolchain from `rust-toolchain.toml` (or legacy `rust-toolchain`, or `--channel`) without downloading toolchains:

- Channels (`stable`, `beta`, `nightly`, SemVer, optional date/host triple, or installed rustup name) and explicit `path` toolchains (must contain `bin/rustc`, with `bin/cargo` optional, and any declared components/targets) are probed (`rustc -vV`, and `cargo -V` when `bin/cargo` is present) and stored under `toolchains/rust/<id>.toml`. Toolchains with `bin/cargo` hash under `xqua/toolchain/v1`; Cargo-less toolchains hash under `xqua/toolchain-nocargo/v1`.
- `xqua.lock` sits at the workspace root (`version = 1`, `[[toolchain.rust]]` entries sorted by host with `host`, `channel`, `release`, `commit_hash`, optional `cargo_version`, `source`). Unknown keys refuse (`xqua_lock.unknown_key`); version > 1 refuses (`xqua_lock.version_ahead`); an empty or non-string `cargo_version` refuses (`xqua_lock.invalid`). Native `xqua build|check|test|clippy` run on Cargo-less toolchains without setting `CARGO`, while `--via cargo` refuses before locking or spawning with `toolchain.component_missing`.
- A project with no toolchain file selects its toolchain once with `xqua toolchain resolve --channel <c>` (for example `--channel stable`). The channel is recorded in `xqua.lock`, and later `xqua toolchain resolve|show` and `xqua build|check|test|clippy` use it; a toolchain file that names a channel or a path always wins. With neither, the commands exit `2` with `toolchain.no_channel` and name that command.
- Rank `22` (`state/xqua-lock.lock`) serializes `xqua.lock` read-modify-write and re-probes after writing (`toolchain.path_changed` retry). `--locked` refuses missing or mismatched pins (`toolchain.pin_missing`, `toolchain.pin_stale`).

## The `--via cargo` Bridge (`xqua-bridge`)

For unsupported target kinds, flags, or projects requiring stock Cargo, `xqua build|check|test|clippy --via cargo [CARGO_ARG...]` runs `cargo` as a single foreground action:

- **Refusals before execution**: Nested execution (`XQUA_IN_ACTION` -> `conformance.nested_bridge`), missing lock, unsupported lock features (`git`, `patch`, `replace`, alternate registries), path dependencies escaping the workspace root, denied `.cargo/config*` keys (`source`, `registries`, `patch`, `paths`, `include`, `unstable`, `build.rustc*`, `build.rustdoc`, `build.target`, `target.*.runner`, `[env]` with `force = true`, conflicting aliases), and denied CLI flags (`--config`, `--target-dir`, `--manifest-path`, `-Z`, `+toolchain`, duplicate `--target`). Everything after `--` passes to Cargo verbatim.
- **Read-only vendor dir**: `<home>/build/vendor/dirs/<vendor_id>/` (keyed by exact `Cargo.lock` bytes) is materialized read-only (`0555` dirs, `0444`/`0555` files) with `.cargo-checksum.json` and `.xqua-vendor.json` under rank `21`. Every run verifies `files_digest`; if a build script attempts to modify vendored files, the failure is diagnosed as `conformance.vendor_write`.
- **Per-checkout build dir**: `<home>/build/cargo/dirs/<buildkey>` under rank `27`. Dev runs hold rank `27` shared; gate runs hold it exclusive and invalidate path-package `.fingerprint` entries before running Cargo (`--frozen --config source.crates-io.replace-with="xqua-vendor"`).

## Native Build and Test Engine (`xqua-engine`)

`xqua build`, `xqua check`, `xqua test`, and `xqua clippy` (without `--via`) execute natively inside `xqua-engine` (`#![forbid(unsafe_code)]`), invoking `rustc`, `clippy-driver`, `build-script-build`, and `rustdoc` directly through the `xqua-build` scheduler. On Linux, `rustc`, `clippy-driver`, and build scripts run under Landlock when the kernel supports it. `[build] sandbox` in the home config is `auto` (enforce when available), `require` (refuse with `sandbox.unsupported` when the kernel cannot enforce the policy), or `off`. Writes are limited to the unit output directory, `target/tmp` for tests, and the action scratch directory. The workspace, toolchain, and system library paths stay read-only. Network is off for dev builds. A cached `off` result is not replayed under `auto` or `require`, and a `network = true` result is not replayed when the request denies network.

### Supported Surface

- Common flags: `--in <session>`, `--json`, `-p`/`--package <pkg>`, `--workspace`/`--all`, `--release`/`-r`, `--profile <name>` (mutually exclusive with `--release`/`-r`), `--target <triple>` (single target per invocation; `.json` specs refused), `--features`, `--no-default-features`, `--all-features`, `-j`/`--jobs N` (plus accepted no-ops `--locked`, `--offline`, `--frozen`).
- Target selectors: `--lib`, `--bins`, `--bin <name>`, `--tests`, `--test <name>`, `--all-targets`. Root `[lib]` targets support `lib`, `rlib`, `proc-macro`, `cdylib`, and `staticlib` crate types (pure `cdylib`/`staticlib` or mixed with `lib`/`rlib`, excluding `dylib` and mixed `rlib`+`cdylib`/`staticlib` with `lto = true | "fat"`); non-root and dependency `[lib]` targets require `lib`, `rlib`, or `proc-macro`.
- `xqua test` extras: `--doc`, `--no-run`, `--no-fail-fast`, optional `TESTNAME`, and `-- TEST_ARG...`. Cross-target tests (`--target <non-host>`) require `--no-run` and refuse `--doc` (`conformance.cross_test_unsupported`).
- `xqua clippy` extras: `--no-deps` (before or after `--`), and validated lint flags after `--` (`-D`/`--deny`, `-W`/`--warn`, `-A`/`--allow`, `-F`/`--forbid`, `--force-warn`, `--cap-lints=allow|warn|deny|forbid`). Registry dependencies, proc-macros, and build-script execution reuse existing `check`/`build`/`run` slots and the shared registry store; linted units use separate `UnitMode::Clippy` slots keyed over `clippy-driver`, lint flags, `CARGO_PRIMARY_PACKAGE`, and every `.clippy.toml`/`clippy.toml` along `pkg_dir..=workspace_root`. `CLIPPY_*` environment variables (other than `CLIPPY_TERMINAL_WIDTH`), `--fix`, and arbitrary flags after `--` refuse and direct callers to `--via cargo`.
- Exit codes: `0` pass, `101` failed compile/test/doctest unit, `128 + signal` signaled unit, `130` cancelled (`SIGINT`/`SIGTERM`/`SIGHUP`).

### Unit Graph and Content Keys

- **Planning**: Validates environment (rejecting caller `RUSTFLAGS`, `CARGO_TARGET_<T>_RUSTFLAGS`, `CARGO_TARGET_<T>_LINKER` for both host and target, `RUSTC`, `RUSTDOC`, `RUSTC_WRAPPER`, `CARGO_PROFILE_*`, `CARGO_BUILD_TARGET`, and non-`warn` `CARGO_BUILD_WARNINGS`), scans `.cargo/config*` and `$CARGO_HOME/config*` for host and target overrides, caches `rustc --print=sysroot --print=cfg` per `(toolchain_id, target)` under `build/engine/cfg/` (verifying `<sysroot>/lib/rustlib/<target>/lib` contains `rust-std` `.rlib`s, else `toolchain.target_missing`), computes `enginekey` (16 hex), runs preflight GC, locks vendor (`21` shared) and engine dir (`26` exclusive, waiting up to `--lock-timeout`, default `120` s, with `0` failing fast before returning `engine.busy`), and builds the unit graph.
- **Unit graph**: Resolves Resolver 2 features (`dep:`, `dep/feat`, `?/`, optional deps, renames, Host vs Normal split) with separate host and target platform `cfg(...)` masks, built-in and custom profiles (`dev`, `release`, `test`, `bench`, and `[profile.<name>]` inheriting up to depth 16 down to `dev` or `release`, ignoring unreachable custom tables, with `build-override` and `package."*"`), host vs target `CompileKind` separation (build scripts, proc-macros, and host deps compile for the host triple without `--target`), `lib`/`rlib`/`proc-macro`/`cdylib`/`staticlib`/`bin`/`LibTest`/`BinTest`/`Test` targets, build script compiles and runs, and `DoctestPlan` (`rustdoc --test`). Computes deterministic 16-hex `-C metadata` and `-C extra-filename` (`xqua/rustc-meta/v1`, `xqua/rustc-extra/v1`).
- **Keys**:
  - `rustc_pre` folds toolchain ID, target, emit, normalized argv, normalized env, `scope` (`checkout_id` or `"portable/v1"`), dependency closure digests, script digests, linker ID (`xqua/linker/v1`), crate root, and raw vendor dir; `rustc_key` adds the tokenized `dep-info` manifest and `option_env!` values.
  - `bs_pre` folds script binary digest, normalized script env, scope, and vendor dir; `bs_key` adds `rerun-if-changed` and `rerun-if-env-changed` values. Dependent units fold only `xqua/script-out/v1` (directives + `OUT_DIR` tree), cutting off downstream rebuilds when a script produces identical outputs.
  - Paths are tokenized (`<ENGINE>`, `<VENDOR>`, `<WS>`, `<TOOLCHAIN>`, `<SYSROOT>`); `--color`, `--diagnostic-width`, `NUM_JOBS`, and jobserver paths never enter a key.
  - **Environment isolation**: In dev runs, units inherit `base_env` (forwarding caller `RUSTC_*`/`SOURCE_DATE_EPOCH` into `rustc_pre`). In gate runs (`xqua run --gate`), zero caller environment is forwarded (`test_gate_engine_fixed_env`).

### Capacity Grants, Jobserver FIFO, and Scheduling

- `crates/xqua-engine/src/capacity.rs` enforces a tight bound of `jobs` live capacity grants (`Grant` is non-`Clone`, non-`Copy`, checked against leaks with `engine.grant_leak`).
- `<engine dir>/jobserver.fifo` is seeded with `jobs - 1` tokens; each dispatched unit takes the implicit token when free, else one FIFO token, allowing full `jobs`-way concurrency across `rustc` and `cc-rs`/jobserver-aware build scripts.
- Coordinator state follows a total transition table (`engine.invalid_transition`). Workers run under `rank_floor(28)` and `catch_unwind` (a worker panic emits `engine.worker_panic`, returns the grant, and prevents coordinator hangs).
- Pipelining starts library consumers on the producer's `--json` metadata artifact message; link units wait for all closure libraries; script runs wait for their script binary and `links` dependencies' runs.
- Compiled root binaries and root `cdylib`/`staticlib` libraries are uplifted to `<root>/target/[<triple>/]<profile-dir>/<artifact>` (`debug`, `release`, or custom `<name>`) via temp file, fsync, and rename when digests differ (never hardlinked). Test suites execute sequentially via `Scheduler::run_ephemeral` with `CARGO_TARGET_TMPDIR` and `CARGO_BIN_EXE_*` populated; `xqua test` strips `XQUA_IN_ACTION` for ephemeral test processes so tests invoking `xqua` succeed.

### Compile-Window Rule and Stat Caches

- **Compile-window rule**: Before spawning each unit, the worker refreshes `<root>/target/.xqua-engine/clock/w<n>` (`t0`). After exit `0`, any input outside `<engine dir>` and `<vendor dir>` with `mtime >= t0 - 1s` or `ctime >= t0 - 1s` (or on another device) marks the unit `racy`: outputs are used, the receipt records `racy`, and no slot is written so the next run recompiles.
- **Dev-run stat caches** (all bypassed in gates):
  - **Unit stat cache** (`<engine dir>/<profile>/statcache`): Maps `(dev, ino, size, mtime_ns, ctime_ns, blob, hashed_at_ns)` against a run sentinel (`clock/run`), trusting entries strictly older than `hashed_at_ns - 1s`.
  - **Vendor stat cache** (`build/vendor/statcache/<vendor_id>.json`): Parallel stat walker (up to `min(8, CPUs)` threads) over `(size, mtime, ctime, inode, mode)` stamped against `build/vendor/statcache/clock`; any mismatch or walker fault falls back cleanly to full SHA-256 rehash.
  - **Toolchain probe cache** (`toolchains/rust/probes/<key>.json`): Replays `rustc -vV` and `rustc --print=cfg` when probed binaries, `which` paths, and `lib/rustlib/components` keep their stat tuples older than `clock - 1s`.

### Shared Registry Output Store (`build/shared/`)

`crates/xqua-engine/src/shared.rs` shares compiled registry libraries, proc-macros, build-script binaries, and build-script `OUT_DIR` runs across all checkouts and sessions sharing a home and `Cargo.lock` bytes:

- **Layout**: `turnstile.lock` (19), `store.lock` (23), `flock.probe` (requires kernel `flock` exclusion, else `build.store_unsupported`), `u/<pre2>/<pre>/<key>/` (compiled artifacts `0444`/`0555`, `entry.json`, `<key>.used`, `poisoned`), `r/<bs_pre2>/<bs_pre>/` (`meta/entry.json`, read-only `root/`, `used`, `poisoned`, `local`), `claims/<pre>.lock` (try-only, inherited by action supervisor group), `scratch/<pre>/`, `clock/`, `ledger`, `gc.pending`, `gc.last_full`, `tmp/`, `trash/`.
- **Static portability & per-run placement**: A registry unit without `<WS>` tokens in its normalized argv/env and depending only on portable script runs is `Portable` and keys with `scope = "portable/v1"` and empty `base_env` (fixed `NUM_JOBS` and per-unit `TMPDIR`). On a cache miss, a worker acquires an advisory claim (`Blocking waiting for the shared claim on <unit>` on deferral), executes, passes both the workspace and store-device compile-window checks, and publishes atomically. Divergent concurrent outputs set forward-only `poisoned` markers (`build.shared_divergent`); corrupt fetches poison and fall back (`build.shared_corrupt`).
- **Gates**: `xqua run --gate` re-verifies every fetched compile artifact byte-for-byte, bypasses all stat caches, and forces `RunScript` units (`fallback:gate`) and their readers (`fallback:reads`) to execute locally against the committed-HEAD tree, recording `shared_from` provenance in the receipt and evidence record.
- **Budgets & GC**: Controlled by `config.toml` `[build]`: `engine_dir_budget_bytes` (50 GiB), `dir_budget_bytes` (100 GiB), `shared_budget_bytes` (30 GiB), `joint_dir_budget_bytes` (120 GiB), `vendor_budget_bytes` (20 GiB), `target_budget_bytes` (20 GiB, warning only), `low_disk_bytes` (2 GiB), `shared_claim_wait_secs` (120 s), `shared_gc_wait_secs` (30 s), `shared_gc_busy_skips` (3), and `shared_gc_interval_secs` (3600 s). An append-only `ledger` + `gc.pending` / `gc.last_full` ensures warm no-op builds read zero directories under `build/shared/`.

### Self-Dogfooding (`make dogfood`)

`xqua` validates its native engine by building the release CLI and running `fetch`, `check`, `build`, and `test` over its own 19-crate workspace using an isolated `target/dogfood-home` (`make dogfood`):

```sh
xqua fetch
xqua check --workspace --all-targets
xqua build --workspace
xqua test --workspace
```

The end-to-end and test suites (`scripts/e2e/toolchain.sh` and `crates/xqua-cli/tests/native_test.rs::corpus_dogfood_xqua`) additionally verify `xqua test --workspace --no-run` executes 0 units on a warm no-op.

## Honest Limitations and Ceilings

- **Toolchain & platform**: Verified on Linux `x86_64` with Rust `1.97.1`; macOS and Windows native engine paths are unsupported (`conformance.platform_unsupported`). Cross-compilation supports a single `--target <triple>` per invocation: `xqua check` and `xqua clippy` work for any installed `rust-std`, while `xqua build --target <triple>` is limited to `rust-lld` targets (such as `wasm32-unknown-unknown`) and host-linker targets without custom `target.<triple>.linker` or `RUSTFLAGS` (targets requiring external cross-GCC, NDK, or Apple SDK linkers stay on `--via cargo`). Executing cross tests without `--no-run` or with `--doc` is refused (`conformance.cross_test_unsupported`).
- **Manifest & target scope**: `[patch]`, `[replace]`, git dependencies, alternate/private registries, `--examples`, `--benches`, `--target <path>.json`, `dylib` root crate types, mixed `rlib`+`cdylib`/`staticlib` with `lto = true | "fat"`, `lto = "thin"`, `dir-name`, `rpath`, `split-debuginfo`, `-C incremental`, `.cargo/config.toml` `[profile.*]`, and `xqua clippy --fix` / `--explain` are not supported on the native engine (use `--via cargo` where supported, or future slices). Under `sandbox = "off"`, native `xqua clippy` keys `.clippy.toml`/`clippy.toml` only within `pkg_dir..=workspace_root`.
- **Sharing & freshness**: Registry sharing requires identical `Cargo.lock` bytes; path packages and test targets stay checkout-scoped (`Scope::Checkout`). Adding a sibling source file without editing the root file is caught by gates (which re-run path units) rather than dev dep-info scans.
- **Sandboxing**: Actions use environment allowlists and read-only vendor directories rather than a filesystem/network sandbox; undeclared proc-macro or build-script filesystem/tool/system-library reads are not tracked in content keys.
- **Test execution**: Native test suites run sequentially in Cargo order (`--no-fail-fast` supported).
- **Lockfile updates (`xqua lock --update`)**: `ceiling: xqua lock --update delegates resolution to the adopted toolchain bin/cargo (requiring a cargo component), revisit: Section F.18 native sparse-index resolver behind the same CLI contract`.
