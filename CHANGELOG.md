# Changelog

All notable changes to `xqua` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.21.0] - 2027-01-02

### Added

- `scripts/bench` and `docs/benchmarks.md`: add the external cross-OS benchmark evaluation and promotion harness covering `S0`..`S5` scenarios, publishability gates, and receipt comparison (#208, #283).
- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: add native `[[bench]]` and `autobenches` discovery, `xqua bench` (`--bench`, `--no-run`, `--affected`, `--save-baseline`, `--compare`, `--max-regression`), `cargo bench` multi-call shim routing, and the repo-agnostic `xqua bench loop` dev inner-loop profiler with RAII byte-exact source restoration (#286).
- `xqua-remote`, `xqua-cli`, and `action.yml`: add a native GitHub Actions Cache API v2 (`gha://`) `RemoteCas` backend, `remote-cache: 'off' | 'gha'` action input, and compound `xqua ci` verification command (#285).
- `xqua-cli`: add `xqua toolchain resolve tsgo [--version <ver>] [--fetch] [--json]` returning a deterministic, sandbox-readable top-level `binary_path` automatically readable inside `exec` and `task` sandboxes (#275, #287).
- `xqua-cli` and `xqua-engine`: support offline CAS-verified `package-lock.json` installation, locked package `bin` execution on pinned Node inside `[[tasks]]`, and single-task scoped secrets via `secrets` and `--secret-env` (#276, #287).
- `xqua-cli` and `xqua-session`: add `xqua session exec` to launch arbitrary interactive or batch programs confined to a session worktree inside `xqua`'s OS sandbox (#277, #287).
- `docs/json-contract.md`, `xqua-session`, and `xqua-cli`: document backward-compatible `--json` envelope and field guarantees, and add `--label <name>` metadata on `xqua session new` and `xqua run` (#278, #287).
- `xqua-session` and `xqua-cli`: add multi-repo session ergonomics including per-repo `--base <repo>=<ref>` on `session new`, sibling worktree read-only paths in sandboxed session gates, and `repo.provisional_conflict` disambiguation for local clones sharing an initial root commit (#279, #287).
- `xqua-build` and `xqua-cli`: automatically propagate unkeyed child budget hints (`XQUA_EFFECTIVE_JOBS`, `XQUA_CPU_BUDGET`, `XQUA_MEMORY_BUDGET_BYTES`) to `xqua exec`, `xqua run` / `--gate`, `xqua task run`, and `xqua session exec` (#287).

### Changed

- `xqua-engine`: cache `target_dir` and `owner.bytes` accounting with unsynced dev-mode owner refresh, back macOS Seatbelt manifest capture with `StatCache`, cut off workspace `CARGO_PKG_VERSION` invalidations when unread, enable built-in ThinLTO module caching and `[profile.release] lto = "thin"`, pipeline root unit-test execution with historical suite duration LPT ordering, and auto-select Linux sysroot `rust-lld` (#231, #284).
- `.github/workflows`: decouple CI and release cache keys from release versions and add Windows Defender exclusions in release builds (#285).

### Fixed

- `xqua-cli`: box large `Cmd` enum variants and spawn an 8 MiB main-thread stack on Windows to eliminate `STATUS_STACK_OVERFLOW` on debug builds (#287).

## [0.20.1] - 2027-01-02

### Added

- `xqua-cli`: add `xqua clean --for-cache` to prune transient engine/cargo/scratch/receipt/trash state and run unreferenced CAS GC while keeping the shared store, toolchains, vendor crates, and journal intact.

### Fixed

- `xqua-engine`: include all staged sibling workspace `Target::Bin` executables in `allowed_external_ro` (and track them for `TestResultRecord` invalidation) even when `-p` or `--affected --granularity test` omits the binary's crate from the active unit plan, and stage workspace binaries during `xqua build` as well as `xqua test` (#273).
- `xqua-build` and `xqua-engine`: track reads and directory checks inside linked git worktree `gitdir` and `commondir` paths (including relative `..` `commondir` traversals such as `<gitdir>/../../refs/heads/<branch>`) when every traversed directory is a real non-symlink directory, keeping consecutive warm builds in linked worktrees at zero executed units (#280).
- `xqua-engine`: keep all `--read-patch off` compile and run units in local checkout slots so consecutive `--read-patch off` runs reuse local slots (`0` executed) instead of recompiling every registry crate.

### Changed

- `xqua-cli`, `xqua-cas`, and `xqua-record`: keep `xqua doctor` fast by default by verifying CAS directory presence and short-circuiting v2 journal scans when no legacy files exist, moving full CAS object/pack/journal hashing and receipt view rebuilding behind `--verify-cas` (alias `--deep`) (#274).
- `xqua-engine`: add 85% hysteresis to over-budget shared-store GC and sweep unlocked stale files from `build/shared/claims`.

## [0.20.0] - 2026-12-31

### Added

- `xqua-workspace`, `xqua-session`, `xqua-eco-rust`, `xqua-intel`, `xqua-mcp`, and `xqua-cli`: add `[laws]` read-only session path enforcement, polyglot Check-Mutation (reward-hacking) and `unsafe`/FFI taint sentinels across Rust, TypeScript/JavaScript, Python, and Go, and `[laws.autoresearch]` sandboxed metric-gated evaluation (`xqua laws check|eval|history` + MCP `laws_check`/`laws_eval`) (#268).
- `xqua-workspace`, `xqua-eco-rust`, `xqua-intel`, `xqua-rs`, `xqua-engine`, `xqua-session`, `xqua-mcp`, and `xqua-cli`: add universal `[capabilities]` profiles (`pure`, `fs`, `net`, `clock`, `env`, `process`), polyglot static capability scanning (`xqua capabilities check|list` + MCP `capabilities_check`), `XQUA_VIRTUAL_CLOCK_MS` / `SimClock::from_virtual_clock_env`, and tighten-only runtime enforcement (`xqua test --capability-profile` and `[[gates.checks]].capability_profile`) across Rust and JS/Python/Go runners (#269).
- `xqua-workspace`, `xqua-eco-rust`, `xqua-home`, `xqua-prove`, `xqua-mcp`, and `xqua-cli`: add bounded finite-state model checking (`[[prove.model]]` declarative `xqua.model_spec.v1` specs & frontier-batched harnesses, `xqua prove model`, canonical BLAKE3 state hashing, shortest BFS counterexamples, deadlock checks, and GC-pinned CAS certificates) and `XQT1` streaming fuzz choice tapes with crash-first replay, auto-graduation into a 64-entry regression tape ring, and fresh-child shrink verification (#270).

## [0.19.0] - 2026-12-30

### Added

- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: add per-test reachability pruning (`--granularity test`) and an 8-deep local test-kept undo ring (`kept/`) so reverted edits replay without re-running unaffected tests (#263).
- `xqua-engine`, `xqua-daemon`, and `xqua-intel`: add split `check`/`lint` incremental lanes, AST outline/body `.rmeta` short-circuiting, and `MAP_SHARED` `xquad` `XQSB` binary slabs (#264).
- `xqua-engine` and `xqua-cli`: add built-in `xqua-cc` C/C++ object CAS, `MacosSdkCache` with probe `dsymutil` skipping, and opt-in `--dev-codegen cranelift` (#265).
- `xqua-engine`, `xqua-os`, `xqua-build`, `xqua-home`, `xqua-workspace`, and `xqua-cli`: add a pure-Rust, zero-dependency reversible differential binary splicer (`--link-splice off|auto|require` via `xqua-splice-cc` / `xqua-splice-link.exe`) supporting ELF64 (`x86_64` / `aarch64` Mode 1 in-place and Mode 2 appended `PT_LOAD` RX/R with `PT_PHDR` + `PT_GNU_EH_FRAME` unwinding), Mach-O ARM64 (Mode 1 in-place + `LC_CODE_SIGNATURE` SHA-256 refresh), and PE32+/COFF `x86_64` (Mode 1 in-place + MSVC `/MAP`), plus `trace_skip_dir_extra`, `SelfExe` inode verification for shims, and over-budget `splice` cache pruning (#266).

## [0.18.0] - 2026-12-30

### Added

- `xqua-workspace` and `xqua-engine`: bind non-default `[js]`, `[python]`, and `[go]` workspace config sections into `gate_settings` digests and enable `own_loopback` + Test-mode `own_pty` isolation for JS, Python, and Go engine runs (#260).
- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: add native `[patch.<source>]` path and registry overrides (refusing git patches with `manifest.patch_git_unsupported`), Cargo feature resolver 1 support in the native engine, Unix `#!` shebang `cc` wrapper `PATH`/sandbox resolution, and `xqua lock --check` parity across `package-lock.json`, `pnpm-lock.yaml`, `bun.lock`, `yarn.lock`, and `deno.lock` (#261).

## [0.17.0] - 2026-12-30

### Fixed

- `xqua-build` and `xqua-engine`: invalidate `StatCache` on host `boot_id` changes so stale metadata never survives reboots (#251).
- `xqua-eco-rust`: detect and reject normal and build dependency cycles in the native lockfile resolver while permitting `dev-dependencies` cycles (#251).
- `xqua-cli`, `xqua-os`, `xqua-engine`, and `xqua-session`: isolate cargo gate directories (`CARGO_TARGET_DIR` / `CARGO_HOME` per gate worktree) and report `--sandbox` honestly in `xqua lock` (#251).
- `xqua-engine`: grant `AccessFs::Execute` on staged sibling `Target::Bin` binaries under Linux Landlock, suppress stale `/dev/ptmx` hints when denials are unrelated, and use `min(memory.high, memory.max)` with `XQUA_JOBS` / `< 4` memory-bounded job scaling on Linux cgroup v2 (#257).
- `xqua-build`: treat resolved git worktree `gitdir`/`commondir` `HEAD` and ref files as tracked `ReadPatch` v2 inputs instead of `outside_root` (#257).
- `xqua-git` and `xqua-session`: refresh local non-URL primary source branch tips before `xqua session land` and reject landing onto a diverging or non-pinned target branch (#257).
- `xqua-engine` and `xqua-build`: ignore `test ... FAILED` lines inside captured stdout blocks when counting test results, distinguish preexisting vs test-written `target/tmp` reads (`record_output_reads`), isolate build-script UDP sockets via `own_loopback`, validate macOS supervisor program paths before Seatbelt launch, reject duplicate target names and `bin_name == "deps"`, and refuse sessionless `run --gate` when `xqua.toml` is uncommitted (#258).

## [0.16.0] - 2026-12-30

### Added

- `xqua-build` and `xqua-engine`: record user git config reads (`GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`, `HOME`/XDG/Windows git config) in `ReadPatch` v4 and bind them into unit sandbox facts (`READ_PATCH_GIT_CONFIG_VERSION = 4`) (#249).
- `xqua-engine`: add a bounded local undo cache (`<engine_dir>/kept/<pre>/<key>/`, up to 3 entries per `pre`) for unshared compile units so reverting an edit hits without recompiling, while skipping `kept/` during gates, `ReadPatchMode::Off`, and same-key active slot invalidations (#249).

### Changed

- `xqua-engine`: skip redundant incremental directory verification on warm fresh compiles when the slot is already verified, and unlink stale hard-linked executables before macOS recompiles while keeping `0o200` owner-write on uplifted outputs (#247, #249).
- `xqua-engine`: on macOS, hard-link immutable `0o555` shared executables in `Store::fetch` after BLAKE3 verification instead of copying (#249).
- `xqua-os`: replace Linux `seccomp-trace-v1` ptrace-based syscall entry/exit stops with `SECCOMP_RET_USER_NOTIF` (`seccomp_unotify`) for lower tracing overhead (#248).

## [0.15.0] - 2026-12-29

### Added

- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: add native `--example <name>` and `--examples` support across `build`, `check`, `lint`/`clippy`, `test`, `rustc`, and `xqua exec --example <name>`, including `autoexamples` discovery, `dev-dependencies` activation, `target/<profile>/examples/<name>[.exe]` artifact uplift, and `test = true` example test selection (#245).
- `xqua-engine` and `xqua-cli`: hold `SharedStoreHold` (rank-23 shared `build/shared/store.lock`) across `xqua exec` Phase 2 so concurrent `xqua clean --all` cannot reclaim shared `OUT_DIR` artifacts while a built binary runs (#245).

### Changed

- `xqua-os`: speed up Linux `ReadPatch` (`seccomp-trace-v1`) by caching per-thread `AT_FDCWD` paths across syscalls (invalidated on `chdir`, `fchdir`, `chroot`, `setns`, `unshare`, `execve`, `execveat`, `PTRACE_EVENT_EXEC`, and thread exit) and stack-buffering `read_tracee_cstr` (#244).
- `xqua-cli`: skip `build/scratch/staged` in `clean_orphan_scratch` (leaving it to `clean_staged_scratch`), skip active scratch directories when engine/shared locks or `.xqua-in-use.lock` are busy, and include `staged_scratch` in `xqua clean --all` totals (#245).

## [0.14.0] - 2026-12-29

### Added

- `xqua-session` and `xqua-cli`: add `--keep-branch` to `xqua session abandon` (also exposed via MCP `xqua_session` `abandon`) to preserve session branches that have unlanded commits, and warn on stderr when dropping unlanded commits without `--keep-branch` (#242).

### Changed

- `xqua-git` and `xqua-session`: refresh local non-URL primary sources before resolving `session new --base <branch>` so new sessions start from the current checkout commit without a manual `xqua repo add` (#242).
- `xqua-git`: check commit ancestry in `create_landing_branches` so plain fast-forwards on local sources no longer emit false `repo.diverged` warnings while preserving no-clobber on real divergence (#242).
- `xqua-session`: skip required gate checks and landing ref updates for unchanged repositories (`commit == base_commit && tree == base_tree`) in multi-repo sessions when at least one other repository has changes (#242).
- `xqua-cli`: make `xqua daemon stop` report `"not running"` (`stopped: false`) when no daemon is active (#242).

## [0.13.0] - 2026-12-29

### Breaking Changes

- `xqua-home`, `xqua-engine`, and `xqua-cli`: `xqua test` now defaults `[test] sandbox` to `"auto"` instead of `"trace"` (#240). Rust test binaries and doctests run inside the OS sandbox (Landlock on Linux, Seatbelt on macOS, restricted token on Windows) with private PTY isolation and network open unless `[test] network = false`.
  - **Impact**: Tests that read or write files outside the workspace, `$TMPDIR`, `target/tmp`, or toolchain/cargo-registry paths, or list directories above their temp directory, fail under the default `"auto"` sandbox (`xqua` prints a diagnostic note naming the mode and any denied/looked-up paths). Older generated `config.toml` files from `0.5.2`..`0.10.3` where `sandbox = "trace"` and `network = false` were written together as defaults also adopt `sandbox = "auto"` with network open unless explicitly configured.
  - **Mitigation / Migration**: Pass `--sandbox trace` for a single run, or set `[test]\nsandbox = "trace"` in `~/.xqua/config.toml` to keep unsandboxed tracing globally. Repositories can tighten `[test] sandbox` to `"require"` in `xqua.toml`, but cannot loosen it below `"auto"`.
  - **Rollback**: Set `[test]\nsandbox = "trace"` in `~/.xqua/config.toml` or downgrade via `xqua upgrade --version 0.12.1`.

### Added

- `xqua-os`, `xqua-daemon`, and `xqua-build`: isolate private pseudo-terminals (`own_pty`) inside sandboxed runs (`CLONE_NEWUSER | CLONE_NEWNS` private `devpts` + `/dev/ptmx` on Linux; Seatbelt `/dev/ptmx` and `^/dev/ttys[0-9]+$` rules on macOS) so PTY-using tests run safely inside the OS sandbox without touching host terminals (#237).
- `xqua-os-sim` and `xqua-cas`: add power-loss crash simulation tests verifying write ordering and durability across `xqua-cas` and `xqua-os` (#238).

### Changed

- `xqua-os`, `xqua-cas`, and `xqua-engine`: on APFS on macOS, use `F_BARRIERFSYNC` before a rename and a single `F_FULLFSYNC` on the parent directory afterward (reducing full drive flushes per durable write to one), and run shared-store publications on two dedicated publisher threads so drive flushes do not occupy compile job slots (#238).
- `xqua-engine`: emit `-C split-debuginfo=unpacked` on macOS dev/test compiles when debuginfo is enabled and not overridden in `rustflags`, skipping `dsymutil` (#239).
- `xqua-test-support` and `xqua-eco-rust`: replace compile-time `CARGO_MANIFEST_DIR` and `build.rs` host-triple env embedding with runtime workspace discovery and compile-time `#[cfg]` host-triple detection so compiled units share cleanly across multiple git worktrees (#229, #235).
- `xqua-cli`: compact `xqua test --json` envelopes by omitting inline `receipt`, `target_dir`, `io`, `enginekey`, `read_patch_backend`, and `read_patch_mode` when `receipt_path` is present, and omitting passing suites and zero-default counters (#213, #236).

## [0.12.1] - 2026-12-29

### Fixed

- `xqua-engine` and `xqua-cli`: stage built sibling `Target::Bin` outputs under `<engine_profile>/<filename>` and grant read access to sibling binaries in `test_run`, fixing integration tests that spawn sibling binaries from the same workspace (#224, #232).
- `xqua-daemon` and `xqua-os`: honor `XQUA_NO_DAEMON=1` in daemon test helpers (#230), replace the Linux `/proc` fd check in `test_sibling_child_never_holds_action_lock` with `lsof` on macOS (#228), use channel `"9.9.9"` in `fetch_lock` tests (#227), and resolve Rust 1.97.1 clippy lints across Linux, macOS, and Windows (#225, #226, #232). CI now runs `xqua clippy` on Windows as well.
- `xqua-session` and `xqua-workspace`: prevent lost commits on partial `session land` and protect ignored files on `session restore` (#222); preserve parent repo order in `session fork`, add `xqua session snapshot-rm` and `snapshot-prune`, allow `session gate` / `session restore` transitions from `gated`, clean up failed `session new` directories (`session.workspace_empty`), compare `[scope].protected` against the merge-base with the target branch tip, default omitted `[workspace].members` to `[]` with `xqua workspace init` guidance, support `xqua run --gate <name>` without a session and worktree `xqua.toml` in `xqua task run`, and document forwarded `xqua test` flags in `--help` (#233).
- `xqua-cli`: use an incremental journal cursor on `xqua events --follow`, keep output pure JSON, and exit cleanly on broken pipe (#223).

### Changed

- Website dependencies: bump `wrangler` in `website/` (#220).

## [0.12.0] - 2026-12-28

### Breaking Changes

- `xqua-os` and `xqua-cli`: on Linux, sandboxed runs with the network off get a private network with its own loopback. This holds for Rust test suites, tasks, gates, `xqua run`, and `xqua exec`. Their processes now reach each other over TCP, UDP, and Unix sockets, which 0.11.2 refused for TCP. No setting turns it on, and no approval changes. See [Connections inside a run with the network off](docs/build-engine.md#connections-inside-a-run-with-the-network-off).
  - **Impact**, where the system allows a private network:
    - UDP to other hosts and to services of the machine stops working, and with it ordinary name lookups with `getaddrinfo`. So do connections to abstract Unix sockets of the machine. Unix sockets with a path work as before, so services behind them stay reachable; a local name service may be one of them.
    - Files of other users, root included, show the owner `65534`, and so do extra groups. Programs that check such owners can refuse them: Perl's `File::Temp` at level `MEDIUM` refuses `/tmp`, and an `sshd` with `StrictModes` that a test starts can refuse its files. `chgrp` to an extra group fails.
    - `lo` is the only network interface. Tests that look for another interface or address fail. Ports below 1024 and unprivileged ping follow the defaults of a new namespace, not the settings of the host.
    - Tests that expect loopback to fail now find it open. A user's own `[test] network = false` also allows connections inside a suite.
    - A stored failure of a run with the network off runs once more, because refused loopback can have been its cause. A stored success stays valid, also when the command skipped work without loopback; `--no-cache` runs it again.
  - **Mitigation / Migration**: most projects need no change. A run that needs DNS, UDP, or a service of the machine needs `--network`, or `network = true` on the task or gate and its name under `[[grants]]` in your `config.toml`; for `xqua test`, set `[test] network = true`. On Ubuntu 24.04, in Docker, and for root, all works as in 0.11.2 until the system allows private networks; the docs have an AppArmor profile for Ubuntu.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.11.2`. The home and all records stay valid there. 0.11.2 refuses loopback again.

### Added

- `xqua-engine` and `xqua-cli`: incremental compilation of workspace crates, off by default. Turn it on with `[build] incremental = "auto"` in the `config.toml` of the xqua home, or with `--incremental auto` for one run. From the second edit of a crate on, the compiler uses its earlier work. It helps on Linux with many edits of one crate in a row, and little on macOS. Such results stay in their checkout: they are never in the shared store, a remote cache, or a gate. If one of them can be the reason for a failed build, `xqua` builds once more without them. Earlier versions can use the same home in turns; they ignore the new results and only warn about the setting. See [Incremental compilation](docs/build-engine.md#incremental-compilation).
- `xqua-cli` and `xqua-engine`: `own_loopback` in the JSON of `xqua run`, `xqua exec`, `xqua task run`, and in `data.tests` of `xqua test` says whether a run had its own loopback. For tests, also in a task or gate, `true` means that every sandboxed suite that ran had one. A task leaves the field out when the `xqua` that it runs ended without saying it. `xqua doctor` has a new line `closed_network`. The note about a failed suite says when connections inside the run were refused too, and which step failed.

### Changed

- `xqua-build`: a finished compile or test no longer waits for the next look of the thread that watches for Ctrl-C, which looks every 20 ms. This saves about 10 ms per process on all systems.
- `xqua-cli`, `xqua-fetch`, and `xqua-bridge`: `xqua fetch` writes the folders of the registry crates in `build/vendor/c`, as its last step. Before, the first build did that. If a second passes between the two, the first build no longer waits until its crates are a second old, which it did on macOS and Windows. On Linux with ext4 it did not wait before, and the first build of ripgrep takes about as long as in 0.11.1. See [Registry Crates](docs/build-engine.md#registry-crates).
  - `xqua fetch` now uses the disk space that the first build used before, also in a CI job that only fetches. A cache that is saved after only a fetch gets about twice as large: with 119 crates the home grew from 165 to 325 MB, and its `tar.gz` from 24.7 to 47.7 MB. `xqua fetch --no-retain` writes no folders. It also sets no root, so a later garbage collection may remove the fetched sources.
  - The folders never make a fetch fail that would succeed without them. They are written when everything else is fetched, also the npm, Python, and Go packages, and not at all while less than `build.low_disk_bytes` (2 GiB by default) is free. A problem with them is a warning, and the next build tries again.
  - What is checked, and when a gate compares every byte, has not changed. Earlier versions can use the same home in turns.
- `xqua-bridge`: the check of the registry crates lists each crate once instead of three times, and twice if it had to wait.
- `xqua-engine`, `xqua-bridge`, `xqua-build`, and `xqua-os`: the build receipt says where the time went. `crates_write_ms`, `crates_wait_ms`, and `crates_check_ms` split `vendor_verify_ms`, `coordinator_ms` is the work of the thread that starts all units, `io` has `flushes` and `flush_ms`, and each unit that ran has `setup_ms`, `finish_ms`, and `publish_ms`. See [Times in the receipt](docs/build-engine.md#times-in-the-receipt).
- `xqua-cli`: when a test fails, the output of `xqua test --json` is about a third as long as before, and the compact MCP result about two thirds. They leave out what they say twice and fields at their default value; MCP `detail: "full"`, the receipt file, and, for `failure_context`, the sealed evidence still have all fields. The test, its place, the message, both sides of the diff, and the code are still there. Passing runs and compile errors have not changed. A script that reads another field of a failed test run may have to read it from there. See "Short output of a failing test" under [Supported Surface](docs/build-engine.md#supported-surface).
- `xqua-engine`: each unit in the build receipt has an `origin`. It is `local` for a unit that was compiled incrementally or was built on one that was, and `clean` for all others. `incremental` says whether the run could make local results, and why not. A traced unit has `trace_stops`, which counts how often the trace stopped its processes.

### Fixed

- `xqua-engine`: with `--read-patch off`, a build in which nothing changed no longer runs the build scripts of registry crates again (#212). Before, their results were made in the shared store but not published there, so no build could use them. Now such a script runs in its checkout, which uses the result again until the script, an input that it declares, or the `Cargo.lock` changes, as other units without a trace do. The results are still not shared with other checkouts. The first build after the upgrade runs these scripts once more.
- `xqua-engine`: two builds at the same time no longer take the output of a build script from each other. If the result of a script in the shared store was not published, the next build that ran the script emptied its `OUT_DIR`, also while the first build still read it. That build then failed with an error such as `couldn't find file .../build/shared/r/.../out/private.rs`, and passed when it was repeated. Up to 0.11.2 this could happen with every build script of a registry crate when both builds used `--read-patch off`, and by default with scripts whose result is not shared, for example because they read other files of the home (`withheld:outside_root`). Now the second build runs such a script in its own checkout. The home format and the cache keys have not changed.
- `xqua-os`: `xqua clippy --workspace --all-targets -- -D warnings` in this repository passes on macOS again, and the Windows build no longer warns about two unused imports. CI now runs clippy on macOS, on our own Mac (#209).
- `xqua-cli`: a unit test of `xqua lock` no longer expects a Linux path on macOS and Windows (#210).
- `xqua-cas`, `xqua-record`, `xqua-loops`, and `xqua-fetch`: the unit tests on a simulated file system use a home path that is valid on Windows. CI now runs the tests of the first two on macOS and Windows as well (#211).

## [0.11.2] - 2026-12-27

### Fixed

- `xqua task run`: several tasks that run `xqua`, such as a check, a lint, and a test task, no longer fail with `engine.busy` (JS, Python, and Go: `lock.timeout`) when one of them builds or tests for more than 120 seconds. In a task that is not cached, an `xqua` now waits up to one hour for the build lock of the checkout, also when a script or the `cargo` shim starts it. An explicit `--lock-timeout` still wins. Cached tasks and `--via cargo` keep 120 seconds. See [Typed Tasks](docs/workspaces-and-sessions.md#typed-tasks-tasks-and-xqua-task).
  - On Linux, the note about the wait names the command that holds the lock, and a command that would wait for its own parent, such as `xqua check` inside a test of the same checkout, fails at once instead of after 120 seconds. Both need the two in the same PID namespace.
  - Ctrl-C now also ends an `xqua fix` that waits for the lock.
  - The tools of JS, Python, and Go commands get `XQUA_IN_SUITE=1`, as Rust tests already do. Only an `xqua` that they start reads it.
- `xqua-os`: on Linux, a program that installs a seccomp filter with a listener of its own, as container runtimes do, is no longer replayed. Such a filter can hide file accesses from the trace. Before, the result was stored without them and replayed after one of these files had changed. Now the run counts as `untraced` and runs every time; with `--read-patch require` it fails with `readpatch.trace_failed`. Programs that only ask whether the kernel supports such a listener, as `man` does, are replayed as before.
- `xqua-os`: on Linux, a program whose memory xqua may not read is no longer replayed. That is a program that calls `prctl(PR_SET_DUMPABLE, 0)`, as `ssh-agent` does. Before, the files that it opened after that were missing in the record, and the old result was replayed after one of them had changed. Now the run counts as `untraced` and runs every time; with `--read-patch require` it fails with `readpatch.unsupported`. The same holds for a program whose file can be executed but not read; if that file was not part of the system, the run failed before with `readpatch.open`. A program that passes an invalid path to the kernel is replayed as before.
  - Results that earlier versions stored for the programs of these two entries cannot be told apart from complete ones, so they stay until another input changes. If you use such a program, replace its result once: `xqua run --no-cache` or `xqua task run <name> --no-cache` for a run or task, and `xqua clean --all` for builds. `xqua test --no-test-cache` runs tests without their stored results. Nothing else has to run again after the upgrade.
- `xqua-engine`: with clang as `cc`, a workspace crate whose compile is traced, such as a program that uses a procedural macro, is now shared between checkouts. Before, clang's lookups of `/include` and `/opt/rh` kept its result in the checkout (`withheld:outside_pkg`), so an edit that was taken back compiled and linked again. The absence of the two directories is still checked before each reuse. 0.11.0 and 0.11.1 use the new entries, too; older versions have entries of their own.

## [0.11.1] - 2026-12-27

### Changed

- `xqua-bridge` and `xqua-os`: the first build of a `Cargo.lock` starts sooner. The folders of its registry crates are written by several threads, and on Linux and macOS without an fsync for each file. The first run after a restart of the machine compares them with the content store and writes damaged ones again. See [Registry Crates](docs/build-engine.md#registry-crates).
  - After the upgrade, each crate is also compared once, by the first run that uses it.
  - An `xqua` that a test of `xqua test` starts syncs each file as before and compares every crate in every run.
  - A home can be used by this version and older ones in turns, and you can go back to 0.11.0 at any time. One limit applies on Linux and macOS: 0.11.0 does not notice a restart. If it checked crates that this version had just written, and the machine then crashed before they were on the disk, 0.11.0 can use damaged crates. A gate finds them. After such a crash, run this version once in each project, or delete `build/vendor/statcache/c-*.json` in the xqua home.
- `xqua-home`, `xqua-build`, `xqua-engine`, and `xqua-cli`: builds and tests use more jobs on machines with more than 4 CPUs and at least 10 GiB of memory: one per 2 GiB of memory, up to the CPU count, instead of at most 4. Memory limits of containers count. All other machines, homes with their own `mem_bytes` or `mem_per_job` under `[jobs]`, and jobs whose memory limit cannot be read keep their number. The values that earlier versions wrote into every `config.toml` count as unset, and the file is not changed. `-j N` can now also go above the default number, up to `[jobs] cpu`, but not above a memory limit that you wrote. `xqua doctor` shows the number and its source. To keep at most 4 jobs, set `cpu = 4` under `[jobs]` in the `config.toml` of the xqua home, or pass `-j 4`. See [Number of jobs](docs/build-engine.md#capacity-grants-jobserver-and-scheduling).
  - An `xqua` that a test of `xqua test` starts keeps the earlier number, unless `[jobs]` in its home names the memory.
- `xqua-build`: after a compile whose reads are recorded, xqua looks each folder up once instead of once per path in it. This saves time where lookups are slow, as in the Windows folders that WSL adds to `PATH`.
- `xqua-cas` and `xqua-engine`: outputs are hashed while they are copied to or from the shared store, instead of reading the copy again, where the file system cannot clone files. This saves time on large binaries.
- `xqua-engine`, `xqua-build`, and `xqua-os`: a build right after an edit is stored, so the next build does not compile the same crate a second time. Before, a file that changed less than a second before the compiler started always led to a second compile. Now xqua proves on Linux with ext4 that the file did not change while the compiler ran. If a file did change while the previous build compiled it, nothing was stored then, and the next build compiles that crate once more, as before. New files that the last build did not know, files that another program holds open for writing, build scripts and users of procedural macros whose reads are not traced (as with `--read-patch off`), gates, tasks, test results, and all other systems and file systems work as before. See [Compile-window rule](docs/build-engine.md#compile-window-rule-and-stat-caches).
  - A program that opens an edited file for writing in the few microseconds in which xqua looks at it waits that long. One that opens it with `O_NONBLOCK` can get `EWOULDBLOCK` and has to try again. The same holds for the files of new crates, see below.
- `xqua-bridge` and `xqua-engine`: the first build of a `Cargo.lock`, and the first after new crates were added to it, no longer waits a second before it compiles anything, on Linux with ext4. xqua proves instead that nobody writes to the new crates while it checks them. If a program has a file of a new crate open for writing, the wait stays. It also stays in gates and on all other systems and file systems. See [Registry Crates](docs/build-engine.md#registry-crates).
  - New crates get their check record from the first run that finds them a second old, so the run after the first build compares them once more.
  - If you build within a second after your own source files were written, for example right after `git clone`, a crate of your workspace that starts to compile in that second is compiled once more by the next build. The result is correct, but it is neither kept nor shared. Before, the wait hid this when the build had new crates; without new crates it was always so. It matters for a CI job that builds right after the checkout and saves its cache: the cache then lacks those crates.

### Fixed

- `xqua-engine`: a folder that a build script names with `rustc-link-search` is now read only one level deep. Before, everything below it was read for each crate that links it and again in every build. With `/usr/lib`, which `pkg-config` can name (for example for `bzip2-sys`), a build in WSL took over 20 minutes, also when nothing had changed.
  - A library in the folder that is changed, added, or removed still leads to a new link, and so does a changed target of a link to a library. `framework=` folders are still read completely.
  - A folder is still read completely if a file in it is a thin archive, whose objects often lie in a subfolder, or if a library name in `rustc-link-lib` or a `-l` flag contains a folder. The objects of a thin archive in a subfolder of another search folder are not noticed.
  - A file in a subfolder is no longer noticed if only a linker script, a link argument, or a `#[link]` attribute names it, or if it is a shared library that another one in the folder needs through its rpath. Name it with `rerun-if-changed` in the build script; Cargo needs that too. See [Keys](docs/build-engine.md).
  - After the upgrade, crates that link a folder with subfolders are compiled once more.
- `xqua-engine`: Ctrl-C and SIGTERM now also end a build while it reads a large input folder, as soon as the file that it is reading is done. Before, the build read the folder to its end first, which could take minutes.
- `xqua-engine`: on Linux, a source folder that is swapped with another one, or a link to it that is changed, while the compiler runs is now noticed, also when it is put back before the compiler ends. Before, the result could be stored for the wrong sources. The crate is compiled again by the next build. Moving a folder during a compile, for example by switching branches, can therefore cost one more compile.
- `xqua-engine`: a source file, such as one named in `include_str!`, that is deleted while the compiler runs is now noticed. Before, the result could be stored, and the next build did not report the missing file.
- `xqua-build`: a file that changed in the moment between reading its times and hashing it could be recorded with its new content and its old times. The times are now read after the hash.
- `xqua daemon status` no longer fails with `daemon.connection` while a daemon on a busy machine is stopping. It tries again for up to 3 seconds, instead of waiting 0.6, and reports that none is running once the daemon has ended.
- `xqua test`: when a failing suite stops the others (the default, without `--no-fail-fast`), the output now says which results are missing. Before, suites that were stopped or never started left no trace, so a summary like `tests: suites=1 passed=2 failed=1` looked complete.
  - Each such suite or doctest gets one line on stderr: `note: suite <id> stopped after a failure in another suite; run with --no-fail-fast to see all results`, or `not started` in place of `stopped`.
  - The summary line ends with `cancelled=N`, `--json` has the new field `tests.suites_cancelled`, and the evidence lists `tests:cancelled=N` under `unverified`. All three appear only as additions. Exit codes, and which suites are stopped, are unchanged.
- `xqua-eco-rust`: `xqua lock --generate` and `--update` add an optional dependency only when a feature turns it on, by the rules of Cargo's resolver. Before, all of them were added and searched, so the command did not finish for common crates such as `serde_json`, `memchr`, `hashbrown`, and `cfg-if`. Where it did finish, `Cargo.lock` could list crates that nothing uses. Such a lock stays valid; the next `--generate` or `--update` that resolves dependencies removes them.
  - A version without a feature that is asked for is no longer locked, also when only a feature that is off by default asks for it.
  - `xqua lock --update -p` keeps the locked versions of other crates if a solution with them exists. If none exists, it resolves the whole lock again, so with `--precise` more crates can move, where Cargo refuses.
  - When several versions of a crate are locked and a requirement such as `>=0.52, <0.62` fits more than one, `xqua lock --update -p` can point a crate to the newest of them, although it used another one before. Cargo keeps the earlier one. 0.11.0 does this too.
  - Where several solutions exist, for example for a requirement such as `>=1, <3`, xqua can choose other versions than Cargo. Cargo accepts them with `--locked`.

## [0.11.0] - 2026-12-25

### Breaking Changes

- `xqua-session`, `xqua-record`, and `xqua-cli`: a gate pass counts only under the settings it was made with, not only for the same `argv`. See [Gate settings](docs/workspaces-and-sessions.md#gate-settings).
  - **Impact**:
    - After an edit of a bound setting in `xqua.toml`, tighter or looser, earlier passes of that gate stop counting. `session gate` exits `4` with `record.gate_missing`. `session land` and `session reconcile` of a gated session exit `1` with `land.gates_changed`, and a queue entry is ejected; the session stays gated. For an `xqua task run` gate, every `[[tasks]]` entry is bound; for `xqua prove`, the registered `[prove]` table.
    - Evidence that 0.10 sealed still counts, with its approvals and signatures, if it proves the current settings. Entries that wait in a queue land as before if nothing changed. It does not count for a gate that now requires `[test]` `strict_ro_workspace = true`, `cache = "require"`, or any `confinement`, nor for an `xqua prove` gate whose commit has no `xqua.toml` at its top.
    - 0.10 evidence of an `xqua task run` gate never counts, because it does not say which tasks ran. Such gates have to run again. This also applies to `session reconcile` of work already merged upstream, and to every gated session of a workspace that requires such a gate.
    - `xqua task run` gates always execute, with every task in them, also those with `cache = true`. The same holds for an `xqua prove` gate that names `xqua` by a path or puts `--lock-timeout` before the command. An `xqua test` gate written that way is refused for Rust, as before (`conformance.nested_engine`). For other languages its command runs again, but may reuse its own stored test results.
    - An `xqua prove` gate reads `xqua.toml` in the worktree only if the gated commit contains it. Otherwise the registered `[prove]` governs. Before, a file that git ignores also counted.
    - When a gate passed more than once, any matching pass can be approved, but approvals are counted per pass. Two reviewers who approved different passes no longer meet a floor of two.
  - **Mitigation / Migration**: land or reconcile sessions in flight before you upgrade or edit gate settings. Otherwise run the named gate again on the same commit, approve the new record, and land, reconcile, or enter the queue again. No new commit is needed. Upgrade everyone who uses the home, and restart the daemon: an older `xqua` that lands compares only the `argv`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. Records written by this version stay valid there, except those of gates with `ro_paths`, and landing compares only the `argv` again. 0.10.3 counts approvals only on the first pass of a gate with the same `argv` and tree: if it reports `record.approval_missing` or `record.approvals_insufficient`, approve the oldest matching pass again.

- `xqua-cli` and `xqua-home`: tasks and gates with `sandbox = "off"` or `network = true` in `xqua.toml` run only when the user allowed them by name. See [Approval for sandbox off and network access](docs/workspaces-and-sessions.md#approval-for-sandbox-off-and-network-access).
  - **Impact**: `xqua task run`, `xqua run --gate`, the merge queue, and MCP refuse them with `grant.not_allowed` (exit `2`) until every such task (`"name"`) and gate (`"gate:name"`) is listed under `[[grants]]` in the `config.toml` of the xqua home. This includes the tasks `check-affected`, `lint-affected`, and `test-affected` that `xqua init` of earlier versions wrote into Rust projects, and CI jobs. An xqua home inside a workspace cannot approve any. Flags that you type, such as `xqua run --sandbox off`, need no entry.
  - **Mitigation / Migration**: paste the entry that the error prints. In CI, write it before the run. Move a home that lies inside a workspace. Where they are enough, use `ro_paths`, `rw_paths`, or `sandbox = "auto"` instead, which need less or no trust. Tasks and gates that run `xqua` itself mostly work with `"auto"` now: delete their `sandbox = "off"`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. It ignores the entries with the warning `unknown config key [grants]` and runs such tasks and gates without asking again.

- `xqua-cli` and `xqua-home`: a remote cache under `[remote]` in `xqua.toml` is used only when the user allowed it. See [Approval for remote caches](docs/workspaces-and-sessions.md#approval-for-remote-caches).
  - **Impact**:
    - Without a `[[grants]]` entry for the workspace, the URL, and its `token_env`, commands run without that cache and print a note with the entry to add. The exit code does not change, but builds can take longer. `--remote-require`, `XQUA_REMOTE_REQUIRE`, and `xqua remote test`, `push`, `pull`, and `exec` exit `2` with `grant.not_allowed`.
    - With `XQUA_REMOTE_URL` or a `[remote]` in the home config, `token_env` in `xqua.toml` is ignored, and `mode` there can lower the mode but no longer raise it.
    - An allowed `[remote]` without `mode` is `read`, also when the home config says `read-write`. Its token is `XQUA_REMOTE_TOKEN` or its own `token_env`, no longer the `token_env` of the home config.
  - **Mitigation / Migration**: paste the entry that the note prints into the `config.toml` of the xqua home. In CI, write it before the first `xqua` command that needs it, or set `XQUA_REMOTE_URL`, `XQUA_REMOTE_MODE`, and `XQUA_REMOTE_TOKEN`, which need no entry. Homes and jobs that use only these variables or their own `[remote]` need no change if the `xqua.toml` has no `[remote]`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. It ignores the entries with the warning `unknown config key [grants]` and uses `[remote]` of every `xqua.toml` again. Pass `--no-remote` there, or set `XQUA_REMOTE_URL` to an empty value, where you do not want that.

- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: workspace members and the packages that a command without package flags selects are those of cargo.
  - **Impact**: this concerns workspaces with a `[package]` next to `[workspace]`, and workspaces whose members have path dependencies inside the workspace directory that `members` does not list.
    - In the directory of the root package, `xqua check`, `build`, `test`, `lint`, and `exec` without package flags select the `default-members`, else only the root package. Before, a root package that `members` did not list was ignored and all other members were selected (this worked only with a `Cargo.lock` from `xqua lock --generate`), and a listed one was selected alone also when there were `default-members`. Gates and tasks with such an `argv` select the same, so a gate can pass with fewer tests than before.
    - A root package or path dependency that was not a member now is one. Its dev-dependencies belong in `Cargo.lock`, so a lockfile that `xqua lock` made without them is refused as stale. A `Cargo.lock` from cargo has them already.
    - In the directory of a path dependency that was not a member, commands without package flags select only that package. Before, they selected all members (the root package alone if `members` listed it, else the `default-members` if there were any). A task with that `cwd` does the same.
    - `exclude` also covers packages below its directories that a pattern in `members` matches: with `members = ["crates/**"]` and `exclude = ["crates/old"]`, `crates/old/a` is no longer a member.
    - A `[[test]]` with `test = false` no longer runs in a plain `xqua test`, also in gates and tasks, so such a gate can pass with fewer tests than before.
    - `[profile.<name>.package."*"]` no longer applies to these path dependencies, as in cargo. They build with other settings where a project uses it, and rebuild once.
  - **Mitigation / Migration**: add `--workspace` to commands, tasks, and gates that have to cover every member, or list them in `default-members`. In the directory of such a path dependency, only `--workspace` or `-p <package>` selects others. To keep a package below an excluded directory, list its own directory in `members`, without a pattern. To run a test with `test = false`, remove that key or add a command with `--test <name>`. Run `xqua lock --update` and commit the result. To keep a path dependency out of the workspace, add its directory to `exclude`. To keep its build settings, use `[profile.<name>.package.<package>]`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. If it reports `lock.path_unknown`, run `xqua lock --generate` there, or list the root package as `"."` in `members`.

- `xqua-engine`, `xqua-home`, and `xqua-cli`: `xqua.toml` can no longer loosen the sandbox of `xqua test` and `xqua prove`. See [Sandbox of Rust tests](docs/build-engine.md#sandbox-of-rust-tests).
  - **Impact**: `[test] sandbox`, `network`, and `strict_ro_workspace`, and `[prove] sandbox` in `xqua.toml` can only tighten what the home config or the default says. A looser value is ignored with a note. This does not change gates that run `xqua test` or `xqua prove`.
  - **Mitigation / Migration**: if a repository set `[prove] sandbox = "off"`, `[test] sandbox = "off"`, or `[test] network = true` against your own setting, change it in your own `config.toml`, or pass `--sandbox off`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. The same home works, and `xqua.toml` replaces your settings again.

- `xqua-engine`, `xqua-home`, and `xqua-cli`: Rust tests that run with `sandbox = "auto"` or `"require"` have an open network and an empty `HOME`. See [Sandbox of Rust tests](docs/build-engine.md#sandbox-of-rust-tests).
  - **Impact**: apart from gates, this concerns only runs with `--sandbox auto` or `require`, or with one of them as `[test] sandbox` in the `config.toml` of the xqua home or in `xqua.toml`. Without one, tests run without a sandbox as before.
    - The network is open unless `[test]` has `network = false`. Before, it was closed unless `network = true`. A note says so when your `config.toml` or `--sandbox` asks for the sandbox and `network` is set nowhere. There is no note when only `xqua.toml` asks for it. Gates keep their own `network`. Versions 0.5.2 to 0.10.3 wrote `network = false` into every new `config.toml`, and there it stays closed. Elsewhere, a home with `sandbox = "auto"` and `env_isolation = "strict"` shares test results over a remote cache only with `network = false`.
    - `HOME` is a new, empty directory for each suite. `CARGO_HOME` and `RUSTUP_HOME` still name the real ones, and `XDG_*_HOME` are removed. So `git` has no user name and email, and tests that expect files in the home do not find them. See [`HOME` in tests](docs/build-engine.md#sandbox-of-rust-tests) for when the real one stays. This also applies in gates, whose `sandbox` is `"auto"` unless they set another.
  - **Mitigation / Migration**: to keep the network closed, set `network = false` under `[test]` in `config.toml` or `xqua.toml` before you upgrade. A test that needs a file in the home creates it in `HOME`, and one that commits with `git` sets a user name and email.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.3`. The same home works. The network is closed again without `network = true`, and tests get your real `HOME`, whose files the sandbox closes.

### Added

- `xqua-cli`: tasks that run `xqua fmt`, `lint`, `clippy`, `check`, `build`, `test`, `sim`, or `exec`, and gates that run `xqua fmt` or `sim`, work with `sandbox = "auto"` and `"require"`. `xqua` itself runs without a sandbox, and the settings of the entry limit everything the project runs, whatever the repository, the environment, or `config.toml` say. The tasks that `xqua init` writes use `"auto"` and need no approval. See [Tasks and gates that run xqua](docs/workspaces-and-sessions.md#tasks-and-gates-that-run-xqua).
  - `xqua` 0.10.3 and earlier read such entries but fail with `home.create_dir`, so upgrade everyone who uses the workspace before you delete `sandbox = "off"`.
- `xqua-engine`: stored compile and build script results record the sandbox they were made in. Native tasks run units again whose project code ran with less (`sandbox_unenforced`).
- `xqua-cli`: `xqua exec --no-remote` and `--remote-require`, for the build of the binary.
- `xqua-cli`: `xqua test --sandbox trace` runs Rust tests without a sandbox for one run, where a setting turned it on, and still records what they read. `xqua` 0.10.3 and earlier refuse it.
- `xqua-engine`: when a sandboxed Rust suite fails, a note names a write or network attempt that the sandbox does not allow, or up to three paths outside what the suite may read. For those it cannot tell a lookup, which works, from a read, which does not. `--json` and MCP have it as `data.tests.sandbox_note`. In a task that runs `xqua test`, the note names the setting of the task. `xqua doctor` shows the sandbox of tests as `test_sandbox`.
- `xqua-cli`: `xqua workspace ls --json` prints the `gate_digest` of every gate, and gate records list their settings as `gate:<setting>=<value>`.
- `xqua-cli`: `xqua task ls` marks tasks with `sandbox=off` and `network=true`.
- `xqua-cli`: `xqua exec --ro-path <PATH>` and `--rw-path <PATH>` open a path outside the workspace to the sandboxed run of the binary. Both can be repeated. The build never sees them.
- `xqua-workspace`: `ro_paths` and `rw_paths` on `[[tasks]]` ask for such paths. They count only when the user lists them for that workspace under `[[grants]]` in the `config.toml` of the xqua home; the error `grant.not_allowed` prints the entry to add. Tasks with these keys are never cached. See [Path grants](docs/workspaces-and-sessions.md#path-grants).
  - `xqua` 0.10.3 and earlier refuse an `xqua.toml` with these keys, so upgrade everyone who uses the workspace before you commit them. They ignore `[[grants]]` with a warning.
- `xqua-cli`: `--json` and MCP results contain `remote_unapproved` when the `xqua.toml` names a remote cache that the user did not allow, and `xqua remote status` and `xqua doctor` show it.
- `xqua-workspace` and `xqua-cli`: `ro_paths` on `[[gates.checks]]` lets a gate read paths outside the workspace that the user listed for it under `[[grants]]`. It works for plain commands and for the run of an `xqua exec` gate, not for its build. Such a gate runs every time, and its evidence names the paths and says that their content is not recorded. `rw_paths`, variables, `sandbox = "off"`, and other `xqua` commands are refused. See [Gates with path grants](docs/workspaces-and-sessions.md#gates-with-path-grants).
  - `xqua` 0.10.3 and earlier refuse an `xqua.toml` with this key.

### Changed

- `xqua-engine`, `xqua-home`, and `xqua-cli`: more Rust tests work in the sandbox of `xqua test`. It is still off by default: without a setting, tests run as in 0.10.3, also with a `config.toml` from an earlier version. Turn it on with `--sandbox auto` or `require`, or with `[test] sandbox` in the `config.toml` of the xqua home or in `xqua.toml`. See [Sandbox of Rust tests](docs/build-engine.md#sandbox-of-rust-tests).
  - **Impact**, only where it is on, and in gates with `sandbox = "auto"` or `"require"` (for the network and `HOME` see Breaking Changes):
    - Tests can read and run `bin` and `registry` of the cargo home, the toolchains of rustup, and programs in `/opt`, `/nix/store`, `/snap`, and Homebrew, and read `/sys`, but not `credentials.toml`, `config.toml`, or `git` of the cargo home. A suite that reads them runs every time, also one that asks for its memory limit in `/sys/fs/cgroup`; only the number of CPUs and the CPU quota do not count.
    - When the cargo config of a repository chooses a target directory outside the workspace, tests cannot write its `target/tmp`.
    - Known limits: tests fail that open a terminal (`/dev/ptmx`), that list the directories above their temp directory, or that run `cargo`, also through `trybuild`, when it has to download a crate or the cargo home has a `config.toml`.
    - `tests.sandbox` in `--json` and the evidence line `tests:sandbox=` now say `off` under `trace`, so also by default. Before, they named a sandbox that was not in use.
  - **Mitigation / Migration**: run `cargo fetch` before tests that run `cargo`. Run tests that need a terminal with `--sandbox trace`.
- `xqua-engine` and `xqua-bridge`: an edit of `Cargo.lock` no longer rebuilds every registry crate. Only the changed crates and the units that use them run again, for `build`, `check`, `clippy`, and `test`, and also across branches and checkouts. Before, a new version number of your own package was enough to rebuild all dependencies. It is always on and needs no setting. If a linker setting names a program or library directory of the project, or a linker outside of the system directories and the toolchain, build scripts, macros, binaries, and other units that link still run again after every edit of `Cargo.lock`; plain libraries do not. See [Registry crates](docs/build-engine.md#registry-crates).
  - Without a read trace (macOS, Windows, `--read-patch off`), registry units that run a build script or use a macro still run again after a lock edit. `--read-patch off` and `auto` now have different keys for them, so on Linux switching between the two builds them again.
  - `--via cargo` is unchanged.
- `xqua-engine`: a debugger needs one source mapping per registry crate, from `/xq/vendor/<name>-<version>` to its directory below `<home>/build/vendor/c`. One mapping for all crates no longer works. Panic messages and backtraces are unchanged.
- `xqua-engine`: a registry build script or macro that reads another crate or other files of the xqua home without depending on them, or lists the `deps` directory, now runs on every build on Linux. Before, such a read was not noticed.
- `xqua-cli`: `xqua sim` tasks and gates with `sandbox = "auto"` or `"require"` are no longer replayed from cache. They run every time, and tasks now seal evidence.
  - **Impact**: `xqua sim` and `xqua fmt` gates refuse `read_patch = "require"`, also from `[build]` (`readpatch.unsupported`). In such tasks and gates, flags outside the list of the verb are refused (`native.flag_refused`), and so is an `xqua sim` task inside an `xqua task run` gate (`native.in_action`).
  - **Mitigation / Migration**: set `read_patch = "auto"` on the gate, name the `xqua` command in the `argv` of the gate itself, or keep `sandbox = "off"` with your approval.
  - **Rollback**: restore `sandbox = "off"` where you deleted it, then run `xqua daemon stop && xqua upgrade --version 0.10.3`.

### Fixed

- `xqua-build`: a test suite, task, or build step that read a file with a backslash in its name can be reused on Linux and macOS. Before, the second run stopped with `readpatch.corrupt` (exit `4`) until the stored result was cleaned up. Results that older versions stored work as they are.
- `xqua-engine`: every run of a Rust test suite, including doctests and retries, gets a new, empty temp directory (`TMPDIR`; `TEMP` and `TMP` on Windows) that is removed afterwards. Before, the runs of a suite shared one directory that was never emptied. A test that read a file left there could pass wrongly, and that pass was stored and replayed. `TMPDIR` of JavaScript/TypeScript, Python, and Go commands is now empty at the start as well. Passes stored by older versions are therefore not used again, neither those of Rust tests (`xqua/test-result/v2`) nor those of JavaScript/TypeScript, Python, and Go commands (`cli-replay-v2.json`): each of them runs once after the upgrade. Older versions keep their own stored passes.
- `xqua-build` and `xqua-os`: tasks, `xqua run` commands, and compile units outside `build/shared` start with an empty `TMPDIR`, also after a killed run. What cannot be removed no longer blocks later runs: it is moved aside. Paths that are too long for the system no longer stop the removal of a directory. Removing a directory on Linux and macOS no longer changes the mode of files in it, which a hard link can share with another directory.
- `xqua-engine`: a compiler of a unit in `build/shared` starts with an empty `TMPDIR`, and no two of them share one. Before, files of an earlier run could still be there after a killed run or while another build used the same xqua home. Reads in `TMPDIR` are not recorded, so a macro that kept a value there could give a stale result, which was stored. A unit whose macro or linker ran in a `TMPDIR` with another path than usual, because the same unit was being compiled elsewhere at that moment, is used but not stored (`withheld:temp_dir`), and a remote cache gets no compiled unit and no build script result that contains the path of its `TMPDIR`.
- `xqua-engine`: a file that a registry crate includes from outside of its directory by a path such as `<crate>/src/../../x` is now an input of the unit. Before, a change of it was not noticed. A macro can no longer take a value that it kept next to the output of its unit in an earlier run.
- `xqua-engine`: another terminal no longer rebuilds everything. Compilers and build scripts now always get `TERM=dumb`; before, they got the caller's `TERM`, and it was part of every key. A `TERM` in the `[env]` table of a cargo config is still used, now also when the caller has one. Tests, tasks, gates, and programs you run keep your `TERM`.
- `xqua-engine` and `xqua-build`: as long as cargo does not look up your git config files (cargo 1.97.1 does when `HOME` is set, and then nothing changes), a unit on Linux whose macro runs `cargo locate-project` (for example through `proc-macro-crate`) no longer runs on every build together with everything that depends on it. The `Cargo.toml` and `.cargo` files that cargo looks for in the directories above the workspace, and the absence of two certificate directories, are now recorded inputs, so the unit runs again only when one of them changes. Such a unit stays in its checkout: it is not published to `build/shared`, and `xqua remote push` and `pull` leave out its action record. It still runs every time when a symlink is on the way. Older versions refuse the record of such a unit and run it on every build, as before.
- `xqua-engine` and `xqua-build`: on Linux hosts where the compiler looks for `/opt/rh` or `/include` (seen with clang as `cc` on Ubuntu 24.04), build scripts, macros, and binaries that call it no longer run on every build. The absence of these two directories is now a recorded input, and units from a registry with it are still published to `build/shared`. When one of them exists, such units run on every build as before. 0.10.2 and 0.10.3 check and reuse such an entry; versions up to 0.10.1 refuse it and run the unit themselves.
- `xqua-cli`: `xqua remote push --all` no longer stops at a record whose read patch is missing from the local store. It leaves the record out and counts it in `skipped_missing` and in `skipped=`; `--key` still fails with `cas.missing`.
- `xqua-cli`: `xqua test --affected` runs the JavaScript/TypeScript, Python, and Go tests after an edit of their sources. It looked only at the selected Cargo targets, so in most cases it reported `"skipped": "affected"` with exit `0` and ran no test. `xqua check --affected` and `xqua lint --affected` were not affected. Expect more tests to run, and failures that were hidden before. In a repository with several languages, a change in one of them can also run the tests of the others.
- `xqua-cli`: when files changed but `xqua test --affected` selects no test, it now prints `affected: N files changed, no test selected` (also with `--quiet`), and `--json` and the MCP result contain `affected_empty: true` and `changed_files`. The exit code stays `0`, because an edit that no test depends on is a normal case.
- Documentation: `xqua test --affected` does not select a Rust test that reads another package's file at run time when only that file changes. The docs said that it misses no test.
- `xqua-cli`: Ctrl-C or `SIGTERM` during a gate that `xqua session queue step` runs no longer ejects the entry with `queue.gate_failed`. This happened with gates that run `xqua build`, `xqua test`, or `xqua exec`. The step now ends with `run.cancelled` (exit `2`), the entry keeps its place, and the next step runs the gate again. A plain gate that runs after such a gate in the same step now also stops.
- `install.sh` no longer ends with an error after a successful install when `SHELL` is not set, as in many containers.
- `xqua-cli`: `xqua run --gate <name>` without a command runs the command that the gate declares, as documented. It was refused as a usage error. A typed command must still match the declared one.
- `xqua-workspace`: the error `repo.bad_id` for a member in `xqua.toml` names the wrong value and says how to add the member. The documentation showed `repo = "."`, which was never valid.
- `xqua-cli`: `xqua workspace init` in a directory that already has an `xqua.toml`, such as a fresh clone, registers that file under the name in it and leaves it unchanged. It was refused with `workspace.already_initialized`, which now means that `--name` differs from the file. When a member of the workspace is not in the home yet, `repo.not_found` names `xqua workspace add`.
- `xqua-os`: the error `grant.missing` no longer suggests `mkdir -p`, which is not right on Windows.
- `xqua-os`: on Windows, reading the metadata of a drive root such as `C:\` no longer returns that of the current directory on the drive.
- `xqua-eco-rust`, `xqua-engine`, and `xqua-cli`: a root package next to `[workspace]` is always a member, so projects such as ripgrep no longer fail with `lock.path_unknown`, and path dependencies of members inside the workspace directory are members too (see Breaking Changes). `default-members` may contain patterns. `exclude` covers everything below its directory, but not a package that `members` lists. Without `resolver`, `xqua lock` follows the edition of the root package. In a virtual workspace it still follows the highest edition of the members, where cargo uses resolver 1. `xqua fmt` at the root formats every member.
- `xqua-eco-rust` and `xqua-cli`: the errors for a `Cargo.lock` that does not fit the manifests (`lock.stale`, `lock.path_unknown`) name the command to run, `xqua lock --update`. `xqua lock --check` now also reports `lock.stale` when a member, in its current version, or a dependency that a member declares has no entry in `Cargo.lock`. Before, it called such a file identical and only the build failed. It does not compare the versions of dependencies.
- `xqua-intel`: the stored index of a commit is built again once after the upgrade, because it lists the members and targets by the new rules. The index of an older version stays in the home for that version and is not used.
- `xqua-engine`: when only the root package is selected because the command has no package flags and the workspace has no `default-members`, a note on stderr says how many members are not selected and names `--workspace`. The same note appears in the directory of a path dependency that `members` does not list. `--quiet` hides it.
- `xqua-engine`: `panic = "abort"` in a profile no longer applies to test targets and their dependencies, as in cargo. Before, `xqua test` failed there with `building tests with panic=abort is not supported`. Bins that an integration test runs still abort. A library that both a test and a normal target need is then compiled twice.
- `xqua-engine`: `test = false` works as in cargo. A `[[test]]` with it no longer runs in a plain `xqua test`, with `--tests`, or with `--all-targets`, but still with `--test <name>`. A `[lib]` or `[[bin]]` with it now runs its unit tests with `--lib`, `--bin <name>`, `--bins`, and `--all-targets`; before, these only built it. `--affected` leaves such a target out unless the command names it, for example with `--test <name>`.
- `xqua-eco-rust` and `xqua-engine`: an `[[example]]` with `test = true` runs as a test in `xqua test` and with `--tests`, as in cargo, and `rustc-link-arg-examples` applies to it. Other examples are still not built.
- `xqua-eco-rust`: a package without `version` is accepted, as in cargo since 1.75. Its version is `0.0.0`, and `xqua metadata` reports that it is not published. Before, projects such as mdBook failed with `has no package version`.
- `xqua-eco-js`, `xqua-engine`, and `xqua-cli`: a nested `go.mod`, `pyproject.toml`, `uv.lock`, or `poetry.lock`, such as the test data of bat, no longer makes a workspace also a Go or Python workspace. Before, `xqua fetch` failed there with `no go.mod or go.work in the workspace`, and `xqua check`, `build`, and `test` ran a Go or Python step that could not succeed. A nested project still counts when you are inside its directory, when the root `xqua.toml` has a `[go]` or `[python]` table, or when `xqua.lock` pins a toolchain for it. `xqua fetch` now finds such a nested module or lockfile.
- Setup action (`InTacht/xqua@v0`): `PATH` now gets one directory that is the same for every `xqua` version (`$RUNNER_TEMP/xqua-bin`). Before, the directory name contained the version, and because `PATH` is part of the linker key, every `xqua` upgrade rebuilt units in CI. `bin-path` and `version` are unchanged. Each cache rebuilds once after this change, because `PATH` changes once.
- `xqua-engine` and `xqua-os`: on Linux and macOS, binaries, clock files, and `target/tmp` are created in directories that stay open and are opened without following links, so the output stays there also when the workspace changes during the build. A link in the path of the target directory is an error. On Linux the sandbox of a unit or test gets its output directory and `target/tmp` through the open directory, and the start fails with `sandbox.setup_failed` when the path names another one by then. The same holds for a Cargo, JavaScript, Python, or Go workspace below the `xqua` workspace, and for path dependencies there.
- `xqua-os`, `xqua-cli`, `xqua-engine`, `xqua-loops`, and `xqua-prove`: outputs of tasks, also those restored from cache, outputs of remote runs, fixes, promoted tests, and files that `xqua init` and `xqua agents sync` write are created in directories that are opened without following links below the workspace root. A link in the path of such a file is an error (for example `task.promote` or `task.restore`), also when it appears after the checks.
  - Directories that are created for task outputs and by `xqua init` follow the umask, so they usually have mode 755. Before, they had 700.
  - Outputs that `xqua remote bridge` writes refuse a link in any directory below the working directory. Before, only the last directory was checked.
  - A killed run can leave a file `.<32 hex digits>.xqua-part` next to an output. On Linux and macOS a later run that writes in that directory removes it when it is at least an hour old and no writer holds its lock. On Windows it stays.
- `xqua-eco-rust`: a package, lib, bin, test, or tested example name that is empty, a path, `.`, or `..` is refused with `manifest.parse`. cargo refuses such names too or cannot build the target. A name taken from a file, such as `tests/a\b.rs`, is refused only when that target is built. As in cargo, files and directories in `src/bin` and `tests` whose names start with a dot are no targets.
- `xqua-cli`: the warning of a native task on a system that cannot limit paths or the network names both and comes before the command starts. On Windows and macOS, a native task that builds runs after the other tasks of its wave, alone.
- `xqua-os`: on macOS, a build no longer stops with `sandbox.setup_failed` when `HOME` is a directory that the user cannot reach, as with `sudo -E`.

### Security

- `xqua-session` and `xqua-cli`: evidence made while a gate, its tasks, or its `[prove]` table was weaker no longer satisfies the gate after the settings are restored, also not through a replayed run. A gate whose settings change during the run seals nothing (`gate.settings_changed`).
- `xqua-os`: a granted path is checked before the command starts. Credentials, the xqua home, the workspace, git directories, system locations, symbolic links, and bind mounts that lead to any of them are refused. On Linux the sandbox rules are made from the checked file descriptors.
- `xqua-cli`: a repository cannot widen its own access. Requests in `xqua.toml`, and `--ro-path` or `--rw-path` in the `argv` of a task that runs `xqua exec`, need the user's entry; `config.toml` is not trusted for this when a workspace could have written it. [SECURITY.md](SECURITY.md) lists the limits.
- `xqua-cli`: a repository can no longer turn off the sandbox of its own tasks and gates, or give them network access, without the user's approval.
- `xqua-cli`: gates refuse `--ro-path` and `--rw-path` in the `argv` of `xqua exec` with `gate.override_forbidden`.

### Release Compatibility & Home Adoption

- `HOME_VERSION` is unchanged from `v0.10.3`. Stored test passes of earlier versions are not reused, so every test suite runs once after the upgrade. A read patch with facts about the directories above the workspace has version `3`. An existing `~/.xqua` is adopted in place without migration.
- **Cache keys change**: after the upgrade, every compiled unit and build script of a native build runs once, in the xqua home and with a remote cache. Results of older versions have other keys (`xqua/rustc-pre/v2`, `xqua/bs-pre/v2`) and are never reused. The sources of registry crates are unpacked once more, from the local store and without network. Until you run `xqua clean --all` or the budget removes them, the old directories in `build/vendor/dirs` and the old results take up disk space.
- Gate records gain the optional field `gate_digest`; older versions ignore it, and older records are never rewritten.
- **Once after the upgrade**: on Linux, units whose last record says that they read outside the root run once more, as they did on every build before. Those that looked up only the recorded paths are then fresh, together with the units that depend on them.
- **Rollback**: remove `ro_paths` and `rw_paths` from all tasks and gates in every `xqua.toml`, then run `xqua daemon stop && xqua upgrade --version 0.10.3`. Evidence of a gate that had `ro_paths` does not count there, so run the gate again. A session that was already gated with such evidence needs a new commit first. 0.10.3 reads the same home and does not reuse results that have the new keys, so it builds once unless its own results are still stored. It does not know `build/vendor/c` and never removes it. To free that space, delete the directory while no `xqua` runs; a newer version writes it again. 0.10.3 also runs the units that hold facts about the directories above the workspace on every build again. Its `xqua remote push --all` does not know to leave out their action records, so use `--shared` or `--key` there if absolute paths must not reach your remote cache.

## [0.10.3] - 2026-12-24

### Breaking Changes

- `xqua-cli` and `xqua-engine`: sandboxed programs cannot read or write a target directory outside the workspace that a project's `.cargo/config.toml` chose, except the binaries they start.
  - **Impact**: this concerns `build.target-dir` in a config file in or above the project that names a directory outside both the Cargo workspace and the registered checkout or session worktree. Programs started by `xqua exec`, `xqua xtask`, or `xqua prove`, integration tests with `[test] sandbox` set to `auto` or `require`, and proc macros in integration tests can no longer read or write there, except the binaries they start. An xtask that packages `<target>/release/*` fails, and so does a program or test that loads or links a shared library from beside its binary, such as a `cdylib` of the workspace. `--via cargo` exits `2` with `target_dir.untrusted_config`. Building still works, and output still goes to that directory. A target directory inside the workspace, one set in the config of your cargo home (`CARGO_HOME`, else `~/.cargo`), and runs where no sandbox is enforced (`off`, Windows) are unaffected. A cargo home inside the project, or inside a repository that contains it, counts as part of the project. A passed test result that 0.10.2 stored is still reused, even if the test would now fail because it wrote to `<target>/tmp`; `xqua test --no-test-cache` runs it again.
  - **Mitigation / Migration**: pass `--target-dir`, set `CARGO_TARGET_DIR`, or move the setting to the config of your cargo home (`CARGO_HOME`, else `~/.cargo`). For a target directory elsewhere in a monorepo, `xqua repo add <checkout>` also allows it. That opens the whole checkout to sandboxed programs.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.2`. No stored data changes.
- `xqua-bridge`: the default home `~/.xqua` is refused as a target directory also when `XQUA_HOME` names another home.
  - **Impact**: a target directory that is `~/.xqua`, contains it, or lies inside it exits `2` with `target_dir.unsafe_root`, whatever chose it. A session worktree of that home can still use its own target directory.
  - **Mitigation / Migration**: choose a directory next to `~/.xqua` instead.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.2`. No stored data changes.

### Changed

- `xqua-cli` and `xqua-engine`: when a sandboxed program fails and had no access to the target directory, a note names the directory, the config file that chose it, and how to allow it. It also says when your cargo home does not count because a repository contains it, for example when `$HOME` is one. `xqua exec --json` also reports it as `data.note`.

### Security

- `xqua-bridge`: only the user's own settings open a target directory outside the workspace to sandboxed programs. When a project's config chose it, they can read only the binaries they need. This covers `xqua exec`, `xqua xtask`, `xqua test`, `xqua prove`, native compile steps, and `--via cargo`. The path of the default home is compared after resolving symbolic links, also when it does not exist yet.

### Release Compatibility & Home Adoption

- `HOME_VERSION`, the cache keys, and all stored formats are unchanged from `v0.10.2`. An existing `~/.xqua` is adopted in place, and upgrading alone invalidates no stored result. A changed `PATH`, as with the setup action, or a newly registered checkout can cause one rebuild.
- **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.2`. No stored data changes.

## [0.10.2] - 2026-12-24

### Breaking Changes

- `xqua-eco-rust`: a `path` toolchain in `rust-toolchain.toml` must be trusted by the user.
  - **Impact**: a `path` outside `$XQUA_HOME/toolchains` and the rustup `toolchains` directory is refused with `toolchain.path_untrusted` (exit `2`). Toolchains selected by channel, including rustup-linked ones, are unaffected.
  - **Mitigation / Migration**: set `XQUA_TRUSTED_TOOLCHAINS` in your own environment (and in CI) to the toolchain directory or a parent of it. It takes several absolute paths separated like `PATH`.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.1`. No stored data changes.
- `xqua-git`: git commands run by `xqua` ignore programs named in a repository's own git config.
  - **Impact**: `core.fsmonitor`, hooks, content filters, and custom merge drivers set in `.git/config` do not run, and missing objects of a partial clone are not fetched. Commands that read git status can be slower in very large repositories that rely on `core.fsmonitor`. Filters set only in your global git config were already ignored. With `git lfs install --local`, `xqua` now compares and checks out Git LFS files as stored, so a touched LFS file can show as modified. A merge-queue rebase that needs a custom merge driver reports a conflict. A driver name containing `=`, or a conditional include during a checkout or rebase, is refused with `repo.config_unsafe`. Your own `git` commands, ssh settings from `GIT_SSH_COMMAND` or `~/.ssh/config`, and commit signing you do yourself are unaffected.
  - **Mitigation / Migration**: resolve such a rebase with your own `git`. In a partial clone that reports `repo.object_missing`, run `git fetch --refetch --no-filter` once.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.1`. No stored data changes.
- `xqua-cli` and `xqua-engine`: `--sandbox` now applies to native Rust compile steps, and a mode that cannot be applied is refused.
  - **Impact**: where the OS cannot enforce the sandbox (Windows, and Linux kernels without Landlock or, before 6.7, without its TCP rules), `xqua build`, `check`, `lint`/`clippy`, `rustc`, and `test --no-run` with `--sandbox require` exit `2` with `sandbox.unsupported`; they used to build without confinement. `--via cargo` with a `--sandbox` that differs from `[build] sandbox` exits `2` with `conformance.unsupported`; the option used to have no effect there. Runs without `--sandbox` are not refused; some of them build once more, as the compatibility note under Security says.
  - **Mitigation / Migration**: on such a host, drop the option or use `--sandbox auto`, which applies what the host supports. With `--via cargo`, drop the option, set `[build] sandbox` in the home config to the mode you need, or use the native engine.
  - **Rollback**: run `xqua daemon stop && xqua upgrade --version 0.10.1`. No stored data changes.

### Added

- `xqua-engine`: units in the `--json` receipt report `shared_lookup` (`hit`, `miss`, or `rejected`) and, for a rejected entry, `shared_reject` with a stable `reason` and the recorded `path` that differs. A unit kept out of the shared store with `withheld:outside_pkg` names the input in `shared_withheld_path` ([#164](https://github.com/InTacht/xqua/issues/164)).
- `docs/build-engine.md`: the rejection reasons, which directories are safe to delete before saving `XQUA_HOME` in a CI cache, and what else leaves such a cache with few entries.

### Changed

- `xqua-home`: when `config.toml` does not set `[gc] budget_bytes`, the limit is now 20% of the total size of the disk that holds the xqua home, at least 20 GiB and at most 120 GiB (20 GiB when the size cannot be read), instead of a fixed 10 GiB. The old limit also capped the larger `[build]` budgets, so a mid-size workspace could evict shared units it still needed. Existing homes get the new limit on upgrade without edits: `budget_bytes = 10737418240`, which 0.10.1 and earlier wrote into every new `config.toml`, now counts as unset. `config.toml` is not rewritten, and every other value still wins. For a limit of about 10 GiB, write another number, for example `10000000000`. `low_disk_bytes` is unchanged. `xqua doctor` and `xqua store gc --budget --json` report the effective limit and its source. Rolling back to 0.10.1 only means more eviction.
- `xqua-engine`: the built-in `test` and `bench` profiles share dependency artifacts with `dev` and `release` when their settings are equal, as Cargo does. `xqua build` followed by `xqua test` no longer compiles every dependency twice. The unit keys of `test` and `bench`, and of dependency libraries that declare a `cdylib` or `staticlib` next to an `rlib`, change once, so the first run after the upgrade rebuilds them.
- `xqua-engine`: a file on a different disk from both the xqua home and the workspace is hashed once per run instead of once per dependent unit, when its filesystem is local and it is more than 3 s older than the run. Nothing about it is stored. On Windows with Visual Studio on another drive, hashing one library directory again stalled the build for up to 51 s.
- `.github/workflows/ci.yml` and `docs/architecture.md`: the portable jobs key their home cache on the installed `xqua` version and no longer fall back to caches of another `Cargo.lock`, build the CLI with the test profile so the test steps reuse it, and on Windows hide the unused ATL/MFC libraries that 0.10.1 hashes repeatedly.
- `.github/workflows/ci.yml` and `docs/architecture.md`: run the `xqua-cli` integration suites in a parallel `ubuntu-24.04 (cli integration)` job, and save the home caches only on pushes to `main` (pull requests only restore). The Linux x86_64 cache starts fresh because the old one was missing shared units that the 10 GiB `[gc] budget_bytes` limit had evicted.
- `xqua-engine`: the joint limit over engine, bridge, and shared build dirs no longer empties `build/shared` when the engine dir in use is over it by itself. Shared entries are evicted only until the total fits or the store is down to half the limit, so at the start of a run disk use is at most the larger of the limit and the sum of the engine dirs in use, the bridge build dirs, and half the limit. `shared_budget_bytes` and low-disk eviction are unchanged ([#164](https://github.com/InTacht/xqua/issues/164)).

### Fixed

- `xqua-engine`: `xqua test` now hands test slots to waiting suites in arrival order. Before, a worker that finished a suite could take the free slot again before a waiting suite woke, so a long suite could wait until the queue was almost empty and then run alone at the end.
- `xqua-engine` (#163): build scripts now get `RUSTFMT` set to the resolved toolchain's own `rustfmt` when that component is installed. They used to find the rustup proxy in `~/.cargo/bin` on `PATH`, which the sandbox denies, so `bindgen` wrote unformatted bindings and the `aarch64-apple-ios` link of `quickjs-jit-sys` failed. A caller's own `RUSTFMT` is still not forwarded; an `[env]` entry in `.cargo/config.toml` still wins. The value is keyed as `<TOOLCHAIN>/bin/rustfmt`, so it holds no machine path, and every build script runs once more after the upgrade, which also replaces output cached without formatting.
- `xqua-engine` (#160): a link to a directory inside a hashed directory (`rerun-if-changed`, a native `-L` directory, or a package tree) no longer fails with `engine.hash: Is a directory`. The `x11` crate hit this on Debian and Ubuntu, because its build script adds `/usr/lib/x86_64-linux-gnu`, which holds such links. The link is followed, so a change behind it causes a rebuild; each real directory is read once, so link cycles end. In `OUT_DIR` a link to a directory is recorded by its text and not followed, because `cxx-build` links to the package directory there, which can hold `target/`; crates, links and build scripts that depend on such a script rebuild whenever one of its declared inputs changed, and a `-L` path through the link is digested at its real directory. A link to a filesystem root, to the home directory, to the xqua home, or to a directory above them is refused, and links may add at most 100,000 entries or 8 GiB to one hashed directory; the error names the link. FIFOs, sockets, and devices are recorded by type and never opened. Every `engine.hash` error now names the unit and the path.
- `xqua-engine`: a build script that reads files below a dependency's `OUT_DIR`, through a `DEP_*` value or through a path that a build-dependency exposes with `env!("OUT_DIR")`, now reruns when that output changed. It kept the old result in every read patch mode, because a read patch leaves out the engine directories. Scripts with such dependencies, and the crates that depend on them, are rebuilt once after the upgrade.
- `xqua-engine` (#161): when the sandbox does not open a compiler or SDK root that a variable such as `CC` or `ANDROID_NDK_HOME` names (for example below `$HOME/.*`), a failed build script now prints a note with the path, the variable, and the rule, and `--json` lists them per executed build script in `receipt.units[].sandbox_dropped_roots`. The rule itself is unchanged.
- `xqua-cli` and `xqua-engine`: a `[[gates.checks]]` entry whose argv is `xqua exec ...` no longer always fails with `conformance.nested_engine`. The gate builds the binary with the in-process gate engine, runs it under the gate's own `sandbox` and `network`, and seals evidence that names the commit, the digest of the binary that ran, and the evidence of its build. The binary sees the caller's `PATH`, `HOME`, `TERM`, `LANG`, `LC_ALL`, and `TZ` (on Windows also the system and MSVC variables listed in `docs/workspaces-and-sessions.md`), as any plain gate does. Those values, the arguments, the inputs, and the binary's digest make up the key of the run, and the values themselves are not written to evidence. Background children still in the binary's process group are killed when it exits. The run never replays from a cache. Such a gate refuses `--in`, `--sandbox`, `--network`, and `--read-patch` in its argv (`gate.override_forbidden`), `read_patch = "require"` (`readpatch.unsupported`), and a binary that changed around the run, even if it was restored (`gate.binary_changed`). Record formats are unchanged, and `v0.10.1` reads the new records.
- `xqua-engine`: on Linux, compile units published under `--read-patch auto` were refused by every later `--read-patch require` run, which rebuilt them in the checkout each time. The first such run now adds its input trace to the shared entry when the outputs are equal, so later runs reuse it. Entries in an existing `~/.xqua` are upgraded the same way; the entry format is unchanged and older versions read it ([#164](https://github.com/InTacht/xqua/issues/164)).
- `xqua-engine`: traced units linked with GNU ld (the default on aarch64 Linux) were always `withheld:outside_pkg`, because GNU ld looks for each `-l<name>` argument in the workspace root. The absence of such a file is now a recorded input of the shared entry, like `libgcc_s.so.1` ([#164](https://github.com/InTacht/xqua/issues/164)).
- `xqua-build` and `xqua-engine`: on Linux, a cached `xqua task run`, `xqua run`, or gate action no longer replays stale output, marked `verified`, after a file beside its external tool or in a `PATH` directory changed. Such reads were treated as trusted and dropped from the `ReadPatch`. They are now recorded by absolute path (content, absence, listings, and symlinks) and revalidated before a replay. Native Rust `xqua test` suites do the same for files they read from a path dependency outside the workspace, and two checkouts with different such dependencies no longer share a result. System directories, `$XQUA_HOME`, the tool binary, and rustup toolchains identified by the action key stay exempt. Native build units are unchanged (see the `ReadPatch` ceilings in `docs/build-engine.md`).
- `xqua-build` and `xqua-os`: on Linux, a cached task, `xqua run`, or gate action no longer overwrites your edit of a file below its declared outputs. If the action read that file, or appended to it, the read was not recorded: the next run replayed as `verified` and put the old content back. The content of such a file is now a recorded input. An action that changes its own earlier output in place (`sed -i`, `>>`, `ar r` or `zip` on an existing archive, `rustc -C incremental` started directly) now runs every time while that output exists, and `make` with `-include *.d` runs once more after each edit before it replays. Two reads there still go unseen: looking up a file without opening it, and listing a directory. macOS and Windows are unchanged, because they have no tracer.
- `xqua-os` and `xqua-build`: on Linux, a cached action no longer replays stale output in these cases, where the content reached it under another name or without a system call that names the file. Now recorded are the sources of `rename` and `link`, files read through a symlink made during the run, the `#!` interpreter and the ELF loader, paths through `/proc/<pid>/{cwd,root,fd}`, a directory whose name ends in ` (deleted)`, and files that the action only looked up through calls such as `getxattr`, `statfs`, or `chmod`. A run that deletes or renames a file it did not create is not replayed, except for a file below a declared output that it did not read. Neither is a run that mounts, enters another mount namespace, opens files through `io_uring`, reads a file in `/dev/shm` or `/run/user`, or tries to execute a file without an execute bit. Not everything is seen: `docs/build-engine.md` lists the gaps, among them other processes and the network, file times and modes (`touch` does not run a cached `make` again), and files another process creates during the run.
- macOS: results of confined test suites are no longer cached in a workspace with external path dependencies, because their files were not part of the recorded inputs. macOS and Windows have no tracer, so cached actions there still replay by key alone and are reported `readpatch:unverified`.
- Records already in `~/.xqua` or on a remote cache that may hide a read in a tool or `PATH` directory outside the system directories, or in an external path dependency of a native Rust test suite, are refused. Such an action runs again and replays from its new record after a clean run; an unsigned record on a remote cache is replaced as well. Records of actions with declared outputs are refused once too, because they may hide a read there; an older binary still replays the records that replace them. All other records keep replaying, including one whose run read and then deleted a workspace file: it cannot be told apart from an ordinary record. Run the action once with `--no-cache` to replace it. `HOME_VERSION` stays `2`. An older binary treats a new record of an action with such tool, `PATH`, or dependency directories as a miss, so switching between old and new binaries on one home runs these actions again at each switch.
- Action records pushed to a remote cache now contain the absolute paths an action looked up in its tool and `PATH` directories, including the home directory name.
- Native Rust test results that hold reads outside the workspace stay local. `xqua remote push --all` skips them, and `--key` refuses them with `remote.push_non_portable`.

### Security

- `xqua-git`: one shared command builder disables every program that repository git config can name, and allows transports only for `fetch`.
- `xqua-eco-rust`: `path` toolchains need user consent, and `xqua.lock` toolchain pins are refused with `xqua_lock.invalid` when `tool`, `host`, or `version` is `.` or `..` or holds a path separator, or when `binary_hash` is not 64 hex characters.
- `xqua-engine`: a `package-lock.json` whose install paths leave the project tree is refused with `js.materialize`.
- `xqua-engine`: the linker version probe runs only the compiler driver found on the engine's own `PATH`. A driver selected by a build script or `[env]` is keyed by its content and is not run by the probe.
- `xqua-build`: a `PATH` declared by a task no longer selects the `rustup` used to resolve tools, and a toolchain the user has not trusted is keyed by content instead of being run for its version. A result of such a tool is reused only when its input trace was recorded and still matches, so where tracing is unavailable (macOS, Windows, `--read-patch off`, or inside another traced process) these tasks run every time.
- `xqua-eco-python`: the interpreter probe runs in isolated mode.
- `xqua-os`: the action supervisor starts with an empty environment. Variables declared by a task, a test, `[env]`, a build script, or `xqua run --env` are applied only to the confined tool. Tools still receive every declared variable, and action keys are unchanged.
- `xqua-os`: a sandboxed tool gets only stdin, stdout, stderr, and the locks of its own work on Linux and macOS. Files that the caller of `xqua` left open are no longer passed on.
  - **Compatibility**: tools that run without a sandbox, including `xqua exec` and `xqua test` by default, still get them. With `--sandbox auto` or `require`, a path such as `/dev/fd/63` from a shell's `<(...)` no longer works; use a file or stdin. The job slots that `xqua` gives to build scripts are unaffected.
- `xqua-os`: `xqua` and `xquad` supervise actions with the program that is already running, even if its file was replaced or removed. On Linux the build continues with the running version. On macOS the action is refused with a `supervisor.replaced` message; run the command again.
- `xqua-daemon` and `xqua-cli`: starting the local or bridge daemon uses the same rule.
- `xqua-daemon` and `xqua-os`: the daemon serves only clients that present a secret it writes to `run/xquad.secret` at each start. No sandbox policy on Linux or macOS grants that file, so sandboxed processes are refused. `SECURITY.md` lists the limits.
  - **Compatibility**: nothing changes for commands you run yourself. A new client works with a 0.10.1 daemon. A 0.10.1 client is refused by a new daemon and runs its work itself; it cannot stop that daemon, so use the new version for `xqua daemon stop`, or let the daemon end after its idle timeout. A 0.10.1 daemon that is still running does not have this check: run `xqua daemon stop` after the upgrade. An `xqua` inside a sandboxed task still needs an `XQUA_HOME` that the task may write.
- `xqua-os`: on macOS the sandbox also closes the state files of the bridge client by name, and its rule for the daemon socket uses the filter form for Unix sockets.
- `xqua-os`: when a sandbox policy covers the xqua home in use or the default `~/.xqua`, for example a home inside the workspace, or when a secret file of such a home has another hard link, `xqua` empties and deletes the secret files, turns the local daemon and the bridge daemon off in that home, and leaves the note `run/sandbox-readable`. A file there that is not an xqua secret keeps its content, and only its name in the home is deleted. Work runs without them. To use them again, move the home out of the workspace, delete other links to its secret files, and delete the note.
- `xqua-cli` and `xqua-engine`: `xqua build`, `check`, `lint`/`clippy`, and `rustc` accepted `--sandbox auto|require|off` for Rust and ignored it, so `--sandbox require` ran build scripts unconfined when `[build] sandbox = "off"`. The option now decides the sandbox of that run's `rustc` units, build scripts, and proc macros. `xqua test --sandbox require` confines the build as well as the test binaries, while `off` there still leaves the build as configured. Test receipts and evidence name the sandbox of the test binaries. Stored compile results do not record how they were confined, so use the same `[build] sandbox` on every machine that writes to a shared remote.
  - **Compatibility**: a run whose `--sandbox` differs from `[build] sandbox`, and every run with an explicit `require` (also `exec`, `fix`, and `prove`), keeps its results under its own keys, so its first run builds everything once. The compile steps of `prove` do the same when `[prove] sandbox`, in the home config or in `xqua.toml`, differs from `[build] sandbox`, so those users rebuild once. So does a native Rust gate when exactly one of its own `sandbox` and `[build] sandbox` is `off`; gates with other settings, including the defaults, keep their keys. All other runs without the option keep their keys. `--via cargo` refuses a `--sandbox` that differs from the setting with `conformance.unsupported` instead of ignoring it.
- `SECURITY.md`: corrected which steps run in the OS sandbox on each platform, and which caller variables a gate receives.
- `xqua-engine`: sandboxed rustc units, build scripts, and tests read only build artifacts from the engine directory and this build's own outputs from the shared store. `xqua`'s own records there, which can name and hash files the sandbox denies, are no longer readable. Existing caches stay valid.
- `xqua-eco-go`: Go tool probes set `GOTOOLCHAIN=local`, as Go builds already did, so `go.mod` no longer selects or downloads a toolchain during `xqua toolchain resolve`.

### Release Compatibility & Home Adoption

- `HOME_VERSION = 2`, `XQUA_LOCK_VERSION = 1`, `INDEX_SCHEMA = 5`, and `PROTO_MIN = PROTO_MAX = 1` are unchanged from `v0.10.1`. Existing `~/.xqua` directories are adopted in place without migration. The first build after the upgrade can rebuild most units, because some cache keys changed.
- Run `xqua daemon stop` once after the upgrade, so that a daemon of the old version does not keep running.
- **Rollback**: Run `xqua daemon stop && xqua upgrade --version 0.10.1`.

## [0.10.1] - 2026-12-22

### Added

- `xqua-build`, `xqua-engine`, `xqua-daemon`, and `xqua-cli`: wired `xquad`'s `DaemonWatchService` and `WarmHashCache` into `xqua-daemon` IPC (`watch_register`, `watch_hash_files` capped at `MAX_HASH_BATCH = 512`, `watch_status`, and `DaemonStatus::active_watch` in `xqua daemon status --json`), attached `WarmFileHasher` (`DaemonWarmFileHasher`) to `xqua-engine`'s `StatCache` on dev-mode local misses while preserving gate-mode bypass and the 2-fsync warm no-op budget, and wired `WritePatch` emission/materialization (`Scheduler::materialize_outputs`) with `Cas::retain_write_patch_keys` GC retention while keeping `output_tree` and `HOME_VERSION = 2` backward-compatible.

### Changed

- `xqua-cli`: expose `"binary_path"` in `xqua toolchain resolve --js/--tsgo/--tool --json` and `xqua toolchain show --js/--tsgo/--tool --json`, and allow `xqua toolchain resolve --tsgo` without `--fetch` to reuse an already-staged `tsgo` binary from `~/.xqua` when `tsgo` is absent from `PATH`.
- `README.md`: refresh current version notes to `v0.10.1`.

### Fixed

- `xqua-eco-js`: fixed `scan_punct` in `syntax.rs` to advance by `ch.len_utf8()` instead of 1 byte over multibyte UTF-8 punctuation (such as `'›'`) so subsequent token slicing never panics off a char boundary, and ensured regex escape scanning advances by full UTF-8 character width.
- `xqua-eco-rust`: in `validate_lock_with_closure`, report `lock.stale` naming both the locked version and on-disk path dependency version when a locked path package exists in the reachable path closure at a different version, instead of `lock.path_unknown`.

### Release Compatibility & Home Adoption

- `HOME_VERSION = 2`, `XQUA_LOCK_VERSION = 1`, `INDEX_SCHEMA = 5`, and `PROTO_MIN = PROTO_MAX = 1` are unchanged from `v0.10.0`. Existing `~/.xqua` directories are adopted in place without migration.
- **Rollback**: Run `xqua daemon stop && xqua upgrade --version 0.10.0`.

## [0.10.0] - 2026-12-22

### Added

- `xqua-os`, `xqua-os-sim`, `xqua-cas`, `xqua-home`, `xqua-build`, and `xqua-daemon`: added zero-new-crate native OS file watchers (`inotify` on Linux with `IN_MOVED_TO` directory rename handling and wake pipe, `FSEvents` on macOS with explicit CoreServices/CoreFoundation links and mutex-guarded run-loop shutdown, `ReadDirectoryChangesW` on Windows with overlapped I/O cancellation tracking and `FsKind::Network` probe, plus deterministic `SimWatcher`/`SimWatcherControl` and stub fallback), optional `[watch]` home config (`HOME_VERSION = 2` compatible), `xquad`'s `WarmHashCache` (global monotonic `watch_epoch` bumped inside the state mutex, `WatchRootId` anti-ABA checks, canonical path keying, `fstat` + post-hash re-stat, conservative wall-clock racy-stat guards, degraded bypass, bounded LRU/byte caps, and `CAP_WATCH_V1`/`CAP_WRITE_PATCH_V1` capabilities), and canonical CAS `WritePatch` manifests stored under `DOMAIN_BLOB` (`Cas::with_shared_blob_path`, `Cas::retain_write_patch_keys` retaining manifests and referenced child blobs under rank 20, `reflink_new` with `O_CREAT|O_EXCL|O_NOFOLLOW` on Linux and `clonefile` on macOS, `copy_file_exclusive`, exact `0o444` Unix read-only hardlink sharing, Windows no-unprotect replace, reserved/ADS/symlink-escape validation, and LIFO rollback).
- `xqua-os`, `xqua-home`, `xqua-workspace`, `xqua-build`, `xqua-record`, `xqua-engine`, and `xqua-cli`: added hybrid macOS Seatbelt test-result caching (`confined-seatbelt-v1`, status `"confined"`, local CAS only), explicit `[test].confinement = "auto"|"package"|"workspace"` and `[test].inputs` (max 256 safe repo-relative patterns rejecting `.`, `.git`, and `target`), explicit `[gates].test_cache = "verified_or_confined"` (keeping `"verified_only"` strictly Linux `seccomp-trace-v1` and recording `tests:replayed_confined=<N>` inside `VerificationSummary.assumptions` so `EvidenceBody` stays rollback-compatible with zero `record.chain_break`), and opt-in `[[tasks]].stage_inputs = true` (separate RO `in/`, RW `out/`, and `tmp/` staging under `<home>/build/scratch/staged/`, `Sharing::Reflink` with `clonefile` on macOS, hardlink-safe `chmod` and `racy_read` suppression strictly for unshared inodes, rank-28 held through atomic output promotion, `task.stage_mutated` aborting promotion, and `xqua task run --why-rerun` hinting `stage_inputs = true` on `racy_read`).

### Changed

- `xqua-build`, `xqua-daemon`, and `xqua-cli`: `ResultRecord` appends optional `write_patch_blob` and `write_patch_entries` fields (`serde(default, skip_serializing_if = "Option::is_none")`), keeping legacy records backward-compatible; `xquad` idle-reap stops and joins watch workers cleanly before releasing locks.
- `xqua-engine`: `CleanReport` adds `staged_scratch` sweeping stale `<home>/build/scratch/staged/*` directories older than `gc.grace_secs` via rank-28 try-lock.
- `AGENTS.md`: updated the non-Linux `ReadPatch` ceiling note to reflect macOS `confined-seatbelt-v1` local test caching while keeping live syscall tracing Linux-only and Windows `Unsupported`.
- `README.md` and `website/public/index.html`: refresh the current version and shipped capability notes to `v0.10.0`.

### Release Compatibility & Home Adoption

- `HOME_VERSION = 2`, `XQUA_LOCK_VERSION = 1`, `INDEX_SCHEMA = 5`, and `PROTO_MIN = PROTO_MAX = 1` are unchanged from `v0.9.0`. Existing `~/.xqua` directories are adopted in place without migration.
- **Rollback**: Run `xqua daemon stop && xqua upgrade --version 0.9.0`.

## [0.9.0] - 2026-12-21

### Added

- `xqua-cli` and `xqua-workspace`: `xqua init` now detects `pnpm-lock.yaml` (`"pnpm"`), text `bun.lock` (`"bun"`), and `package.json` `packageManager` hints (`"npm"`, `"pnpm"`, `"bun"`) with `package-lock.json` > `pnpm-lock.yaml` > `bun.lock` precedence, records additive `js_package_manager` in `DetectedStack`, protects the detected lockfile in generated `xqua.toml`, and expands `[js].package_manager` to accept `"npm"`, `"pnpm"`, and `"bun"`.
- `xqua-eco-rust` and `xqua-cli`: added `CargoLock::refresh_workspace_versions` and `xqua lock --update --workspace` (`-w`) to refresh workspace path-package versions and internal dependency references strictly offline without touching the sparse index or external registry/git packages, plus `cargo update -w`/`--workspace` shim routing.
- `xqua-engine` and `xqua-cli`: added C1 and C2 guards for `--affected` check-target narrowing across `Cargo.lock` deltas. Workspace units observed reading `Cargo.lock` via `ReadPatch` are persisted under `build/engine/cfg/lockfile-readers-<hex>.json` so future `check`/`clippy`/`lint`/`fix --affected` runs widen with `lockfile_readpatch_reader` (C1); `clippy`/`lint`/`fix --affected` invocations with clippy's `cargo` group or `multiple_crate_versions` enabled via CLI flags, manifest lint tables, or crate attributes widen with `lockfile_clippy_cargo_lint` (C2).
- `xqua-eco-js`, `xqua-fetch`, `xqua-engine`, `xqua-workspace`, and `xqua-cli`: added check-only parsing and tarball fetching support for Yarn Classic `yarn.lock` (v1) and Deno `deno.lock` (v4/v5 npm entries) with mandatory strong SRI (`sha512`/`sha256`). Yarn Berry (`__metadata:`) and `deno.lock` files with non-empty `jsr`/`remote` sections fail closed with `js.lockfile_unsupported`. Binary `bun.lockb` stays unsupported with an explicit `bun install --save-text-lockfile` hint. Expanded `[js].package_manager` and `xqua init` lockfile/`packageManager` detection to include `yarn` and `deno`.
- `xqua-record`, `xqua-remote`, `xqua-workspace`, and `xqua-cli`: added optional Ed25519 producer attestations for remote CAS action/test records and shared unit envelopes (`xqua remote push --sign-key <id>` or `XQUA_REMOTE_SIGN_KEY`). Workspaces can pin trusted keys via `[remote].require_attestation = true` and `[[remote.trusted_keys]]` (or `XQUA_REMOTE_REQUIRE_ATTESTATION=1`); strict consumers fail closed on missing, untrusted, or invalid signatures while unpinned consumers strip `"attestation"` for forward compatibility.
- `xqua-eco-js`, `xqua-fetch`, and `xqua-cli`: added native `xqua lock --generate` and `--update` resolution for npm workspaces, writing canonical `package-lock.json` (`lockfileVersion: 3`) with `-p/--package`, `--precise`, `--offline`, `--refresh`, and `--registry`. Adds pure node-semver range parsing (`npm_semver`), packument parsing (`packument`), deterministic Node-resolution hoisting/nesting (`resolve`, not guaranteed byte-identical to npm arborist), workspace linking, non-optional peer installation, mandatory strong SRI (`sha512`/`sha256`), and host-allowlist checks. Non-registry specs (`git+`, `github:`, `file:`, `link:`, `http:`, `https:`, `npm:`, `workspace:`, `user/repo`) fail closed with `lock.js_spec_unsupported`; `pnpm-lock.yaml`, `bun.lock`, `yarn.lock`, and `deno.lock` remain check-only (`lock.js_generate_unsupported`); `--workspace` and `--via cargo` refuse with `lock.js_flag_unsupported`.

### Changed

- CI: same-repo portable macOS and the `aarch64-apple-darwin` release build run on Blacksmith `blacksmith-6vcpu-macos-26`. Fork pull requests and any checkout that is not `InTacht/xqua` stay on GitHub-hosted `macos-26`. Ubuntu and Windows stay on GitHub-hosted runners. The required check name remains `macos-26 (portable)`.
- `scripts/release.sh`: migrated `bump`, `tag`, and native macOS `build_cli` from `cargo` to `xqua` (`xqua lock --update --workspace --offline`, `xqua metadata --locked --offline --format-version 1`, and `xqua build --release -p xqua-cli --target`). The local macOS cross-target `cargo zigbuild` helper remains the narrowed ceiling.
- `website/`: adopted the obsidian/vermilion (`#09090B` / `#F4F1EA` / `#FF5B2E`) landing redesign across `website/theme.css`, `website/public/site.css`, `website/public/index.html`, and `website/public/404.html`, added qualitative `1200x630` `website/public/og.png` with `og:image`/`twitter:image` meta tags, removed the initial boot splash (keeping `.pre` strictly as a 300 ms delayed fallback on real page transitions), trimmed legacy CSS, and synced feature copy (PR #146, PR #147).
- `crates/xqua-cli/tests/`: extracted shared CLI/MCP integration test helpers into `tests/common/mod.rs` and deduplicated 12 suites with zero test or assertion loss (PR #148).
- `README.md` and `website/public/index.html`: refresh the current version and shipped capability notes to `v0.9.0`.

### Breaking Changes

- **Impact**: Multi-repo merge queue entries add a `"group"` object inside `state/leases/<repo_id>.json` (`schema = 2`). `v0.8.0` enforces exact field sets in `entry_from_json` and fails closed with `lease.registry_corrupt` (exit `4`) when reading a registry containing a multi-repo entry. Single-repo queue registries and `HOME_VERSION = 2` are unchanged.
- **Mitigation / Migration**: Run `xqua session queue leave <id>` on the new binary for all multi-repo entries (also clearing any `queue-multi.json` `pending`) before downgrading to `v0.8.0`.
- **Rollback**: After draining multi-repo queue entries, run `xqua daemon stop && xqua upgrade --version 0.8.0`.

### Release Compatibility & Home Adoption

`HOME_VERSION` remains `2`, `XQUA_LOCK_VERSION` remains `1`, and `INDEX_SCHEMA` remains `5`. Existing `v0.8.0` and earlier `~/.xqua` homes adopt with no migration conflicts: single-repo queue registries keep their exact `v0.8.0` bytes, `lockfile-readers-*.json` is written only when `ReadPatch` observes a `Cargo.lock` reader, and unpinned remote CAS consumers strip optional `"attestation"` fields cleanly. See **Breaking Changes** above before downgrading from a home with active multi-repo merge queue entries.

## [0.8.0] - 2026-12-17

### Added

- `xqua-cli`, `xqua-intel`, `xqua-daemon`, and `xqua-mcp`: a failing native `xqua test` attaches a budgeted `failure_context` (failing test body, focus line, `left`/`right`, callee signatures) to `--json` data and to its sealed evidence. `--no-failure-context` turns it off and `--context-budget-bytes <1024..32768>` sizes it (default `8192`). Both flags are `xqua test`-only (`test.unsupported_context_flag`). Passing runs do no extra work and an intel failure reports `status: "unavailable"` without changing the test exit code.
- `xqua-engine` and `xqua-cli`: `xqua fix --machine-applicable --eco auto|rust|js|python|go|all` and `--sandbox auto|require|off` apply safe Oxlint/Biome, Ruff, and `gofmt` edits. One invocation is one transaction: a rollback or error in any phase restores files from every earlier phase.
- `xqua-session`, `xqua-os`, `xqua-cli`, and `xqua-mcp`: session path leases for parallel `OwnedPaths` agents. `xqua session lease claim|release|ls` (and MCP `xqua_session` `op = "lease_claim" | "lease_release" | "lease_ls"`) record repo-relative `a/b.rs`, `a/b/**`, or `**` claims in `state/leases/<repo_id>.json` under new lock rank `75`, taken after the session's rank `70`. Overlapping claims fail with `lease.conflict` and write nothing. `session gate`, `land`, and `recover` reject diffs touching another session's leases, or paths outside a leased session's own leases, with `session.lease_violation`. Leases end on release, land, reconcile, abandon, or recover, with no TTL.
- `xqua-session`, `xqua-cli`, and `xqua-mcp`: session namespaces. `xqua session new --namespace <ns>` labels a session, `xqua session ls --namespace <ns>` filters, `fork` inherits the label, and `xqua mcp --namespace <ns> | --session <id>` confines every tool except `xqua_discover` to that namespace or session (`session.namespace_denied`). Namespaces never relax lease conflicts.
- `xqua-session`, `xqua-git`, `xqua-record`, `xqua-workspace`, `xqua-cli`, and `xqua-mcp`: a session merge queue. `xqua session queue enter|step|leave|ls` (and MCP `xqua_session` `op = "queue_enter" | "queue_step" | "queue_leave" | "queue_ls"`) put a gated single-repo work session in a FIFO lane per `(repo_id, pin)`. `queue step` rebases path-disjoint entries onto the landing tip or their predecessor's rebased head (depth `<= 4`), proves the rebased tree carries exactly the session's reviewed changes, re-runs required gates, and lands the lane head only when the tip equals its gated base. Overlapping paths, conflicts, unverified rebases, and gate failures eject the entry (`queue.overlap`, `queue.rebase_conflict`, `queue.rebase_unverified`, `queue.gate_failed`). Rebases run with hooks, signing, rerere, and autostash off, committing as `xqua-queue`.
- `xqua-workspace` and `xqua-record`: `[sessions].queue_approvals = "fresh" | "carry-disjoint"` (default `"fresh"`), frozen per session. Under `"carry-disjoint"`, approvals of a session's pre-rebase subject also count for its queue-rebased subject when the rebase is proven path-disjoint and the rebased subject has its own passing gate record.
- `xqua-session`: landing intents. Every non-reconcile land on a repository with a lease registry records the paths it is landing under rank `75` before moving the ref, closing the race between the land's lease check and `update_ref`.
- `xqua-os`: `xqua_os::held_ranks()` reports the ranked locks the calling thread holds, for debug assertions.
- `xqua-cli`: evidence proof adds `tests:replayed_remote=N` after `tests:replayed_verified:` when `N > 0` (`N` is the number of suite reports with `cache_status` `replayed_remote`). `xqua remote push --json` adds `test_records_pushed`, the count of portable test records actually uploaded, included in `records_pushed`. The Linux CI full-gate job seeds a remote CAS on `push` to `main` when the repository variable `XQUA_SEED_URL` is set. That variable stays unset until a receipt shows the seed step finishing in under 10 minutes. The write token exists only in that step's env.

### Changed

- `xqua-session`: a session the merge queue has rebased lands only when its `base_commit` is an ancestor of the landing tip (`land.base_not_landed`). A lease claim that overlaps an in-flight land now fails with `lease.landing_in_flight` instead of succeeding.
- `xqua-intel`: `check`, `clippy`, `lint`, and `fix --affected` narrow on root `Cargo.lock` content deltas. Test selection on `Cargo.lock` is unchanged. Narrowing applies to the native engine and `fix` only. `--via cargo` and `prove` still run the full selection on any `Cargo.lock` change.
- `xqua-cli`: `xqua fmt` invokes the resolved toolchain `rustfmt` directly. It no longer delegates to `cargo fmt` or requires `cargo-fmt`. `--toolchain`, `--check`, `--all`, `--in`, `--sandbox`, `--json`, and `-- <rustfmt-args>` stay, including the Landlock or Seatbelt mounts, ancestor config allowlist, scratch `CARGO_HOME` and `TMPDIR`, and the action-cache bypass.
- `xqua-cli`: plain `xqua upgrade` on a `0.y.z` build states the Cargo caret boundary in the human text and in `--json` (`boundary`, `recipes.major`, `recipes.version`). A `0.7.x` CLI stays on the `0.7` line, names an available `0.8.0`, and prints `xqua upgrade --major` and `xqua upgrade --version 0.8.0`. `--major` still installs the newest release. `--version` still pins or downgrades and still conflicts with `--major`.
- `xqua-mcp`: `xqua_fmt` describes `rustfmt`. The `tools/list` catalog stays within 8,192 bytes.
- `README.md` and `website/public/index.html`: refresh the current version to `v0.8.0`.

### Fixed

- `xqua-intel`: a `package-lock.json` change now also selects every JS member whose directory lies under the lock's directory. That set is a superset of the `v0.7.0` selection.

### Breaking Changes

- **Impact**: `xqua fix --machine-applicable` without `--eco` (and MCP `xqua_build` `op = "fix"` without `eco`) now defaults to `--eco auto`. On a polyglot tree it fixes every detected ecosystem (`rust`, `js`, `python`, `go`) in one transaction instead of Rust alone, so Oxlint/Biome, Ruff, and `gofmt` edits can land in non-Rust files, and a rollback in any phase also restores the Rust edits. On a JS, Python, or Go workspace it applies fixes instead of returning `fix.eco_unsupported`. The JSON report adds `ecosystem`, and polyglot runs return a `polyglot` envelope with per-ecosystem sub-reports. `--affected` without `--eco` still fixes Rust alone; `--affected` with `--eco js|python|go|all` returns `eco.unsupported_flag`.
- **Mitigation / Migration**: Pass `--eco rust` (MCP `eco: "rust"`) to keep the `v0.7.0` Rust-only behavior and its exact `FixReport` shape. Preview the polyglot plan with `--dry-run`, and list paths that must never be rewritten under `[scope].protected` in `xqua.toml`. Existing `~/.xqua` homes adopt unchanged (`HOME_VERSION` stays `2`).
- **Rollback**: `xqua daemon stop && xqua upgrade --version 0.7.0`. No home migration is involved, so `v0.7.0` reuses the same `~/.xqua`.

### Release Compatibility & Home Adoption

Session leases and namespaces are additive. `HOME_VERSION` stays `2` and `session.toml` stays `schema = 1`, so an existing `v0.7.0` `~/.xqua` is adopted with no migration: a home without `state/leases/` has no leases, a record without `namespace` is in `default`, and legacy sessions re-render byte-identically. Landing and abandoning sessions that never claimed a lease never create `state/leases/`. **Rollback** (`xqua daemon stop && xqua upgrade --version 0.7.0`):

- Pre-`0.8.0` binaries ignore leases and do not enforce them.
- A `v0.7.0` rewrite of `session.toml` drops `namespace`, and the session reverts to `default`.
- Leases held by sessions that `v0.7.0` lands or abandons are reaped automatically by `0.8.0` on the next claim in that repository.
- `rm -rf ~/.xqua/state/leases` is safe while no `xqua` process runs. It drops every lease, queue entry, and landing intent, and resets each registry `epoch` to `0`.

The session merge queue adds no breaking change. Homes and sessions that never enter a queue are unchanged: a missing `[sessions].queue_approvals` means `"fresh"`, a registry without queue entries or intents keeps its exact `schema = 1` bytes, and a plain land writes an intent only when `state/leases/<repo_id>.json` already exists. Queue state adds `schema = 2` registries, `sessions/<id>/queue.lock`, and the optional `session.toml` keys `queue_approvals`, `origin_base`, `origin_commit`, and `origin_tree`. **Rollback** to `v0.7.0` or an earlier `0.8.0` pre-release:

- Remove `[sessions].queue_approvals` from `xqua.toml` first; older releases reject the unknown key.
- `v0.7.0` ignores the registry, `queue.lock`, and the `origin_*` and `queue_approvals` keys, so queue-rebased `active` sessions need fresh approvals (fails closed).
- A pre-queue `0.8.0` build fails closed with `lease.registry_corrupt` on a `schema = 2` registry. Leave every queue (`xqua session queue leave`) and let in-flight lands finish before downgrading, or remove `state/leases/` while no `xqua` process runs.

Check-target narrowing on root `Cargo.lock`, the `package-lock.json` superset, `tests:replayed_remote=N`, and `test_records_pushed` are additive. `HOME_VERSION` stays `2`. An existing `v0.7.0` `~/.xqua` is adopted with no migration. Remote content seeded by `0.8.0` is readable by `0.7.0` byte for byte. The server still evicts by LRU, so readers miss when a record's blobs were partially evicted.

- **Impact**: JSON consumers that match `fallback_reasons` exactly will see new additive reason strings (`lockfile_delta_check`, `lockfile_added_or_deleted`, `lockfile_symlink`, `lockfile_base_unavailable`, `lockfile_too_large`, `lockfile_unparsed`, `lockfile_structure`, `lockfile_member_missing`). Check narrowing has no new false negatives except two declared, report-not-claim ceilings: registry or git build scripts and proc-macros that read the workspace `Cargo.lock` at compile time (C1), and clippy `cargo`-group lints such as `multiple_crate_versions` (C2, tripwire-guarded by `scripts/test_lint_ceiling_tripwire.py`). Proof lines without a remote suite hit stay byte-identical because `tests:replayed_remote=N` is omitted when `N` is 0.
- **Mitigation**: On any suspected false negative, run without `--affected`. Declared gates never use `--affected`. Unset the repository variable `XQUA_SEED_URL` to skip seeding, and revoke the write token on the server.
- **Rollback**: `xqua daemon stop && xqua upgrade --version 0.7.0`. Check selection returns to the full workspace on lock edits, which is strictly wider.

Native `rustfmt` and the `0.y` upgrade messages are CLI-only. `HOME_VERSION` stays `2`. They add no home directory, schema, or migration. **Rollback** of this cleanup is the same pin: `xqua daemon stop && xqua upgrade --version 0.7.0`.

## [0.7.0] - 2026-12-16

### Added

- `xqua-remote`, `xqua-os`, and `xqua-cli`: bidirectional `Windows <-> WSL2` CAS and command bridge (`xqua remote bridge`, `xqua remote wsl`, `xqua remote win`, `xqua server --bridge`, `xqua server --bridge-stdio`). The daemon listens on `AF_VSOCK` / `AF_HYPERV`, checks a 256-bit nonce in constant time, and takes rank-17 workspace locks. Sync is copy-only and incremental. Streams use 64 KiB chunks with 5 s heartbeats. `--out` pulls declared files back by BLAKE3. `xqua clean` reclaims unlocked bridge workspaces (PR #123, `fb8f348`, Closes #105).

### Changed

- `xqua-engine`: parallel `xqua test` schedules long integration suites first and shares a dynamic `JobBudget`. Each suite claims a slice of the pool as `RUST_TEST_THREADS` instead of pinning every suite to `jobs/workers`. That thread count stays out of `TestSuiteKey` (PR #125, `8621fbc`).
- CI: Linux keeps default read-patch so compiled test units publish into CAS and `TestResultRecord` can replay unchanged suites. Nested ptrace suites run with `--read-patch off`. Portable macOS CI and the release matrix move from `macos-15` to `macos-26`. Windows CI excludes the xqua home from Defender (PR #125, `8621fbc`).
- `README.md` and `website/public/index.html`: refresh the current version to `v0.7.0`.
- Dependencies: `serde` and `serde_json` plus regenerated `THIRD_PARTY_NOTICES.md` (PR #99, `306aca6`), `wrangler` (PR #98, `1d97bba`), and `actions/cache` from 5.1.0 to 6.1.0 (PR #97, `b1765bd`).

### Fixed

- `xqua-engine` and `xqua-os`: parallel MSVC links no longer share one crate PDB (`LNK1104`). Each unit gets its own `/PDB`, stale artifacts are removed, and link retries back off. `engine.uplift` backs off when a concurrent CAS blob replace returns Windows `os error 5`, and a lost replace restores the destination read-only bit (PR #122, `f0bebf1`, Closes #104).

### Release Compatibility & Home Adoption

Fully backward-compatible with existing `~/.xqua` homes. `HOME_VERSION` remains `2`. This release adopts an existing `~/.xqua` from prior `v0.6.x` releases without conflict. Zero breaking changes. **Impact**: none. **Mitigation / Migration**: none required. **Rollback**: `xqua upgrade --version 0.6.3`.

## [0.6.3] - 2026-12-16

### Added

- `xqua-eco-js`: native pure-safe-Rust (`#![forbid(unsafe_code)]`) text `bun.lock` (`lockfileVersion: 1`) JSONC parser (`crates/xqua-eco-js/src/bun_lock.rs`) with mandatory strong SRI (`sha512`/`sha256`, `sha1` refused), strict path/name validation, `JsLockKind::BunLock`, and a check-only `xqua lock` guard that never rewrites `bun.lock` as JSON (PR #120, `60f778a`).

### Changed

- `xqua-engine`: non-gate `xqua test` runs honor CLI `--sandbox` overrides (`crates/xqua-engine/src/test_run.rs`). Gate-mode enforcement stays intact (PR #120, `60f778a`).
- `website/public/index.html`: the roadmap marks `F.18` (Cargo-independent Rust resolver, shipped in `v0.6.0` / PR #111) as shipped (PR #120, `60f778a`).
- `README.md` and `website/public/index.html`: refresh the current version to `v0.6.3`.

### Release Compatibility & Home Adoption

Fully backward-compatible with existing `~/.xqua` homes. `HOME_VERSION` remains `2`, `XQUA_LOCK_VERSION` remains `1`, and `INDEX_SCHEMA` remains `5`. Zero breaking changes. **Impact**: none. **Mitigation / Migration**: none required. **Rollback**: `xqua upgrade --version 0.6.2`.

## [0.6.2] - 2026-12-16

### Fixed

- `xqua-eco-python` and `xqua-fetch`: Python wheel selection keeps underscored tags such as `x86_64` (platform parsers split on at most two underscores) and accepts PEP 425 `abi3` wheels (`cp3X-abi3` when `X` is at most the host minor). An offline package that has only an sdist maps to `registry.offline_miss` (PR #118, `7e339dd`).
- `xqua-eco-go` and `xqua-intel`: `go.sum` treats `//` as a comment only in the module and version fields, so a valid Base64 `h1:` digest that contains `//` still verifies. The Go intel parser accepts `type Name func(...)`, grouped type specs, and function literals instead of aborting the file with `syntax_error`. Parser id is `syn-3.0.10-js-v3-go-v2` (PR #118, `7e339dd`).
- `xqua-eco-js` and `xqua-cli`: a nested JS subproject such as `website/package-lock.json` stays recorded for `--eco js` and for a cwd inside `website/` without flipping a Rust root to polyglot. A Go module with a sidecar `bun.lock` is still checked as Go. A lone `bun.lock` returns `js.lockfile_unsupported`. `--eco auto` is a supported CLI value (PR #118, `7e339dd`).
- `xqua-eco-js` and root `xqua.toml`: `tsconfig.json` accepts comments and trailing commas, and `[[tasks]] website-build` builds the site (PR #118, `7e339dd`).

### Changed

- `README.md` and `website/public/index.html`: refresh the current version to `v0.6.2`.

### Release Compatibility & Home Adoption

Fully backward-compatible with existing `~/.xqua` homes. `INDEX_SCHEMA` remains `5`. Zero breaking changes. The parser id bump to `syn-3.0.10-js-v3-go-v2` rebuilds Go intel rows automatically. **Impact**: none. **Mitigation / Migration**: none required. **Rollback**: `xqua upgrade --version 0.6.1`.

## [0.6.1] - 2026-12-16

### Added

- `xqua-eco-js`, `xqua-fetch`, `xqua-engine`, and `xqua-cli`: zero-dependency `pnpm-lock.yaml` parser for lockfileVersion `6.0`, `6.1`, and `9.0` (PR #116). External tarballs require strong SRI (`sha512` or `sha256`). `sha1` and a missing digest are refused (`npm.integrity_weak`). `package-lock.json` still wins when both lockfiles exist. `xqua lock` on `pnpm-lock.yaml` is check-only and does not rewrite the file. `yarn.lock` and `bun.lock` without `package-lock.json` or `pnpm-lock.yaml` still return `js.lockfile_unsupported`.

### Changed

- `xqua-fetch::pypi` and `xqua-fetch::go`: parallel CAS publish follows `20s -> 29s -> drop 20s -> 50/60 -> 40x`, and retains fetched trees at `state/roots/fetch-pypi-<root_id>` and `state/roots/fetch-go-<root_id>`. `--no-retain` skips those roots (PR #116).
- `xqua-cli`: `xqua upgrade --version <VER>` installs that semver-validated GitHub Release exactly, including an explicit downgrade without `--major`. `SHA256SUMS` verification is unchanged. `--version` combined with `--major` returns `upgrade.conflict`. A non-semver value returns `upgrade.invalid_version` (PR #116).
- `README.md` and `website/public/index.html`: refresh the current version to `v0.6.1` and document `pnpm-lock.yaml` beside `package-lock.json`.

### Fixed

- `xqua-daemon`: `test_daemon_attach_race_stress` no longer flakes on a loaded macOS runner (PR #116). The listener backlog is 128 and accept is one connection at a time, so a 200-wide burst could finish the old 150ms action before refused clients attached. The action stays in flight long enough for those clients to retry onto the same execution. `runs == 1` is unchanged.

### Compatibility, Impact, Mitigation/Migration & Rollback

`HOME_VERSION` remains `2` and `XQUA_LOCK_VERSION` remains `1`. An existing `~/.xqua` from `v0.6.0` or any prior release is adopted with zero conflicts. CAS objects and ranked locks are not rewritten. **Impact**: Rust, Python, and Go commands stay the same. JS workspaces may now use `pnpm-lock.yaml` v6.0, v6.1, or v9.0. `xqua upgrade` without `--version` still follows the caret rule. **Mitigation / Migration**: no `config.toml` or `xqua.toml` edit is required. **Rollback**: `xqua upgrade --version 0.6.0` (the archive is still checked against `SHA256SUMS`). That replacement does not touch `~/.xqua` CAS objects or locks.

## [0.6.0] - 2026-12-16

### Added

- `F.19` `xqua-eco-js`, `xqua-fetch`, `xqua-engine`, `xqua-intel`, `xqua-workspace`, and `xqua-cli`: TypeScript and JavaScript workspaces (`package.json`, `package-lock.json` v2/v3, `tsconfig.json`) with `--eco rust|js|all`, hermetic npm tarball fetch into CAS (SHA-512 or SHA-256, no lifecycle scripts) and virtual `node_modules` materialization under `build/js`, `oxlint`/`biome`/`eslint`, `tsc`/`tsgo` (`xqua toolchain resolve --tsgo --fetch` before rank-22 `xqua.lock` writes), and `vitest`/`jest`/`node --test`. Offline `check`/`build`/`test`/`lint`/`fmt` keep `network = false`. `xqua lock --generate`/`--update` on JS-only workspaces returns `lock.js_generate_unsupported`. `INDEX_SCHEMA = 3` indexes JS/TS and polyglot graphs. Rank `21` also covers `build/js/nm/locks/*`, rank `23` covers `build/js/store/locks/*`, and rank `26` covers `build/js/locks/*`.
- `F.20` `xqua-eco-python`, `xqua-fetch`, `xqua-engine`, `xqua-intel`, and `xqua-cli`: Python workspaces (`pyproject.toml`, `uv.lock`, PEP 751 `pylock.toml`) with `--eco rust|js|python|all`. Hermetic PyPI wheel fetch uses a pure-safe-Rust ZIP reader, checks SHA-256, rejects zip-slip and zip bombs, and requires a `.dist-info/RECORD` to ZIP bijection. PEP 508 markers are honored. Linters and tests cover `ruff`, `pyright`, `ty`, `mypy`, `pytest`, and `unittest`. `poetry.lock`, `Pipfile.lock`, and `pdm.lock` without `uv.lock` or `pylock.toml` return `pypi.lockfile_unsupported`. `xqua lock --generate` and `--update` on a Python-only workspace return `lock.py_generate_unsupported`. Virtual `site-packages` live under `build/py/envs`. `xqua clean` reports `py_dirs`, `py_envs`, `py_store`, and `py_trash`. Replay stamps under `build/py/dirs/<buildkey>/cli-replay.json` match `py_source_digest` and re-check a verified ReadPatch. `INDEX_SCHEMA = 4` indexes Python modules. `ceiling: Poetry, Pipenv, and Conda importers, revisit: F.22`.
- `F.21` `xqua-eco-go`, `xqua-fetch`, `xqua-engine`, `xqua-intel`, and `xqua-cli`: Go workspaces (`go.mod`, `go.work`, `go.sum`) with `--eco rust|js|python|go|all`. Hermetic module proxy fetch checks exact `dirhash.Hash1` (`h1:`) and `/go.mod` hashes, rejects zip-slip and zip bombs, and escapes uppercase module paths (`!upper`). Offline `GOMODCACHE` lives under `build/go/modcache` (`cache/download`). `gofmt`, `go vet`, `go test -json`, `golangci-lint`, and `staticcheck` run from that cache. Non-test `//go:embed` edits propagate along reverse imports. `Gopkg.lock` and `glide.lock` without `go.mod` return `go.lockfile_unsupported`. `xqua lock --generate` and `--update` on a Go-only workspace return `lock.go_generate_unsupported`. `xqua clean` reports `go_dirs`, `go_modcache`, `go_store`, and `go_trash`. Replay stamps under `build/go/dirs/<buildkey>/cli-replay.json` match `go_source_digest` and re-check a verified ReadPatch. `xqua fmt --check` runs `gofmt -l` and does not rewrite sources. `INDEX_SCHEMA = 5` indexes Go packages. `ceiling: Go MVS and sum.golang.org, revisit: F.22`.

### Changed

- `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, and `website/public/index.html`: refresh capabilities, the 27-crate layout, and `xqua.dev` copy for `v0.6.0` (Wave 4 polyglot: Rust, TypeScript/JavaScript, Python, and Go).
- Compatibility, Impact, Mitigation/Migration & Rollback: `HOME_VERSION` remains `2` and `XQUA_LOCK_VERSION` remains `1`. An existing `~/.xqua` from `v0.5.2` or any prior release is adopted with zero conflicts. CAS objects and ranked locks are not rewritten. **Impact**: Rust-only workspaces keep their current commands. `xqua-intel` `INDEX_SCHEMA = 5` treats an older local symbol index as stale and rebuilds it on the first `xqua intel` or `--affected` run. JS/TS, Python, and Go homes gain additive `build/js`, `build/py`, and `build/go` directories only when those ecosystems run. **Mitigation / Migration**: no `config.toml` or `xqua.toml` edit is required. The first intel run rewrites only `intel/` index files under the home. **Rollback**: install the `v0.5.2` GitHub Release binary with `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.5.2` or `$env:XQUA_VERSION = "0.5.2"; irm https://xqua.dev/install.ps1 | iex`. That replacement does not touch `~/.xqua` CAS objects or locks. `xqua upgrade` follows the caret rule and does not pin a downgrade.

## [0.5.2] - 2026-12-15

### Added

- `xqua-os`, `xqua-build`, `xqua-engine`, `xqua-intel`, `xqua-home`, `xqua-workspace`, `xqua-record`, `xqua-session`, `xqua-mcp`, and `xqua-cli`: add 4-pillar `affected-live` hermetic `TestResultRecord` (`xqua.test_result.v1`) and `TestSuiteKey` (`xqua/test-result/v1`) CAS caching across unit, integration, and doc tests (`doctest_lib_key`), Linux `seccomp-trace-v1` impurity sensing (`unexpected_writes`, `network_attempts`, `nondet_probes`, `withheld_reason`), opt-in `[gates].test_cache` `"verified_only"` and rank-`37` per-workspace `FlakeLedger` quarantine (`--rerun-flaky`, `--no-test-cache`, `--no-test-prune`, `--quarantine-list`, `--quarantine-clear`), honest `EvidenceBody.proof` split (`executed_suites` vs `replayed_verified_records`), `test_cache_roots` GC tracking, `xqua session stats` hit-rate/replay telemetry, and `xqua-intel` `INDEX_SCHEMA = 2` AST `-- <filter>` binary pruning while preserving the 2-fsync warm no-op invariant (`9ab7419`, PR #106).
- `xqua-prove`, `xqua-os`, `xqua-home`, `xqua-eco-rust`, `xqua-workspace`, `xqua-record`, `xqua-sim`, `xqua-mcp`, `xqua-cas`, and `xqua-cli`: add `#![forbid(unsafe_code)]` workspace crate `xqua-prove` (#24, zero new external dependencies) and unified `xqua prove` (`fuzz`, `sim`, `formal`, `promote`, `corpus`) supporting coverage/property fuzzing with rank-`18` BLAKE3 CAS corpus/GC root pinning, deterministic `ddmin` crash shrinking, protected/symlink-refusing regression test generation (`xqua prove promote`), built-in + workspace deterministic simulation (`xqua prove sim`), pinned Lean 4 verification (`[[toolchain.lean]]` in `xqua.lock`, `--trust=0`, isolated `<scratch>/lake_work`, `.olean` CAS cache, kernel audit rejecting `sorryAx`, untracked axioms, `unsafe`, and `@[implemented_by]`) plus optional Rust formal backends (`kani`, `anneal`, `smt`), Anneal-style `EvidenceBody.proof` separation (`proven`, `assumed`, `witness_digest`, `toolchain`), `--affected` selection, declared gate refusals (`gate.affected_forbidden`, `gate.override_forbidden`), and static 7-tool MCP catalog parity (`f8b49f9`, PR #108).

### Changed

- `README.md`, `CHANGELOG.md`, `docs/architecture.md`, `docs/build-engine.md`, `THIRD_PARTY_NOTICES.md`, and `website/public/index.html`: refresh crate layout (24 crates including `crates/xqua-prove`), CLI docs, notices, and `xqua.dev` copy for `v0.5.2` (Wave 3c complete).
- Compatibility & Home Adoption: `HOME_VERSION` remains `2`, so existing `v0.5.x` and `v0.4.x` `~/.xqua` homes adopt cleanly with zero migration conflicts (`state/test-quarantine/` and `prove/{corpus,formal,locks}` are additive subdirectories); test result caching and `xqua prove` fail closed under degraded sandboxes without falsely claiming `"formal:"` or `"replayed_verified"` proofs. Upgrade from `v0.5.x` using `xqua upgrade` (or from `v0.4.x` using `xqua upgrade --major`). Mitigation: pass `--no-test-cache` or `--no-test-prune` to bypass cached test replay/pruning on a run, or disable `[test]` caching / `[prove]` blocks in `xqua.toml` and `config.toml`. Rollback to `v0.5.1`: run `xqua daemon stop` and install `v0.5.1` via `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.5.1` or `$env:XQUA_VERSION = "0.5.1"; irm https://xqua.dev/install.ps1 | iex`.

### Fixed

- `xqua-cli` and `xqua-remote`: replace Windows `cmd.exe /C "ping ... & move"` deferred upgrade replacer with immediate same-volume rename-aside (`replace_windows_exe` with stale cleanup and `<pid>.old.exe` fallback, removing `std::process::Command`), and send complete single-buffer `503` responses followed by `Shutdown::Write` + bounded socket drain in `xqua server` `reject_503` to prevent Winsock2 TCP `RST` truncation (`0802baa`, PR #107).
- `xqua-engine`, `xqua-workspace`, and `xqua-cli`: drop `ensure` and `ev_tx` before draining `ev_rx` on coordinator error in `PreparedEngine::run` to prevent a single-threaded channel self-deadlock on pre-spawn errors, normalize Windows verbatim paths in workspace discovery tests, and keep `xqua toolchain show` free of `--channel` (`f8b49f9`, PR #108).

## [0.5.1] - 2026-12-14

### Added

- `xqua-eco-rust`, `xqua-bridge`, `xqua-engine`, and `xqua-cli`: add native `xqua metadata` (`--format-version 1`, lock-free zero-write `--no-deps`, V1 pre-prune feature unification and repeatable `--filter-platform`, vendored `manifest_path`, `[package|workspace].metadata` JSON up to depth 128) and unify `--target-dir` / `CARGO_TARGET_DIR` / `CARGO_BUILD_TARGET_DIR` / `[build].target-dir` precedence (`resolve_target_dir`), isolating gate `$CARGO_HOME` and preserving key independence across target-dir switches (`eecf9c7`, PR #94).
- `xqua-engine`, `xqua-eco-rust`, and `xqua-cli`: add 5-tier Cargo-compatible cross-target rustflags (`CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, `[target.<triple|cfg>]`, `[build].rustflags`), 3-tier custom linkers (`linker_id` filesystem digest without unsandboxed probe execution), `rustc --print=cfg` target isolation, `Lto::Thin` and mixed `["cdylib", "rlib"]` / `["staticlib", "rlib"]` LTO pipelining, target-scoped `ANDROID_NDK_*`/Apple SDK script env, and native `xqua rustc --crate-type ... -- <extra>` (`8f9df6b`, PR #95).
- `xqua-workspace`, `xqua-intel`, and `xqua-cli`: add one-shot `xqua init` automatic workspace and agentic setup (`--name`, `--agents`, `--no-agents`/`--skip-agents`, `--no-index`, `--check`, `--json`), detecting Rust/Cargo workspace markers for non-destructive `xqua.toml` bootstrapping, safely merging MCP server entries (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`), generating compact Antigravity/Cursor/Claude rules and skills alongside marker-fenced (`<!-- xqua:start -->`/`<!-- xqua:end -->`) `AGENTS.md`/`CLAUDE.md`/Copilot/Windsurf sections with `[loops].sha256` coexistence and fail-closed symlink/JSON/marker guards, warming `xqua intel index`, and exposing read-only `agent_mcp`, `agent_rules`, and `intel_index` readiness checks in `xqua doctor` (`xqua_intel::index_status`) (`2117379`, PR #100).
- `xqua-remote`, `xqua-cas`, `xqua-build`, `xqua-engine`, `xqua-daemon`, `xqua-workspace`, `xqua-home`, and `xqua-cli`: add `crates/xqua-remote` (`#![forbid(unsafe_code)]`, zero new external dependencies) providing four-transport zero-trust `RemoteCas` (`file://`, `https://`/loopback `http://`, pure-Rust SigV4 `s3://`, and `ssh://` `--stdio`), unified lock-free sharded `ObjectStore` (`v1/{blobs,trees,records,shared,tmp}`) with `XQR1` record framing, `DOMAIN_SHARED_ENVELOPE`, and referencer-first LRU eviction (`StorageIndex` + `inflight_reads` pins), self-hostable `xqua server` (fail-closed non-loopback `server.insecure_bind`, constant-time bearer RBAC, `--max-bytes`, optional read-only `--ui`, Winsock2 `set_nonblocking(false)` fix), `xqua remote {status,test,push,pull}` + `doctor` remote check + `--no-remote`/`--remote-require`, and cross-host portable `xqua-engine` shared units (`<VENDOR>/<id>/<pkg>`, `<PKG>/<rel>` `rerun_paths`, `FileRef.exec`, `Job::RemoteProbe`, in-memory `read_patch_blob` check) (`aa62546`, PR #101).
- `xqua-remote` and `xqua-cli`: add opt-in `xqua remote exec` Linux offload over `xqua server --exec` (`exec-v1`, POST `{prefix}/v1/exec`), separating `read_token < write_token < exec_token` RBAC, failing closed on `server.insecure_exec_bind` / `server.exec_sandbox_unsupported`, enforcing `network = false` Landlock ABI >= 4 + `seccomp-trace-v1` `ReadPatch` with sanitized `PATH`/`argv[0]`/`env`, isolated `/proc`, and `data_dir`/`$HOME` exclusion, unconditionally calling `tree.kill()` before reader joins, validating size/regular-file/unpack-bomb caps, uploading git-aware symlink-filtered CAS deltas, verifying `--sandbox require`/`--read-patch require`, and atomically restoring BLAKE3-verified `--out` paths (`ad2aaef`, PR #102).

### Changed

- `README.md`, `docs/architecture.md`, `CHANGELOG.md`, and `website/public/index.html`: refresh workspace layout (23 crates including `crates/xqua-remote`), capabilities, and `xqua.dev` copy for `v0.5.1`.
- Compatibility & Home Adoption: `HOME_VERSION` stays `2`, so existing `v0.5.0` and `v0.4.x` `~/.xqua` homes adopt cleanly with zero migration conflicts; `[remote]` is off by default, `xqua server --exec` is strictly opt-in, and Windows `windows-restricted-v2` intentionally treats older `windows-restricted-v1` cache entries as misses without touching stored CAS objects. Upgrade from `v0.5.0` using `xqua upgrade` (or from `v0.4.x` using `xqua upgrade --major`). Mitigation: pass `--no-remote` or omit `[remote]` to disable remote CAS access, and omit `--exec` on `xqua server` to disable `exec-v1`. Rollback to `v0.5.0`: run `xqua daemon stop` and install `v0.5.0` via `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.5.0` or `$env:XQUA_VERSION = "0.5.0"; irm https://xqua.dev/install.ps1 | iex`.

### Fixed

- `xqua-os`, `xqua-build`, and `xqua-engine`: harden Windows subprocess sandboxing to `"windows-restricted-v2"` (`CREATE_SUSPENDED` Job assignment before `ResumeThread` with post-assign `UILIMIT_ALL` ancestor verification, `CreateRestrictedToken` `<= Medium` integrity and `TokenDefaultDacl`, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `DirectCommand` `EnvSpec::Exact`, `.bat` trailing-backslash quoting, and monotonic v1 cache refusal), switch Windows stdio pipes to overlapped owner-only `CreateNamedPipeW` + synchronous `CreateFileW` compatible with Rust `1.100` `ChildPipe`, allow valid leading-`=` drive-CWD env keys, unlink stale Windows link outputs before relink (and copy `build-script-build.exe`), add rollback-safe rename-aside replacement in `xqua_os::replace_file` for executed PE binaries, and resolve Windows-only clippy lints (`3701ced`, PR #96).

## [0.5.0] - 2026-12-13

### Added

- `xqua-bridge`, `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add canonical `xqua lint` verb (`xqua fix --lint`, `FixReport.lint`, and MCP `xqua_build(op="lint")` + `fix` `lint` option) backed by native `clippy-driver` and `--via cargo` (`cargo clippy`), keeping `xqua clippy` and `--clippy` as backward-compatible aliases sharing warm slots and shared-store entries.
- `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add native `--exclude <SPEC>` workspace member exclusion across `xqua check`, `build`, `test`, `lint`, `clippy`, `fix`, and MCP `xqua_build(exclude=[...])` (enforcing `--workspace` via `build.exclude_requires_workspace`, failing closed on glob specs with `conformance.argv_unsupported`, and returning `build.no_packages_selected` when no members remain).
- `xqua-eco-rust`, `xqua-bridge`, `xqua-build`, `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add native `--manifest-path <Cargo.toml>` support (`xqua check|build|test|lint|clippy|fix|exec` and typed `manifest_path` in MCP `xqua_build`) and support scoped external path dependencies in standalone dev builds (with each external crate resolving its own workspace inheritance, `<PKG>`/`/xq/pkg` path remapping, read-only sandbox grants, package-rooted `ReadPatch` capture/replay, `xqua fix` outside-workspace protection, bounded ancestor toolchain/clippy discovery respecting `[workspace].exclude`, sub-workspace `target/` uplift and isolated `enginekey-subws`, and `VerificationSummary` honesty accounting), while keeping active session/gate `ContainmentRoot` isolation and `--via cargo` refusals unchanged.
- `xqua-cli` and `xqua-engine`: emit an explicit uplifted `artifacts` array (`kind`, `name`, `package`, `path`, `target`, `profile`) in `xqua build --json` and compact MCP `xqua_build(op="build")` responses across `bin`, `cdylib`, and `staticlib` root targets.
- `xqua-os`, `xqua-os-sim`, `xqua-cas`, `xqua-git`, `xqua-session`, `xqua-mcp`, and `xqua-cli`: add O(1) CAS session snapshots (`xqua session snapshot`, `snapshots`, `restore`) and `/bakeoff` session forking (`xqua session fork` with optional `--from` snapshot lineage and `--open`, `[forked_from]` in `session.toml`), including CAS tree+blob retention, create-only git ref pinning, `.inflight.lock` claim protection against concurrent races/recovery, streaming Phase A/B worktree restoration preserving gitignored caches (`target/`), symlink containment and NTFS/case-insensitive `.git` guards, crash-recoverable orphan sweeping, and full MCP `xqua_session` parity.
- `xqua-cas`, `xqua-record`, `xqua-session`, `xqua-mcp`, and `xqua-cli`: add lockless, zero-write `xqua session stats <ID>` (`--json` and MCP `xqua_session(op="stats")`) backed by `Journal::peek` read-only receipt/evidence/event readers (`list_readonly`, `records_readonly`, `read_all_readonly`), reporting snapshot storage, integer `cache_hit_rate_ppm`, build/ReadPatch counts (including `read_patch_truncated`), test suite totals (excluding compile failures), and signed approval counts (`signature.is_object()`).
- `xqua-build`, `xqua-bridge`, `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add opt-in `--why-rerun` causal rerun diagnostics across native `xqua check`, `build`, `test`, `lint`, and `clippy` (CLI stderr + `--json` + receipts + MCP `xqua_build(why_rerun=true)`), classifying 14 freshness branches and `PreParts` diffs without altering cache keys or the 2-fsync warm no-op budget when off, while refusing `--via cargo --why-rerun` (`conformance.argv_refused`) and declared gate `--why-rerun` overrides (`gate.override_forbidden`).
- `xqua-os`, `xqua-home`, `xqua-daemon`, and `xqua-cli`: add cross-platform auto-started idle-reaped `xquad` (`A4` Option D1) backed by `LocalIpcListener`/`LocalIpcStream` in `xqua-os` (Unix domain sockets with `SO_PEERCRED`/`getpeereid` euid check and `0o700`/`0o600` perms; Windows Named Pipes `\\.\pipe\xqua-d-<hash16>` with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, `TokenUser` Owner + `TokenUser`-only DACL, `GetSecurityInfo` client verification, and full-duplex overlapped I/O), single-binary `xqua --xqua-internal-daemon` self-exec via `xqua_os::spawn_detached`, default `[daemon] enabled = true` and `idle_timeout_secs = 900` (`0` disables), automatic `CI`/`GITHUB_ACTIONS`/`XQUA_NO_DAEMON`/`XQUA_DAEMON=0` opt-out, race-free idle reaping (`last_activity_mono_ns` ordered before counter decrements, excluding `status` probes), error-code fidelity (`exit` preservation and `RUN_CANCELLED` task fail-fast), secret-task IPC exclusion, idle version-mismatch auto-restart (safe against pre-`v0.5.0` daemons), and `xqua daemon status` / `xqua doctor` reporting.

### Changed

- `README.md`, `docs/architecture.md`, and `website/public/index.html`: refresh documentation and site copy for shipped `v0.5.0` Wave 3a features (`xqua lint`, `--exclude`, `--manifest-path`/external path deps, `artifacts[]`, O(1) CAS session snapshots & `/bakeoff` forking, zero-write `session stats`, `--why-rerun`, and cross-platform auto-started idle-reaped `xquad`).
- Compatibility & Home Adoption: `HOME_VERSION` stays `2`, so existing `v0.4.x` `~/.xqua` homes adopt seamlessly with zero migration; existing `config.toml` files without `[daemon].idle_timeout_secs` default to `900`, existing `[daemon].enabled = false` settings remain honored, and idle pre-`v0.5.0` daemons recycle cleanly via status-checked shutdown (or bypass locally when busy). Upgrade from `v0.4.x` using `xqua upgrade --major`. Mitigation: set `[daemon] enabled = false` in `~/.xqua/config.toml` or export `XQUA_NO_DAEMON=1` to restore pure-local execution immediately. Rollback to `v0.4.2`: run `xqua daemon stop` and install `v0.4.2` via `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.4.2` or `$env:XQUA_VERSION = "0.4.2"; irm https://xqua.dev/install.ps1 | iex` (additive snapshot/fork/config fields leave `v0.4.2` homes intact).

### Fixed

- `xqua-cas` and `xqua-os`: take an `Exclusive` rank-50 object lock inside `Cas::publish_stream` (while keeping `Cas::existing` fast-path checks `Shared`), re-verify existing targets on concurrent `PermissionDenied`/`AlreadyExists` rename races before deduplicating, clear `readonly` flags before removing `.part`/trash/quarantined files on Windows, and harden `replace_file` with bounded Windows access/sharing retry + readonly restoration on failure (`cas.rename` `os error 5` under parallel `xqua fetch` on Windows).
- `xqua-os` and `xqua-daemon`: wrap detached spawning in `xqua_os::DetachedChild` and isolate Windows detached daemon handles via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` restricted strictly to `\\.\NUL`, preventing `xqua --xqua-internal-daemon` from inheriting caller stdout/stderr pipes and blocking invoking subprocesses until daemon idle exit.

## [0.4.2] - 2026-12-13

### Fixed

- `xqua-engine`: exempt non-existent virtual `/rustc` prefixes across all compile modes (`check`, `build`, and `clippy`) in `unit_read_patch_allowed_ro` instead of only `clippy`, eliminating `withheld:outside_root` warm no-op reruns on `icu_collections` and `xqua-fetch` (`lib` and `lib test`) on Linux (`seccomp-trace-v1`).
- `xqua-engine`: allow vacuous non-symlink strict workspace ancestor `DirExists` probes (such as `"crates"` for `crates/xqua-cas`) and nested workspace ancestor `.clippy.toml` / `clippy.toml` entries in `relativize_ws_patch_to_pkg` (and symmetric expansion in `expand_pkg_patch_to_ws`), unblocking shared-store publication for nested path crates (`withheld:outside_pkg` -> `published`) while keeping sibling dirs, directory listings (`Dir`), and symlink ancestors rejected.

### Changed

- `xqua-build`, `xqua-engine`, and `xqua-cli`: add backward-compatible `outside_root_samples` (capped at 4 sorted entries, omitted when empty) on `ReadPatch` and `read_patch_outside_root_samples` on `UnitReport` so any uncontained read immediately reports exact offending paths in build receipts.
- Compatibility & Home Adoption: fully compatible with existing `v0.4.0` and `v0.4.1` `~/.xqua` homes with zero migration (`outside_root_samples` is omitted in canonical JSON when empty so clean `ReadPatch` blobs serialize byte-identically to `v0.4.1`, and `v0.4.1` `ReadPatch` blobs deserialize cleanly via `#[serde(default)]`). Rollback to `v0.4.1`: run `xqua upgrade --version 0.4.1` (or re-install via `install.sh v0.4.1` / `install.ps1` with `XQUA_VERSION=0.4.1`).

## [0.4.1] - 2026-12-13

### Added

- `xqua-cas`, `xqua-home`, `xqua-record`, and `xqua-cli`: add optional Ed25519 signing key management (`xqua key keygen`, `xqua key ls`, `xqua key show`) backed by `<home>/keys/<key_id>.key` (`0o700` directory and `0o600` 32-byte raw seed files published locklessly via `cas/tmp/` and `hard_link`, zeroized in memory on drop, and symlink/permission guarded with `key.insecure_perms`).
- `xqua-workspace`, `xqua-session`, `xqua-record`, `xqua-mcp`, and `xqua-cli`: add optional `[gates.signing]` (`required`, `trusted_keys`) in `xqua.toml` frozen onto `SessionRecord` at `session new` (`land.signing_changed` on post-creation drift), signed gate approvals via `xqua evidence approve --sign-key <KEY_ID>` and `xqua_gate(op="evidence_approve", sign_key=...)` over `"xqua/approval-sig/v1"`, cryptographic verification of embedded signatures in `xqua evidence verify` (`signatures_verified`), and trusted-key plus distinct-key `min_approvals` enforcement at `session gate|land|reconcile`.
- `xqua-record`, `xqua-sim`, and `xqua-cli`: add structured `VerificationSummary` (`EvidenceBody.proof` with `executed`, `replayed_verified`, `assumptions`, `unverified`, and `witnesses`) sealed across `xqua run --gate` (action and gate records), native `xqua check|build|clippy|test` (including `--affected` and `--no-run`), and `xqua sim --check-determinism` (preserving `--json` stdout purity and per-seed `rng_trace` witnesses).
- `xqua-os`, `xqua-build`, `xqua-bridge`, `xqua-engine`, and `xqua-cli`: add native macOS Seatbelt sandboxing (`"seatbelt-v1"`, `SandboxBackend::Seatbelt`) via `sandbox_init` inside `xqua --xqua-internal-supervise-sb` over a post-spawn SBPL pipe (preserving `DYLD_*` without `/usr/bin/sandbox-exec` SIP stripping or `pre_exec` hazards, with foreground process-group cancellation safety and macOS firmlink path expansion) and attach `.with_supervisor(exe)` across `xqua exec`, `xqua fmt`, and `xqua lock --update`.
- `xqua-os`, `xqua-build`, and `xqua-cli`: add honest Windows Job Object restriction fallback (`"windows-restricted-v1"`, `SandboxStatus::Fallback`) enforcing `JOBOBJECT_BASIC_UI_RESTRICTIONS` (`JOB_OBJECT_UILIMIT_ALL`) and `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` under `sandbox = "auto"` while failing closed (`sandbox.unsupported`, exit `2`) under `sandbox = "require"` and recording `"sandbox:unenforced"` in `VerificationSummary.unverified`.
- `xqua-os`, `xqua-os-sim`, `xqua-home`, `xqua-workspace`, `xqua-cas`, `xqua-build`, `xqua-daemon`, `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add F.16 two-phase ABFS `ReadPatch` input verification (`--read-patch <auto|require|off>`, `[build].read_patch` in `config.toml` and `xqua.toml`, `[[tasks]].read_patch`, `[[gates.checks]].read_patch`, and MCP `xqua_build` / `xqua_workspace(op="task_run")` support) backed by unprivileged Linux `x86_64`/`aarch64` `seccomp-trace-v1` (`SECCOMP_RET_TRACE` + single-threaded `ptrace` with Landlock stacking) to capture and verify observed file reads, `Absent` negative lookups, `Dir` listings, `DirExists` probes, and `Symlink` targets across `xqua run`, `xqua task run`, `xquad`, and native `xqua-engine` `build.rs` and proc-macro builds while preserving Cargo `rerun-if-changed=<absent>` semantics, shared-store withholding (`withheld:outside_pkg` / `Lookup::OtherKey`), and the 2-fsync warm no-op budget.

### Changed

- `xqua-os`, `xqua-build`, `xqua-bridge`, `xqua-engine`, `xqua-cli`, `.github/workflows/ci.yml`, `docs/build-engine.md`, and `AGENTS.md`: unify sandbox enforcement checks behind `xqua_os::is_enforced_sandbox_label` across CAS replay policy, bridge `EPERM`/`EACCES` vendor-write diagnosis, and `VerificationSummary.unverified` proof parity; add `--test sandbox` and `--test readpatch` to the portable CI matrix; and document macOS Seatbelt, Windows fallback, and `ReadPatch` platform ceilings.
- `xqua.toml`, `AGENTS.md`, `README.md`, and `website/public/index.html`: add root `xqua.toml` self-dogfooding workspace/gate/task definitions, document the agentic `xqua intel`/`--affected`/`fix`/`task` workflow in `AGENTS.md`, and refresh `README.md` and `xqua.dev` to reflect shipped Wave 2 features (`F.13`, `F.14`, `F.16`, parallel `xqua-fetch`) and the Wave 3-4 roadmap.
- Compatibility & Home Adoption: backward-compatible with existing `v0.4.0` `~/.xqua` homes (`HOME_VERSION` remains `2`; homes without `<home>/keys/` open on the fast path without migration, `registry/locks/root/` creates lazily on demand, `xqua.toml` without `[gates.signing]` or `[build]` defaults cleanly, `session.toml` omits default signing fields, unsigned approvals remain accepted when signing is not required, `EvidenceBody.proof` omits `None` in canonical JSON so legacy BLAKE3 `evidence_id` hashes stay byte-identical, legacy CAS `ResultRecord.sandbox` strings `""`, `"off"`, `"unsupported"`, and `"landlock-vN"` normalize cleanly, and pre-F.16 `ResultRecord`, `Slot`, `CompileEntry`, and `RunEntry` JSON without `read_patch_*` fields adopt without conflict). Rollback to `v0.4.0`: re-install via `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.4.0` or `$env:XQUA_VERSION = "0.4.0"; irm https://xqua.dev/install.ps1 | iex` (additive `registry/locks/root/` and optional fields leave `v0.4.0` homes intact).

### Fixed

- `xqua-os`, `xqua-home`, `xqua-cas`, `xqua-fetch`, and `xqua-daemon`: eliminate parallel `xqua fetch` lock serialization across `state/roots.lock` via a `20s -> 29s` (`state/roots-publish.lock`) turnstile publish gate and per-workspace rank `40x` (`registry/locks/root/<name>.lock`) while `Cas::gc` drains via `20x -> 29x -> 30x` (preserving `gc_grace_secs = 0` safety and keeping `Cas::retain`/`release` on `20x`), implement kernel-blocking `FILE_FLAG_OVERLAPPED` `LockFileEx` waits (`WinLockState` + `CancelIoEx`/`GetOverlappedResult`) in Windows `RealLock::acquire_within`, and remove a single-shot queue race in `xqua-daemon` `test_cached_result_invalidated_on_readpatch_mutation`.

## [0.4.0] - 2026-12-12

### Added

- `xqua-build`, `xqua-engine`, and `xqua-cli`: add deterministic compiler diagnostic cascade compression (`DiagnosticsReport` with conservation-preserving deduplication across `lib`/`lib --test`, root-cause error priority ranking, noise stripping, and per-`(file, code)` cascade caps) in `--json` envelopes and build receipts, while skipping `.diag` reads on clean warm no-ops (`EMPTY_DIAG_BLOB`).
- `xqua-build` and `xqua-engine`: extract structured `TestFailureDiff` (`left`, `right`, `panic_location`, `message`) from parallel/sequential `libtest` suites and `rustdoc --test` doctest failures while keeping `TestSummary` fields unchanged.
- `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add transactional `xqua fix --machine-applicable` (CLI and `xqua_build(op="fix")` with `clippy` and `dry_run` options), supporting `--affected`/`--base`, `[scope].protected` enforcement (session `protected_globs` and `xqua.toml`), symlink/macro/UTF-8/conflict filtering, bounded 4-iteration convergence, `EventLog` recording, and atomic byte-and-mode snapshot rollback on regression (`fix.rolled_back`), apply failure, or cancellation.
- `xqua-workspace`, `xqua-mcp`, and `xqua-cli`: add declarative `[[tasks]]` and typed `[[tasks.params]]` pipelines in `xqua.toml` with `xqua task ls|run` and `xqua_workspace` MCP (`task_ls`, `task_run`) parity, featuring single-pass `{{param}}` substitution preserving literal single braces, topological `WAIT` wave barriers with parallel execution and fail-fast cancellation, CAS caching with symlink-safe and `[scope].protected`-checked atomic output restoration, and ephemeral non-persisted secret execution with streaming sliding-tail redaction.

### Changed

- `xqua-cli` (`xqua mcp`): project `diagnostics` directly in compact `xqua_build` responses and restrict `stderr_excerpt` to ANSI-stripped non-JSON stderr (such as linker errors, `build.rs` panics, or diff-less test aborts) instead of dumping raw `rustc` JSONL lines.
- `website/public/index.html`, `README.md`, and `docs/`: refresh site and documentation to reflect shipped `v0.4.0` Wave 1 features (`F.15` path-crate sharing, parallel `xqua test`, `check|clippy --affected`, `xqua intel context`, diagnostic compression + `xqua fix`, and `F.17` `[[tasks]]`) and the Wave 2-4 roadmap.
- Compatibility & Home Adoption: backward compatible with existing `v0.3.x` `~/.xqua` homes (`xqua.toml` without `[[tasks]]` parses unchanged and cached homes adopt without migration conflicts; `xqua upgrade --major` crosses the `0.3.x -> 0.4.0` minor boundary).

## [0.3.4] - 2026-12-12

### Added

- `xqua-intel`, `xqua-engine`, `xqua-mcp`, and `xqua-cli`: add `xqua check --affected` and `xqua clippy --affected` (native pre-interning `CheckTargetKind::{Lib, LibTest, Bin, BinTest, Test}` filtering and `--via cargo` Subset Law, including `test = false` crates, `#[cfg(test)]`-only skipping without `--tests`/`--all-targets`, R10 empty-diff validation, and `xqua_build` MCP support).
- `xqua-intel`, `xqua-mcp`, and `xqua-cli`: add byte-budgeted `xqua intel context` (CLI and `xqua_intel(op="context")` MCP) with `FileSymbol` header/signature line bounds (`sig_end_line`), AST `refs` extraction, Cargo-reachability-pruned dependency/caller cones (`--hops 0..=2`), `--affected`, `--include-tests`, `--budget-bytes`, OS-seam symlink-safe source reading, and line/UTF-8 budget packing.
- `xqua-engine`: share path-package compile units (`Lib`, `Bin`, and `BuildScript` across `check`, `build`, and `clippy`) across worktrees and sessions through `build/shared/` using `--remap-path-prefix` workspace normalization, canonical `<PKG>`/`<PKG>/<rel>` manifest keys, multi-key-per-`pre` MRU lookup, lazy `source_fp16` claim keys, per-key poisoning (`<key>.poisoned`), post-exec leak withholding (`withheld:outside_pkg`, `withheld:checkout_env`), and gate byte verification.

### Changed

- `xqua-intel` and `xqua-cli`: bump `PARSER_VERSION` to `"syn-3.0.10-v2"` with `#[serde(default)]` backward-safe `FileSymbol` deserialization for existing `~/.xqua` homes, and add `affected_check_packages` and `affected_check_targets` to `xqua intel impact --json`.
- `xqua-engine`: execute compiled test binaries in parallel by default up to `-j`/CPU count (with `--sequential` opt-out, coordinator-buffered non-interleaved atomic suite output, `RUST_TEST_THREADS` oversubscription budgeting, fail-fast sibling cancellation preserving primary exit codes, and sequential `rustdoc --test` doctests after binary suites).
- `.github/workflows`, `scripts/release_notes.py`, and docs: move all CI/release jobs onto free GitHub-hosted public-repo runners with `$XQUA_HOME` `actions/cache` and docs/website fast paths, standardize on Option A single `~/.xqua` self-dogfooding and seamless home adoption, and enforce `Impact`/`Mitigation`/`Rollback` release notes on breaking changes.

### Breaking Changes

- **Impact**: `xqua build --affected` (CLI and `xqua_build(op="build", affected=true)`) now returns error code `intel.unsupported_affected_subcommand` instead of `intel.test_only_flag`, while `xqua check --affected` and `xqua clippy --affected` are now supported.
- **Migration**: Update scripts or MCP callers checking for `intel.test_only_flag` on `xqua build --affected` to match `intel.unsupported_affected_subcommand`, and use `xqua check --affected` or `xqua clippy --affected` for affected typechecking or linting. Existing `~/.xqua` homes adopt automatically (`syn-3.0.10-v1` base indexes evict via LRU).
- **Rollback**: Re-install `v0.3.3` (`install.sh v0.3.3` or `install.ps1` with `XQUA_VERSION=0.3.3`); `syn-3.0.10-v2` cache keys are isolated by `PARSER_VERSION` and leave `v0.3.3` homes intact.

## [0.3.3] - 2026-12-12

### Added

- `xqua-cli`, `xqua-engine`, and `xqua-bridge`: add `xqua clean` (`--all`, `--keep-latest <N>`, `--in <SESSION>`, `--dry-run`, `--json`) to reclaim workspace or home-wide build caches (`engine`, `shared`, `cargo`, `vendor`, idle `actions`, orphan `scratch`, pending trash, and workspace `target/`) immediately after releasing locks, and add per-slot `generations.json` tracking with automatic superseded-artifact pruning inside active engine directories (#61).

### Changed

- `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/notices.py`, `Makefile`, and `AGENTS.md`: migrate the portable CI matrix (`ubuntu-24.04-arm`, `macos-15`, `windows-2022`), release archive builds and notice checks, `THIRD_PARTY_NOTICES.md` generation (from `Cargo.lock` and `xqua` CAS, with `scripts/test_notices.py`), and `Makefile` targets off raw `cargo` to released `xqua`.
- `xqua-home`, `xqua-engine`, `xqua-bridge`, and `xqua-build`: enforce `[gc].budget_bytes` across effective engine-dir, shared-store, bridge-build, and joint build ceilings (including single active engine dirs) and reclaim scheduler-owned `build/scratch/<key>` directories upon action completion (#61).

### Fixed

- `xqua-cas`: eliminate quadratic O(N * (T + J)) re-marking in `Cas::gc()` by marking frozen roots and reachable trees once under Shared rank 20 and incrementally checking newly appended `evidence/records/*` and `Kind::Evidence` journal frames under candidate locks (#61).
- `xqua-engine`: append `<toolchain>/bin` after caller `PATH` in Windows `test_binary_env` so test binaries find toolchain DLLs without shadowing rustup proxies in `~/.cargo/bin`.

## [0.3.2] - 2026-12-11

### Fixed

- `xqua-os`: walk to the deepest existing ancestor in macOS `fs_kind_real` on `ENOENT` so fresh non-existent `XQUA_HOME` paths resolve cleanly.
- `xqua-engine`: filter Cargo-only `[lints.cargo]` entries out of `rustc` lint flags so crates declaring `[lints.cargo]` (such as `windows-link` and `windows-sys`) build cleanly without `E0602`.

## [0.3.1] - 2026-12-11

### Added

- `xqua-engine`, `xqua-fetch`, `xqua-bridge`, and `xqua-cli`: add live pure-ASCII progress reporting on stderr across native `build`, `check`, `clippy`, `test`, `exec`/`xtask`, vendor materialization and verification, and sparse registry `fetch`, with `--progress <auto|plain|off>` and `-q`/`--quiet` controls while preserving stdout purity, `--json` contracts, lock ordering, and the warm no-op fsync budget (#58).
- `scripts/bench`: add paired, interleaved promotion benchmark suite (`promote.sh`, `promote_report.py`, and `test_promote_report.py`) covering scenarios `S0`-`S5` against stock `cargo` over an offline vendor snapshot, with quiet-gating, semantic verification, fail-closed bare-metal Linux publishability checks, and immutable JSON v2 artifacts (#59).

### Changed

- `.github/workflows/ci.yml` and `AGENTS.md`: migrate the Ubuntu full CI gate from `cargo`/`cargo-nextest` to released `xqua` (sharing one isolated `XQUA_HOME` across formatting, clippy, feature-matrix checks, workspace and `test-hooks` tests, and simulation smoke) and update documented dogfood ceilings and platform support notes (#57).

## [0.3.0] - 2026-12-10

### Added

- `xqua-intel` and `xqua-cli`: add deterministic offline Rust code intelligence (`xqua intel index`, `xqua intel symbols`, `xqua intel impact`) with per-commit cached symbol indexes, live in-memory worktree overlays, conservative widening analysis, and `xqua test --affected` (with `macro_rules!` scanning, nested workspace diffs, and bridge cwd canonicalization) (#43).
- `xqua-mcp` and `xqua-cli`: add `xqua mcp` thin stdio MCP server facade (pure deterministic `xqua-mcp` crate with `#![forbid(unsafe_code)]` and zero workspace deps) exposing 7 compact tools, progressive `xqua_discover`, canonical byte-stable JSON payloads, strict stdout purity, session worktree confinement, and non-restarting Unix signal handling (#47).
- `xqua-loops`, `xqua-os`, `xqua-home`, and `xqua-cli`: add content-addressed loop pack storage (`xqua loops install`, `xqua loops ls`, `xqua loops verify`), byte-budget enforcement, and deterministic multi-target workspace agent projections (`xqua agents sync` for `claude`, `cursor`, `agents-md`, and `copilot`, with `--check` drift verification) (#49).

### Changed

- Drop Intel macOS (`x86_64-apple-darwin`) from release builds, installers (`scripts/install/install.sh`), the GitHub Action (`.github/actions/setup/setup.sh`), and `xqua upgrade`; macOS support is Apple Silicon (`aarch64-apple-darwin`) only (#42).
- `.github/workflows/ci.yml` and `.github/workflows/release.yml`: use the Blacksmith `macos-15` runner for same-repo CI and release builds while keeping GitHub-hosted `macos-15` fallback for forks (#48).
- `Makefile`, `AGENTS.md`, `CONTRIBUTING.md`, `README.md`, and `docs/`: enforce strict `xqua` self-dogfooding (`make dev`, `make test`, `make check`, `make dogfood` run via `xqua` with `make bootstrap` for one-time cold bootstrap) and update workspace documentation to 22 crates (#51).

### Fixed

- `xqua-engine`: key unit sharing in `graph::share` by resolved dependency closure so host and target `PreUnit` instances with identical `UnitKey` values but different transitive dependency units (such as mismatched `proc-macro2` features) are never merged (#52, fixes #46).
- `xqua-git` and `xqua-build`: exclude unstaged deletions from worktree file listings so `xqua` no longer fails with `tree.missing` when a git-tracked file has been deleted in the working tree (#53, fixes #50).
- `xqua-cli`: allow read-only ancestor `.cargo/config.toml` and `rustfmt.toml` files inside the `xqua fmt` Landlock sandbox for nested sub-workspaces (#54, fixes #44).
- `xqua-engine` and `xqua-eco-rust`: emit `--cfg 'feature="<dep>"'` for implicit optional-dependency features during feature unification and rustc invocation (#55, fixes #45).

## [0.2.0] - 2026-12-10

### Added

- `xqua-os`, `xqua-engine`, `xqua-build`, `xqua-bridge`, `xqua-eco-rust`, and `xqua-cli`: enable the native build engine on macOS and Windows alongside Linux, adding Win32 named-semaphore jobserver, Job Object process-tree cancellation, symlink-safe file metadata, NTFS/APFS mtime and case-sensitivity probes, Homebrew `rustup` proxy detection, `xcrun`/MSVC linker identity, `DYLD_FALLBACK_LIBRARY_PATH`/`PATH` dylib handling, and portable integration tests (#32).
- `xqua-engine`, `xqua-eco-rust`, and `xqua-bridge`: support custom Cargo profiles (`--profile <name>`), root `cdylib`/`staticlib` library targets, and `--target <triple>` cross-compilation (including `wasm32-unknown-unknown` with host proc-macros and build scripts) (#34).
- `xqua-cli`: add `xqua lock --update` to resolve and update `Cargo.lock` via the adopted toolchain's `cargo` inside an isolated ephemeral `CARGO_HOME` and Landlock sandbox, keeping `xqua.lock` read-only and rolling back atomically on failure (#31).
- `xqua-cli`: add `xqua fmt` wrapping `cargo fmt` with `--toolchain`, `--check`, `--all`, `--in`, `--sandbox`, `--json`, and pass-through `-- <rustfmt-args>...`, resolving toolchains without mutating `xqua.lock`, enforcing read-only vs read-write workspace Landlock mounts, and bypassing the action cache (#27).
- `xqua-cli`, `xqua-engine`, `xqua-build`, and `xqua-os`: add `xqua exec` and shorthand `xqua xtask` to build a single workspace binary on the native engine and execute it lock-free with forwarded arguments, stdio, Landlock sandbox (`--sandbox`, `--network`), signal cancellation, and `--json` envelope reporting (#28).

### Fixed

- `xqua-cli`: set top-level `"ok": false` in `--json` envelopes whenever `build`, `check`, `test`, `clippy`, or `run` exits nonzero while preserving `"data"` (including `"exit"`, `"receipt"`, `"tests"`, and `"diagnosis"`) and omitting `"error"` (#33).
- `xqua-engine` and `xqua-cli`: honor `--lock-timeout` (default 120 s) on the per-checkout rank-26 native engine lock (`build/engine/locks/<enginekey>.lock`) instead of failing immediately with `engine.busy`, writing a single stderr wait notice when contended while keeping `--lock-timeout 0` silent fast-fail and renewing downstream lock deadlines after the wait (#35).

## [0.1.6] - 2026-12-10

### Fixed

- `xqua-engine`: allow non-root `[lib]` dependencies declaring multiple `crate-type` values (such as `["cdylib", "rlib"]` or `["lib", "cdylib"]`) by selecting the Rust-linkable crate type (`"lib"` over `"rlib"`) in both `plan::resolve` and `rustc_args::compile`, while keeping strict refusal on root `[lib]` units and pure non-Rust-linkable dependencies (#24).
- `xqua-bridge`: materialize vendored directories and files with `0755`/`0644` modes (bumping the vendor marker to version 3 so older `0444`/`0555` directories rematerialize cleanly while Landlock RO mounts continue to block vendor writes), and tighten `receipt::diagnose` so `PermissionDenied` errors outside Landlock or referencing `OUT_DIR`, `build_dir`, or `target_dir` are not misdiagnosed as `conformance.vendor_write` (#25).
- `xqua-bridge`: record the dev vendor stat cache immediately after `vendor::materialize` under the rank-21 exclusive lock once the filesystem clock settles past the 1s racy window, eliminating redundant full-tree SHA-256 re-hashes on cold Invocation 1 and Invocation 2 (#26).

## [0.1.5] - 2026-12-09

### Added

- Public composite GitHub Action (`action.yml`, `.github/actions/setup/setup.sh`, `.github/actions/setup/setup.ps1`) supporting Linux (`x86_64`, `arm64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`) with strict input and origin validation, mandatory `SHA256SUMS` verification on download, optional SHA-pinned `actions/cache` binary caching, and 4-platform CI dogfooding.
- Automatic floating major tag (`v<major>`, starting with `v0`) updates in `.github/workflows/release.yml` when publishing the highest stable SemVer release on a major line, with `on.push.tags` scoped to `v*.*.*` so updating `v<major>` never re-triggers the release workflow.

## [0.1.4] - 2026-12-09

### Fixed

- `xqua-git`: `Git::blobs` now validates OIDs before spawn and streams `stdin`, `stdout`, and capped `stderr` concurrently via `std::thread::scope`, fixing the Linux pipe-buffer deadlock on repositories with more than ~1,599 tracked files.
- `xqua-cas`, `xqua-fetch`, and `xqua-bridge`: unified relative tree and crate entry path validation (`validate_tree_entry_path` / `validate_crate_entry_path`), accepting legitimate filenames with leading or interior dots such as `..y.js` while enforcing safety checks across `Cas::put_tree`, `Cas::get_tree`, `Cas::verify(true)`, tar extraction, and `vendor::materialize` (including rejecting `.cargo-checksum.json` and file/directory collisions).
- `xqua-eco-rust` and `xqua-engine`: native engine planning now validates only the active built-in profile's `inherits` chain via `parse_root_for_profile`, ignoring unreachable sibling custom `[profile.*]` tables such as `[profile.web]` while preserving strict rejection on `parse_root` and on active chains.
- `xqua-engine`: `plan::resolve` now validates `lib.crate_types` after `graph::build` over reachable `Target::Lib` units only (skipping proc-macros), so unselected `cdylib` workspace members no longer fail `xqua check`/`build`/`clippy`/`test -p <other>` with `conformance.target_kind`.
- `xqua-cli`: `split_argv` now extracts `--json`, `--in`, and `--lock-timeout` anywhere before `--` (including after `--via cargo`) while consuming `--via`'s value token unconditionally, so `xqua <build|check|test|clippy> --via cargo --json` emits the `v: 1` JSON error envelope on failure and does not leak `--json` to `cargo`.

## [0.1.3] - 2026-12-09

### Added

- Post-PR-merge session reconciliation: `xqua session reconcile <id> [--fetch] [--json]` transitions a `gated` work session to `landed` after verifying frozen gates, `[scope]` approvals, and either exact commit ancestry (`ancestry`) or an exact gated root tree OID match on the first-parent range `base_commit..target` (capped at 256 commits, `rebased-tree`). Loose patch-ID similarity is refused (`reconcile.unverified`, exit 4), local landing branches advance via CAS, and crash recovery resumes `Effect::Reconcile` idempotently.
- Bare-store git ergonomics: `xqua repo add` configures `remote.origin.url` create-only (without `remote.origin.fetch`) and propagates `user.name`/`user.email` create-only from `--user-name`/`--user-email` (`repo.incomplete_identity` if only one is passed), local source config, matching-origin `cwd`, or ambient global gitconfig when `GIT_CONFIG_GLOBAL` is not null.
- `xqua evidence ls` projects `gate_name` in JSON (for `gate` records only) and `gate=<name>` in human output without altering evidence chain hashes.
- Optional `bin/cargo` toolchains: `xqua toolchain resolve|show`, `xqua.lock`, the dev probe cache, and the native engine (`xqua check`, `xqua build`, `xqua test`, `xqua clippy`) now work on Cargo-less sysroots (`bin/rustc` without `bin/cargo`). Toolchains with `bin/cargo` preserve byte-for-byte identity (`xqua/toolchain/v1`) and `xqua.lock` output; Cargo-less toolchains use domain-separated `xqua/toolchain-nocargo/v1` IDs, omit `cargo_version` in `xqua.lock`, omit `CARGO` in native engine environments, and refuse `--via cargo` with `toolchain.component_missing` (exit 2) before locking or spawning.
- Native `xqua clippy` in `xqua-engine`: invokes the resolved toolchain's `clippy-driver` directly through the scheduler (including `Purpose::Gate` and Landlock `sandbox = "require"`), supports `--no-deps` and allowlisted lint flags after `--`, reuses registry `check`/`build`/`run` slots and `build/shared/`, isolates linted units under `UnitMode::Clippy`, keys `.clippy.toml`/`clippy.toml` across `pkg_dir..=workspace_root`, and keeps `xqua clippy --via cargo` intact.
- Linux Landlock sandbox for `xqua run` actions and for `rustc` and build scripts. `[build] sandbox` and gate `sandbox` / `network` choose `auto`, `require`, or `off`. A cached or in-flight `off` result is not reused under `auto` or `require`, and an open-network result is not reused when network is denied.
- `[scope]` in `xqua.toml` freezes `protected` and `high_risk` globs onto a work session. `session gate` and `session land` refuse a protected diff (`session.protected_path_modified`, exit 4, `detail.paths`). A high_risk diff gates with one review approval and lands only after two distinct review sessions approve each required gate (`session.high_risk_approval_missing`). Workspaces without `[scope]` are unchanged.

### Changed

- `install.sh` runs inside `main` so a truncated `curl | sh` stream does not execute. An optional version argument selects the release (`curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.1.2`), `XQUA_VERSION` still works, and downloads use a 15 second connect timeout. The README, release notes, and xqua.dev install snippet use that pipe form.
- `CONTRIBUTING.md` documents the verified self-session contributor workflow, including Landlock `require` gates, the `clippy --via cargo` bridge fallback, independent review approvals, and pull-request merge against protected `main`.

### Fixed

- `xqua run --sandbox require -- cargo fmt ...` (and other rustup-proxied tools `cargo`, `rustc`, `rustdoc`, `rustfmt`, `cargo-fmt`, `clippy-driver`, `cargo-clippy`, with ambient or `--env RUSTUP_TOOLCHAIN`) resolves the active toolchain proxy and prepends `<toolchain>/bin` to `ActionSpec.env["PATH"]` so external subcommands execute inside the allowed toolchain directory without widening Landlock to `~/.cargo`.
- A production release deploys xqua.dev by calling the website workflow. The `GITHUB_TOKEN` does not start a workflow from a published release, and a backport that is not marked latest does not deploy.

## [0.1.2] - 2026-12-08

### Changed

- xqua.dev takes its displayed version from `Cargo.toml` at build time. Publishing a production GitHub Release rebuilds and deploys the site; a prerelease does not.
- Each GitHub Release now carries its CHANGELOG section as notes, with install, upgrade and verify instructions (`scripts/release_notes.py`). A release without a dated CHANGELOG section fails before it builds, and `make bump` refuses an empty `[Unreleased]` section.
- Warm `check` and `build` share one build-script key: `LD_LIBRARY_PATH` is keyed without the profile-dir prefix that only the spawned script sees. A dev plan cache, a ready-home fast path, vendor-stat v3, and a single end-of-run journal append keep a warm no-op at 2 fsyncs. Gate runs still bypass those caches and append durably.

## [0.1.1] - 2026-12-06

### Fixed

- The Windows installer (`install.ps1`) now puts the install directory on the user PATH and on the current session's PATH, so `xqua` runs right after installing. Set `XQUA_NO_MODIFY_PATH=1` to skip this.
- `install.sh` prints the exact line that adds the install directory to PATH for the detected shell.
- `DRY_RUN=1 make bump` and `DRY_RUN=1 make tag` print the plan and change nothing.

## [0.1.0] - 2026-12-06

The first release.

### Added

- **Deterministic simulation**:
  - `xqua-rs`: portable `std`-only deterministic simulation primitives (`#![forbid(unsafe_code)]`, zero default external deps, `BTreeMap`/`BTreeSet`, ppm probabilities, optional `tokio_shim`/`kimojio_shim`/`dual_runtime`).
  - `xqua-sim` and `xqua-sim-packs`: `xqua sim` campaign runner (`--suite qa|integration|security|all`, `xqua.config.json` defaults, `--check-determinism`, `--json`).
- **OS seam, home layout, CAS, and unified run journal**:
  - `xqua-os` and dev-only `xqua-os-sim`: injected `Host { fs, clock, fp }` seam, kernel-blocking ranked file locks (`10`..`90`), process-group supervision, `spawn_probe`, and I/O stats (`io_stats`).
  - `xqua-home`: home resolution (`XQUA_HOME` / `~/.xqua`), network-FS refusal, `config.toml`, and version-2 forward-only home migration (`xqua home path`, `xqua doctor`).
  - `xqua-cas`: BLAKE3 blobs, trees, record packs with 84-byte incarnation nonce headers, verified durable floors, outbox pack-cut notices, roots, mark-and-sweep GC, and the append-only `<home>/journal/` segment store (`xqua store add|get|ls|verify|release|gc` including `--repair-journal`).
  - Write-ahead barrier (`WriteAhead`, `WalFs`, `Deferred`) and overlapped identical-root confirmation (`RootConfirm`), keeping warm no-op engine runs at 2 fsyncs.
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
