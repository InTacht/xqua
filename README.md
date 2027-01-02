# xqua

[![CI](https://github.com/InTacht/xqua/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/InTacht/xqua/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/InTacht/xqua)](https://github.com/InTacht/xqua/releases/latest)
[![License](https://img.shields.io/github/license/InTacht/xqua)](LICENSE)

`xqua` is InTacht's developer toolchain for the AI era: a content-addressed workspace, session, action, and polyglot build/test toolchain (Rust, TypeScript/JavaScript, Python, and Go) backed by deterministic simulation and a tamper-evident journal.

## Capabilities (v0.20.1)

- **Native Rust build, metadata, lint, fmt, fix, exec & test (`build`, `check`, `test`, `lint`/`clippy`, `fix`, `metadata`, `rustc`, `fmt`, `exec`, `xtask`, `clean`)**: Content-keyed compilation across Linux, macOS Apple Silicon, and Windows; cross-checkout path-package and registry sharing (`build/shared/`, cross-host `<VENDOR>` + `<PKG>` path normalization, `FileRef.exec`), two-phase ABFS `ReadPatch` build-script and proc-macro input verification (`--read-patch <auto|require|off>`, Linux `seccomp-trace-v1`), 4-pillar hermetic `TestResultRecord` caching with Linux `seccomp-trace-v1` impurity sensing, hybrid macOS Seatbelt test-result caching (`confined-seatbelt-v1`, `[test].confinement`, `[test].inputs`, `[gates].test_cache = "verified_or_confined"`), per-test reachability pruning (`--granularity test`) with an 8-deep local test-kept undo ring, opt-in flake quarantine (`--rerun-flaky`), and AST `-- <filter>` binary pruning, bounded parallel `xqua test` by default (`--sequential` opt-out), native `clippy-driver` linting (`xqua lint` with `clippy` alias), `--workspace --exclude <PKG>` member filtering, `--manifest-path <Cargo.toml>` and scoped external path dependencies in standalone dev builds, native `--target-dir` uplift and `xqua metadata --format-version 1`, cross-target `rustflags`/`linker_id`, `Lto::Thin`/mixed `cdylib+rlib`/`staticlib+rlib` LTO, `xqua rustc`, opt-in `--why-rerun` causal cache-miss attribution, uplifted `artifacts` JSON reporting on `build --json`, canonical CAS `WritePatch` manifests with atomic CoW/reflink/hardlink materialization and LIFO rollback, sandboxed native `rustfmt` (`xqua fmt` invokes the resolved toolchain `rustfmt` directly), live stderr `--progress`, diagnostic cascade compression + `TestFailureDiff`, budgeted `failure_context` on a failing native `xqua test` (`--no-failure-context`, `--context-budget-bytes`), transactional `xqua fix --machine-applicable --eco auto|rust|js|python|go|all` (one invocation is one transaction across detected ecosystems), `xqua exec --network` granular TCP access, `[gc].budget_bytes` enforcement with per-slot generation pruning and `xqua clean` (including `staged_scratch`), plus a `--via cargo` compatibility bridge, split check/lint incremental lanes with AST outline/body `.rmeta` short-circuiting, built-in `xqua-cc` C/C++ object CAS and `MacosSdkCache`, opt-in `--dev-codegen cranelift`, and `--link-splice off|auto|require` reversible differential binary splicing (ELF64 x86_64/AArch64, Mach-O ARM64, PE32+ x86_64).
- **Autonomous verification & capabilities (`laws`, `capabilities`, `prove`, `sim`, `test`)**: Dedicated `#![forbid(unsafe_code)]` verification engine (`xqua prove {fuzz,sim,formal,model,promote,corpus}`) uniting coverage/property fuzzing + BLAKE3 CAS corpus + deterministic `ddmin` crash shrinking + `XQT1` streaming choice-tape recovery + 64-entry GC-pinned regression tape ring + protected/symlink-refusing regression test promotion (`prove promote`), bounded finite-state model checking (`[[prove.model]]` declarative `xqua.model_spec.v1` specs & frontier-batched harnesses with canonical BLAKE3 state hashing, shortest BFS counterexamples, deadlock checks, and CAS certificates), built-in + workspace deterministic simulation (`prove sim`), pinned Lean 4 formal verification (`[[toolchain.lean]]` in `xqua.lock`, `--trust=0`, isolated `<scratch>/lake_work`, `.olean` CAS cache, kernel audit rejecting `sorryAx`/untracked axioms/`unsafe`/`@[implemented_by]`), optional Rust formal backends (`kani`, `anneal`, `smt`), Anneal-style `EvidenceBody.proof` separation (`proven`/`assumed`/`unverified`/`witness_digest`/`toolchain`), `--affected` selection, and declared gate refusals (`gate.affected_forbidden`, `gate.override_forbidden`), plus `[laws]` read-only session enforcement, polyglot check-mutation & `unsafe`/FFI taint sentinels, `[laws.autoresearch]` metric-gated evaluation (`xqua laws {check,eval,history}`), and universal `[capabilities]` profiles (`xqua capabilities {check,list}`, `xqua test --capability-profile`, `XQUA_VIRTUAL_CLOCK_MS` / `SimClock::from_virtual_clock_env`, tighten-only runtime enforcement).
- **Rust lock & registry (`fetch`, `lock`, `toolchain`)**: Byte-identical `Cargo.lock` v3/v4 serialization (`lock --check` and sandboxed `lock --update`), parallel sparse crates.io fetching (`20s -> 29s` turnstile publish gate + rank-40 per-root updates) with dual SHA-256 verification and safe tar extraction into CAS trees, and Cargo-optional `xqua.lock` toolchain pinning.
- **Polyglot ecosystems (`--eco rust|js|python|go|all`)**: TypeScript/JavaScript (`xqua-eco-js`: `package-lock.json` v2/v3 with native `xqua lock --generate`/`--update` resolution, `pnpm-lock.yaml` v6.0/v6.1/v9.0, text `bun.lock` (`lockfileVersion: 1`), Yarn Classic `yarn.lock` v1, and Deno `deno.lock` v4/v5 npm entries with mandatory `sha512`/`sha256` SRI, check-only `xqua lock` for pnpm/bun/yarn/deno, npm tarball fetch, virtual `node_modules`, `oxlint`/`biome`/`eslint`, `tsc`/`tsgo`, `vitest`/`jest`/`node --test`), Python (`xqua-eco-python`: pure-safe-Rust wheel ZIP, `RECORD` to ZIP bijection, `pyproject.toml`/`uv.lock`/`pylock.toml`, PEP 508 markers, `ruff`/`pyright`/`ty`/`mypy`/`pytest`/`unittest`), and Go (`xqua-eco-go`: `go.mod`/`go.work`/`go.sum`, exact `dirhash.Hash1`, `!upper` escaping, offline `GOMODCACHE` `cache/download`, `gofmt`/`go vet`/`go test -json`/`golangci-lint`/`staticcheck`, non-test `//go:embed` reverse-import propagation). `xqua-intel` `INDEX_SCHEMA = 5` covers the polyglot symbol graph.
- **Remote CAS, self-hostable `xqua server`, & Linux offload (`remote`, `server`)**: Four-transport zero-trust BLAKE3 `RemoteCas` (`file://`, `https://`/loopback `http://`, pure-Rust SigV4 `s3://`, `ssh://` `--stdio`, `--no-remote`/`--remote-require`), optional Ed25519 producer attestations (`xqua remote push --sign-key <id>`, `[remote].require_attestation`, `[[remote.trusted_keys]]`), lock-free `ObjectStore` + `StorageIndex` LRU eviction (`--max-bytes`), HTTP/1.1 & `--stdio` `xqua server` (fail-closed bind, constant-time `read`/`write`/`exec` bearer RBAC, optional `--ui`), and opt-in `xqua remote exec` (`exec-v1` over `xqua server --exec` enforcing Landlock ABI >= 4 + `seccomp-trace-v1` `ReadPatch` and verified delta upload/`--out` restoration).
- **Workspaces, typed tasks, snapshots & gated sessions (`workspace`, `task`, `repo`, `session`, `key`)**: Multi-repo `xqua.toml` workspaces, typed `[[tasks]]` and `[[tasks.params]]` (`xqua task ls|run`) with parallel topological `WAIT` barriers, opt-in `stage_inputs = true` isolated task staging, declared CAS outputs, and sliding-tail redacted ephemeral `secrets`, isolated bare git mirrors, O(1) CAS session snapshots (`xqua session {snapshot,snapshots,restore}`) and `/bakeoff` session forking (`xqua session fork`), lockless zero-write `xqua session stats`, `[scope]` `protected` and `high_risk` path globs (requiring 2 distinct review sessions for high-risk diffs), path leases (`xqua session lease claim|release|ls`) and session namespaces (`--namespace`), a single- and multi-repo (`2..=16` repos) FIFO merge queue (`xqua session queue enter|step|leave|ls`) with `[sessions].queue_approvals`, Ed25519 signing keys (`xqua key {keygen,ls,show}` + `[gates.signing]` + `xqua evidence approve --sign-key`) and `EvidenceBody.proof` summaries (`executed`/`replayed_verified`/`unverified`), crash-recoverable session state machine (`pending.json`), `session reconcile` for PR-merged branches, and fast-forward gated landing.
- **Agentic intelligence, MCP, auto-init & loop packs (`init`, `intel`, `mcp`, `loops`, `agents`)**: One-shot `xqua init` project setup (stack detection including `package-lock.json`, `pnpm-lock.yaml`, text `bun.lock`, `yarn.lock`, `deno.lock`, and `packageManager` hints, non-destructive `xqua.toml` bootstrap, auto-detected agentic MCP/rule/skill configuration across `.mcp.json`, Antigravity, `AGENTS.md`, Cursor, Claude Code, VS Code, Copilot, and Windsurf, warm `xqua intel index`, and read-only `xqua doctor` readiness checks); offline per-commit Rust, JS/TS, Python, and Go symbol index with live worktree overlay (`xqua intel {index,symbols,context,impact}`, `INDEX_SCHEMA = 5`), byte-budgeted symbol context cones, conservative `--affected` pruning for `check`, `clippy`/`lint`, `fix`, and `test` (native `check`/`clippy`/`lint`/`fix --affected` narrow on a parsed root `Cargo.lock` content delta with C1 `ReadPatch` lockfile-reader and C2 clippy `cargo`-group widening guards; `--via cargo` and `prove` still run the full selection on any `Cargo.lock` change), pure stdio MCP server (`xqua mcp`) with an `8,192`-byte 7-tool progressive `xqua_discover` catalog (including `task_ls`/`task_run`, `session snapshot|restore|fork|stats`, `key`, signed `evidence_approve`, and `xqua_build` `manifest_path`/`why_rerun`/`fix`/`lint`), `32,768`-byte compact JSON responses, CAS log offload, and session confinement; content-addressed loop packs (`xqua loops {install,ls,verify}`) and byte-budgeted projections for `claude`, `cursor`, `agents-md`, and `copilot` (`xqua agents sync`).
- **Action runner, cross-platform sandbox, evidence & daemon (`run`, `evidence`, `events`, `daemon`)**: Framed BLAKE3 action caching with two-phase `ReadPatch` input tracing, Linux Landlock + `seccomp-trace-v1` sandboxing, native macOS Seatbelt (`seatbelt-v1`, post-spawn SBPL supervisor preserving `DYLD_*`), hardened Windows restricted-token + suspended Job Object fallback (`windows-restricted-v2`, failing closed under `require`), kernel-blocking Win32 overlapped `RealLock` waits, host-wide `[jobs]` CPU/RAM slots, process-tree supervision, sealed hash-chained evidence records, replayable event logs (`v1:<seq>`), and cross-platform auto-started, idle-reaped `xquad` (`xqua --xqua-internal-daemon`, single-user Unix sockets and Windows Named Pipes locked to user SID, automatic `CI` opt-out, per-session fairness, and native OS file watchers (`inotify`/`FSEvents`/`ReadDirectoryChangesW`) powering a warm BLAKE3 hash cache with `[watch]` bounds).
- **Home, CAS & simulation (`home`, `store`, `doctor`, `sim`, `upgrade`, `version`)**: Version-2 home layout, BLAKE3 blobs/trees/record packs, O(N) `store gc`, unified append-only run journal with a write-ahead barrier (`2` fsyncs on warm no-op) and prefix-preserving repair (`store verify --repair-journal`), deterministic simulation (`xqua sim`), and self-update via GitHub Releases (`xqua upgrade`, or `xqua upgrade --version <VER>` for a semver-validated pin including downgrade, still checked against `SHA256SUMS`). On a `0.y.z` build, plain `xqua upgrade` stays on the current `0.y` line and prints `xqua upgrade --major` plus `xqua upgrade --version <VER>` when a newer incompatible release exists.

## Platforms

Prebuilt releases and CI cover Linux (`x86_64`, `aarch64`), macOS (Apple Silicon, `aarch64-apple-darwin`), and Windows (`x86_64`). Intel macOS (`x86_64-apple-darwin`) is not supported. The full test suite and self-build (`make dogfood`) run on Linux `x86_64`, and the portable native engine suite runs on Linux `aarch64`, macOS Apple Silicon (`macos-26`), and Windows (`windows-2022`) against the Rust `1.97.1` toolchain.

## Install

Install the latest release on Linux or macOS (Apple Silicon):

```sh
curl -fsSL https://xqua.dev/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://xqua.dev/install.ps1 | iex
```

`install.sh` needs `curl`, `tar`, and one of `sha256sum`, `shasum`, or `openssl`; it installs `xqua` into `~/.local/bin` (override with `XQUA_INSTALL_DIR`) and, when that directory is not on `PATH`, prints the line to add to your shell startup file; it edits none itself. `install.ps1` installs into `%LOCALAPPDATA%\xqua\bin` and adds that directory to your user `PATH` and to the current session, so `xqua` runs right away; set `XQUA_NO_MODIFY_PATH=1` to leave `PATH` alone. Both installers verify the archive against the release `SHA256SUMS` before installing. The Linux binaries need glibc 2.35 or newer (Ubuntu 22.04, Debian 12, and later); `install.sh` checks this first and says so. On older or musl-based systems, build from source.

An installed release updates with `xqua upgrade`, which installs the newest compatible release under the SemVer caret rule (same major from 1.0, same 0.y below it, no automatic upgrade for 0.0.z) and names any newer incompatible one. On a `0.y.z` build that message prints `xqua upgrade --major` and `xqua upgrade --version <VER>`. `xqua upgrade --major` crosses that boundary. `xqua upgrade --version <VER>` installs that semver exactly, including an older release, after `SHA256SUMS` verification, and cannot be combined with `--major`. Preview releases (`vX.Y.Z-<pre>`) install only when pinned, as in `curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.2.0-rc.1` (or `XQUA_VERSION=0.2.0-rc.1 sh install.sh`).

### GitHub Actions

Install a SHA-256 verified `xqua` binary on Linux (`x86_64`, `arm64`), macOS (`arm64`, Apple Silicon), and Windows (`x86_64`) runners:

```yaml
- uses: InTacht/xqua@v0
  with:
    version: latest # or a pinned SemVer tag such as 0.20.1
```

`@v0` floats to the latest `v0.x` release; pin an exact tag (`InTacht/xqua@v0.20.1`) or a 40-character commit SHA when you need an immutable action ref. Set `cache: 'false'` in security-sensitive workflows to verify the archive against `SHA256SUMS` on every run instead of restoring from `actions/cache`.

The action puts one directory on `PATH`, `$RUNNER_TEMP/xqua-bin`. It is the same for every `xqua` version, because `PATH` is part of the build cache keys. When a job runs the action twice with different versions, `xqua` is the last one; the `bin-path` output is the path of each version's own binary.

### Build from source

With a stable Rust toolchain (1.97 or newer) installed through rustup:

```sh
git clone https://github.com/InTacht/xqua && cd xqua
make bootstrap
./target/release/xqua version
```

Copy `target/release/xqua` to a directory on your `PATH`.

## Quickstart

### Deterministic simulation

```sh
xqua sim --suite all --json
```

`xqua sim` reads defaults from the nearest `xqua.config.json` (or built-in defaults) and runs three small built-in campaigns over `xqua-rs`: `qa` (clock and task ordering), `integration` (a network partition and heal), and `security` (an oversize frame is refused). They are a fixed smoke check of the simulator, 4 seeds of 16 ticks by default, not a test of your project. Add `--check-determinism` to run every seed twice and compare the seeded RNG draw stream and the report; the `rng_trace_digest` in the report is recorded only in that mode.

### Native Rust build, fetch, and test

```sh
xqua lock --check                         # verify Cargo.lock: canonical v3/v4 form, every member locked
xqua fetch                                # fetch locked crates.io sources and write their folders
xqua toolchain resolve --channel stable   # adopt an installed toolchain and pin it in xqua.lock
xqua fmt --toolchain nightly --all --check # check formatting under toolchain and Landlock isolation
xqua lint --workspace --all-targets -- -D warnings # native lint via clippy-driver (`clippy` alias supported)
xqua check --workspace --exclude demo     # native content-keyed check with member exclusion
xqua build --workspace --json             # native build + bin/cdylib/staticlib uplift + artifacts[]
xqua test --workspace --affected          # native unit, integration, and doctests (AST-pruned)
xqua clean                                # reclaim unused workspace and shared build generations
```

Run these in a Cargo workspace that has a `Cargo.lock` (`cargo generate-lockfile` creates one after `cargo new`). A project with a `rust-toolchain.toml` can drop `--channel`; without one, the channel recorded in `xqua.lock` by `--channel` is what `check`, `build`, and `test` use. Commit `xqua.lock` with `Cargo.lock`: a session worktree is checked out from committed history, so a pin that is not committed is not there. Nothing is downloaded: the channel must already be installed with rustup.

### Agentic setup, intelligence, MCP, and loop packs

```sh
xqua init                                 # bootstrap xqua.toml, configure MCP/agent rules, and warm intel index
xqua doctor                               # verify home, sandbox, daemon, MCP wiring, rules, and intel freshness
xqua intel index                          # build per-commit symbol index + live worktree overlay
xqua intel symbols --public --limit 50    # query workspace Rust symbols deterministically
xqua intel context compute_impact --budget-bytes 2048 --json # byte-budgeted symbol cone
xqua intel impact --json                  # compute affected packages and targets
xqua check --workspace --affected         # AST-pruned native check/clippy/test
xqua fix --machine-applicable --affected  # transactional compiler auto-fix
xqua task run build --param target=prod   # typed [[tasks]] pipeline with WAIT barriers
xqua agents sync --target claude,cursor,agents-md --check # verify byte-budgeted agent projections
xqua mcp                                  # start the stdio MCP server (7 tools, progressive discovery)
```

`xqua mcp` exposes a closed 7-tool catalog capped at `8,192` bytes with `xqua_discover`, canonical sorted JSON (`32,768`-byte compact result cap, `8,192`-byte diagnostic excerpt cap with raw logs offloaded to CAS), and session worktree confinement.

### Workspaces and gated sessions

Run this in a git repository on branch `main` with a clean tree, a committed `Cargo.lock`, and either a `rust-toolchain.toml` or a committed `xqua.lock` from `xqua toolchain resolve --channel stable` (see above). `xqua workspace init` writes an `xqua.toml` with `required = []`; with no required gate, a session gates and lands without any check or approval, so declare one first:

```sh
xqua workspace init --name demo
xqua workspace add . --pin main
```

Edit `xqua.toml` so the `[gates]` table reads:

```toml
[gates]
required = ["check"]

[[gates.checks]]
name = "check"
argv = ["xqua", "check", "--workspace", "--all-targets"]
```

Then open a work session, commit in its worktree, run the gate there, and have a separate review session approve the gate evidence:

```sh
xqua session new --workspace demo --slug feat-x       # prints <session_id>
xqua session open <session_id>
cd "$(xqua home path)/sessions/<session_id>/<repo_dir>"   # the session worktree
# edit, then: git add -A && git commit -m "..."
xqua run --gate check                                 # runs the declared argv
xqua evidence ls --session <session_id> --kind gate   # prints <gate_evidence_id>
xqua session new --kind review --workspace demo --slug rev-x --base commit:<head_sha>
xqua key keygen --label review-key                    # optional Ed25519 signing key
xqua evidence approve <gate_evidence_id> --session <review_session_id> --sign-key <key_id>
xqua evidence verify --json                           # inspects hash chain, signatures, and proof summary
xqua session gate <session_id>
xqua session land <session_id>
```

`<repo_dir>` is the name of the repository's directory, and `<head_sha>` is `git rev-parse HEAD` in the session worktree. A gate runs from inside the session worktree; from anywhere else `xqua run` exits with `run.cwd_outside_session`. If the gate stops with `toolchain.no_channel`, the worktree has neither a `rust-toolchain.toml` nor an `xqua.lock`: run `xqua toolchain resolve --channel stable` inside the worktree and commit the `xqua.lock` it writes before the gate, since a gate needs a clean worktree. `workspace add` and `repo add` fetch the repository each time they run, so run `xqua workspace add . --pin main` again after committing in your own checkout when a new session should start from those commits. Landing fast-forwards `main` in xqua's bare store for the repository (`<home>/git/<repo_id>.git`); it never writes into your own `.git`.

## Build from Source and Self-Dogfooding

With Rust 1.97+ installed:

```sh
make bootstrap                     # one-time cargo build if xqua is not yet on PATH
make dev                           # build debug CLI and run workspace tests via xqua
make check                         # fmt, clippy, and feature-matrix checks via xqua
make dogfood                       # fetch, fmt, clippy, check, build, and test xqua with xqua
xqua build --release -p xqua-cli   # build release binary (includes xqua sim)
```

Building with `--no-default-features` omits the `sim` subcommand (`xqua check -p xqua-cli --no-default-features`).

## Workspace Layout (27 Crates)

| Crate | Purpose |
| --- | --- |
| `crates/xqua-cli` | The `xqua` binary dispatching all CLI subcommands (`remote`, `server`, `prove`, `metadata`, `rustc`, `init`, etc.) and JSON envelopes. |
| `crates/xqua-rs` | Portable `std`-only deterministic simulation primitives (`#![forbid(unsafe_code)]`, zero external deps). |
| `crates/xqua-sim` | Campaign runner and the three built-in smoke suites behind `xqua sim`. |
| `crates/xqua-sim-packs` | Simulated S3 and gRPC service packs over `xqua-rs`, a library with its own test campaign. Not linked into the `xqua` binary. |
| `crates/xqua-os` | Single OS seam (`Host { fs, clock, fp }`), ranked locks, process supervision, write-ahead barrier. |
| `crates/xqua-os-sim` | Dev-only deterministic `SimFs`, `SimClock`, and `SimFaults` over `xqua-rs`. |
| `crates/xqua-home` | Home resolution (`XQUA_HOME` / `~/.xqua`), layout v2, forward-only migration, `config.toml`. |
| `crates/xqua-cas` | BLAKE3 blobs, trees, record packs, roots, GC, verification, and the append-only run journal. |
| `crates/xqua-record` | Sealed evidence hash chain, durable event log, receipts, and v1-to-v2 home migration. |
| `crates/xqua-git` | Protocol-independent repository identity, bare stores, and hardened git plumbing. |
| `crates/xqua-workspace` | `xqua.toml` schema parsing/editing, workspace registrations, and checkout records. |
| `crates/xqua-session` | Work/review sessions, total state machine, crash recovery, path leases, namespaces, merge queue, and fast-forward gated landing. |
| `crates/xqua-build` | Action model, framed BLAKE3 action keys, CAS results, process-tree scheduler, ephemeral test runner. |
| `crates/xqua-daemon` | Auto-started, idle-reaped `xquad` daemon (`Unix` socket + `Windows` named pipe) with single-user IPC, per-session fairness, and live output streaming. |
| `crates/xqua-eco-rust` | Workspace discovery, manifest scope, `Cargo.lock` v3/v4 byte-identical I/O, `xqua.lock`, toolchain adoption. |
| `crates/xqua-eco-js` | `package.json`, `package-lock.json` v2/v3, `pnpm-lock.yaml` v6.0/v6.1/v9.0, text `bun.lock` (`lockfileVersion: 1`), `tsconfig.json`, and `[[toolchain.js]]` pins. |
| `crates/xqua-eco-python` | `pyproject.toml`, `uv.lock`, PEP 751 `pylock.toml`, and `[[toolchain.python]]` pins. |
| `crates/xqua-eco-go` | `go.mod`, `go.work`, `go.sum` `h1:` dirhash, and `[[toolchain.go]]` pins. |
| `crates/xqua-fetch` | Sparse crates.io client, npm tarball fetch, PyPI wheel fetch, and Go module proxy fetch, with safe tar and ZIP extraction. |
| `crates/xqua-bridge` | `--via cargo` compatibility bridge: plan refusals, read-only vendor dir, per-checkout build dirs. |
| `crates/xqua-engine` | Native Rust engine plus JS/TS virtual `node_modules`, Python virtual `site-packages`, and Go read-only `GOMODCACHE`: unit graph, content keys, capacity/FIFO jobserver, stat caches, shared store. |
| `crates/xqua-intel` | Offline per-commit Rust, JS/TS, Python, and Go symbol index (`INDEX_SCHEMA = 5`), in-memory worktree overlay, and conservative affected-test analysis (`xqua intel`, `--affected`). |
| `crates/xqua-loops` | Content-addressed loop pack store, byte-budget enforcement, and deterministic workspace agent projections (`xqua loops`, `xqua agents sync`). |
| `crates/xqua-mcp` | Pure deterministic stdio MCP protocol, 7-tool catalog, `xqua_discover`, and byte-budget truncation (`xqua mcp`). |
| `crates/xqua-prove` | Coverage/property fuzzing + `ddmin` shrinker + `promote`, unified DST runner, and pinned Lean 4 / Rust formal verification (`xqua prove`). |
| `crates/xqua-remote` | Four-transport zero-trust `RemoteCas` (`file://`, `https://`, SigV4 `s3://`, `ssh://`), `xqua server` (`--exec` offload), and lock-free `ObjectStore` with `StorageIndex` LRU eviction. |
| `crates/xqua-test-support` | Test-only isolated homes, lock fixtures, and `std`-only HTTP/1.1 fixture registry. |

## Shipped Ecosystems

`xqua` ships for **Rust** (including offline `xqua lock --update --workspace`), **TypeScript/JavaScript** (`package-lock.json` v2/v3 with native `xqua lock --generate`/`--update`, `pnpm-lock.yaml` v6.0/v6.1/v9.0, text `bun.lock` (`lockfileVersion: 1`), Yarn Classic `yarn.lock` v1, and Deno `deno.lock` v4/v5 npm entries with mandatory `sha512`/`sha256` SRI, offline `tsgo`), **Python** (`uv.lock` or `pylock.toml`), and **Go** (`go.mod` / `go.sum`, `--eco rust|js|python|go|all`), plus pinned Lean 4 project verification under `xqua prove formal`. Precedence is `package-lock.json` > `pnpm-lock.yaml` > `bun.lock` > `yarn.lock` > `deno.lock`. `xqua lock` checks `pnpm-lock.yaml`, `bun.lock`, `yarn.lock`, and `deno.lock` without rewriting them. Binary `bun.lockb`, Yarn Berry (`__metadata:`), and `deno.lock` files with non-empty `jsr`/`remote` sections fail closed (`js.lockfile_unsupported`). `poetry.lock`, `Pipfile.lock`, and `pdm.lock` fail closed (`pypi.lockfile_unsupported`) unless `uv.lock` or `pylock.toml` is present. `Gopkg.lock` and `glide.lock` fail closed (`go.lockfile_unsupported`) unless `go.mod` or `go.work` is present.

## Documentation

- [Architecture](docs/architecture.md): Crate DAG, OS seam, `xqua-rs`, content IDs, lock rank order, and `xquad`.
- [Storage and Journal](docs/storage-and-journal.md): BLAKE3 CAS, record packs, run journal, write-ahead barrier, repair, and home v2 migration.
- [Build Engine](docs/build-engine.md): Manifests, `Cargo.lock`, sparse fetch, `xqua.lock`, `--via cargo`, native engine, shared store, and ceilings.
- [Workspaces and Sessions](docs/workspaces-and-sessions.md): `xqua.toml`, git bare stores, sessions, gated landing, and evidence/event logs.
- [Benchmarks](docs/benchmarks.md): Methodology, rival fairness rules, harnesses (`promote.sh`, `bench_portable.py`, `bench_oss.py`, `bench_counts.py`), and 3-OS Cloud VM runbooks.
- [Agents Guide](AGENTS.md): Hard invariants, lock ranks, and verification commands.
- [Website](website/README.md): Source of the xqua.dev static site.

## Contributing, Security, and License

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before opening a pull request.
- Report security vulnerabilities privately via [SECURITY.md](SECURITY.md) (GitHub Security Advisories for `InTacht/xqua`).
- Notable changes are recorded in [CHANGELOG.md](CHANGELOG.md).
- Every external package, its license, and the license texts are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), generated by `scripts/notices.py` (`make notices`). Release archives ship it with [LICENSE](LICENSE).
- Licensed under [Apache-2.0](LICENSE).

---

Made by InTacht Labs (<https://intacht.com>). Apache-2.0.
