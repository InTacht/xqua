# Architecture

`xqua` is organized as a 28-crate Rust workspace (edition 2024, MSRV 1.97) backing a single-binary CLI (`xqua`) that also serves as an auto-started, idle-reaped local scheduler daemon (`xqua --xqua-internal-daemon` / `xquad`). Every production subsystem separates pure domain logic from operating-system side effects behind a single injected seam (`xqua_os::Host`), uses one framed BLAKE3 content-ID scheme, and enforces a strict global file-lock rank order at runtime.

## Workspace Layout and Dependency DAG

| Crate | Kind | Safety | Role |
| --- | --- | --- | --- |
| `xqua-rs` | Library | `#![forbid(unsafe_code)]` | Portable `std`-only deterministic simulation primitives (clocks, seeds, network, scheduler, node lifecycle, buggify, assertions). Zero default external dependencies. |
| `xqua-sim` | Library | Safe Rust | Campaign runner and the built-in `qa`, `integration`, and `security` smoke suites (`xqua sim`). |
| `xqua-sim-packs` | Library | Safe Rust | Simulated S3 and gRPC service packs over `xqua-rs` with their own test campaign. A standalone library: nothing else in the workspace links it, the `xqua` binary included. |
| `xqua-os` | Library | `#![deny(unsafe_code)]` | Single OS seam (`Host { fs, clock, fp }`), ranked file locks, atomic/unsynced writes, write-ahead barrier, `spawn_probe`, and process-group supervision (`sys` is the only module allowed `unsafe`). |
| `xqua-os-sim` | Dev-only library | Safe Rust | Deterministic in-memory `SimFs`, `SimClock`, and `SimFaults` over `xqua-rs`. Never a production dependency. |
| `xqua-home` | Library | `#![forbid(unsafe_code)]` | Home path resolution (`XQUA_HOME` / `~/.xqua`), directory layout creation, forward-only migration (`HOME_VERSION = 2`), and `config.toml` parsing. |
| `xqua-cas` | Library | Safe Rust | Content-addressed store (BLAKE3 blobs, trees, record packs, roots, GC, verify), canonical hash helpers, and the append-only run journal (`<home>/journal/`). |
| `xqua-record` | Library | Safe Rust | Sealed evidence hash chain (`EvidenceLog`), durable event log (`EventLog`), engine/bridge receipts (`Receipts`), and v1-to-v2 `JournalUpgrade`. |
| `xqua-git` | Library | `#![forbid(unsafe_code)]` | Canonical repository identity, per-source bare mirrors (`<home>/git/<repo_id>.git`), and hardened `git` plumbing execution. |
| `xqua-workspace` | Library | Safe Rust | `xqua.toml` schema parsing/editing (`toml_edit`), typed `[[tasks]]` / `[[tasks.params]]`, template rendering, workspace registrations, and checkout records. |
| `xqua-session` | Library | Safe Rust | Work and review sessions, total transition table, crash recovery (`pending.json`), path leases, namespaces, merge queue, and fast-forward gated landing. |
| `xqua-build` | Library | `#![forbid(unsafe_code)]` | Action model, tool identity, framed action keys, CAS result records, process-tree scheduler, ephemeral test runner, and language-agnostic diagnostic compression (`diag`). |
| `xqua-daemon` | Library + `xquad` binary | `#![forbid(unsafe_code)]` | Cross-platform auto-started idle-reaped scheduler daemon (`xquad`) with single-user IPC, per-session fairness, live output streaming, and a warm `intel_v1` query path over `xqua-intel`. |
| `xqua-eco-rust` | Library | `#![forbid(unsafe_code)]` | Cargo workspace discovery, manifest scope, byte-identical `Cargo.lock` v3/v4 I/O, strict `xqua.lock`, and toolchain adoption/probe cache. |
| `xqua-eco-js` | Library | `#![forbid(unsafe_code)]` | `package.json` / `package-lock.json` v2/v3 / `pnpm-lock.yaml` v6.0/v6.1/v9.0 / text `bun.lock` (`lockfileVersion: 1`) / `tsconfig.json` discovery, `[[toolchain.js]]` pins, and deterministic JS/TS syntax outlines. |
| `xqua-eco-python` | Library | `#![forbid(unsafe_code)]` | `pyproject.toml` / `uv.lock` / `pylock.toml` discovery, `[[toolchain.python]]` pins, and a deterministic Python lexer. |
| `xqua-eco-go` | Library | `#![forbid(unsafe_code)]` | `go.mod` / `go.work` / `go.sum` discovery, `h1:` dirhash, `[[toolchain.go]]` pins, and a deterministic Go lexer. |
| `xqua-fetch` | Library | `#![forbid(unsafe_code)]` | Sparse crates.io index client, npm tarball fetch, PyPI wheel fetch, and Go module proxy fetch, with verified download and safe tar/ZIP extraction into CAS trees, package records, and fetch roots. |
| `xqua-bridge` | Library | Safe Rust | `--via cargo` compatibility bridge: plan/refusal checks, read-only vendor directory, per-checkout cargo build directory, GC, and receipts. |
| `xqua-engine` | Library | `#![forbid(unsafe_code)]` | Native content-keyed build, test, and fix engine (`xqua build`, `check`, `test`, `clippy`, `fix`): unit graph, keys, capacity grants, jobserver FIFO, stat caches, shared output store, doctests, diagnostic parsing, transactional auto-fixes, and binary uplift. |
| `xqua-intel` | Library | `#![forbid(unsafe_code)]` | Offline per-commit Rust, JS/TS, Python, and Go symbol index (`<home>/intel/commits/`), pure `GitTreeFs` commit indexing, in-memory worktree overlay, byte-budgeted context cones (`xqua intel context`), conservative affected-target impact analysis, and the bounded `WarmIntelEngine` hosted by `xquad`. |
| `xqua-loops` | Library | `#![forbid(unsafe_code)]` | Content-addressed loop pack store (`<home>/loops/`), canonical SHA-256 hashing (`xqua/loop-pack/v1`), byte-budget enforcement, and deterministic workspace agent projections (`xqua loops`, `xqua agents sync`). |
| `xqua-machine` | Library | `#![forbid(unsafe_code)]` | Machine configuration (`<home>/machine/machine.toml`), the operating system user of each organization, class and slot, the fair choice of the next GitHub Actions job across organizations, a client for GitHub's API with one token per organization, the download of GitHub's runner program, one build cache per organization and class, the loop that starts, checks, limits and cleans jobs through a `JobHost`, and the helper that does this as root on macOS. The helper answers only the user of the supervisor on its socket, acts only on users in its own record, and takes no path and no program from a request. `xqua machine` and `xqua connect` use it, see [Machines for GitHub Actions](machines.md). |
| `xqua-mcp` | Library | `#![forbid(unsafe_code)]` | Pure deterministic stdio MCP protocol, JSON-RPC 2.0 lifecycle, static 7-tool catalog, `xqua_discover` progressive loader, and byte-budget truncation with zero workspace dependencies (`xqua mcp`). |
| `xqua-prove` | Library | `#![forbid(unsafe_code)]` | Unified verification lanes (`xqua prove`): stable-Rust fuzzing, `ddmin` crash shrinking, CAS corpus store (`prove/corpus/`), `[scope].protected`-checked crash-to-test promotion, workspace & built-in DST orchestration, pinned Lean 4 `.olean`/certificate caching + whole-workspace axiom auditing, optional Rust formal backends (`kani`, `anneal`, `smt`), and Anneal-style proof summaries. |
| `xqua-remote` | Library | `#![forbid(unsafe_code)]` | Four-transport zero-trust `RemoteCas` (`file://`, `https://`, `s3://` with pure-Rust SigV4, `ssh://` over `--stdio`), `XQR1` record framing, `SharedUnitEnvelope`, and pure-Rust HTTP/1.1 & `--stdio` `xqua server` over lock-free `ObjectStore` with `StorageIndex` LRU eviction. |
| `xqua-cli` | `xqua` binary | Safe Rust | Top-level CLI dispatch (including `xqua task`, `xqua fix`, `xqua intel`, `xqua fmt`, `xqua remote`, `xqua server`), JSON envelope (`v: 1`), supervisor entrypoint, and self-update (`xqua upgrade`). |
| `xqua-test-support` | Test-only library | Safe Rust | Isolated target-directory homes, lock fixtures, and `std`-only HTTP/1.1 fixture registry. Zero production dependencies. |

The dependency graph is enforced by `crates/xqua-cas/tests/dag.rs` (`test_dag_no_sim_in_production`), which parses every workspace manifest against a closed production allowlist:

```text
xqua-cli
 ├── xqua-sim ── xqua-rs (zero deps)
 ├── xqua-daemon ── xqua-build, xqua-intel
 ├── xqua-session ── xqua-workspace ── xqua-git ── (xqua-cas hash only)
 ├── xqua-intel ── xqua-eco-rust, xqua-eco-js, xqua-eco-python, xqua-eco-go,
 │                 xqua-git, xqua-home, xqua-os, (xqua-cas hash only)
 ├── xqua-loops ── xqua-home, xqua-os, (xqua-cas canonical_json/is_hex64 only)
 ├── xqua-mcp (zero workspace deps)
 ├── xqua-prove ── xqua-build, xqua-cas, xqua-eco-rust, xqua-home, xqua-os, xqua-workspace
 ├── xqua-remote ── xqua-cas, xqua-os
 ├── xqua-engine ── xqua-bridge, xqua-fetch, xqua-build, xqua-cas, xqua-home, xqua-os,
 │                  xqua-eco-rust, xqua-eco-js, xqua-eco-python, xqua-eco-go
 │    └── xqua-bridge ── xqua-fetch, xqua-build, xqua-cas, xqua-home, xqua-os,
 │                       xqua-eco-rust
 └── xqua-record ── xqua-cas ── xqua-home ── xqua-os (libc / windows-sys)

xqua-fetch ── xqua-eco-rust, xqua-eco-js, xqua-eco-python, xqua-eco-go,
              xqua-cas, xqua-home, xqua-os
xqua-eco-rust, xqua-eco-js, xqua-eco-python, xqua-eco-go
              ── xqua-os, (xqua-cas hash only)

Dev-only:  xqua-os-sim -> xqua-os, xqua-rs
Standalone: xqua-sim-packs -> xqua-rs (linked by no other crate)
Test-only: xqua-test-support (zero deps)
```

Key DAG invariants:

- `xqua-rs` keeps an empty `[dependencies]` table.
- `xqua-os-sim` is strictly a `[dev-dependencies]` edge; listing it under `[dependencies]` or `[target.*.dependencies]` fails the DAG test.
- `xqua-git`, `xqua-eco-rust`, `xqua-eco-js`, `xqua-eco-python`, and `xqua-eco-go` depend on `xqua-cas` only for its pure BLAKE3 hashing and canonical JSON helpers; none of them performs CAS storage writes.
- `xqua-fetch`, `xqua-remote`, and `xqua-machine` (GitHub's API and its runner program only) are the only library crates permitted network clients (`ureq`), with no async runtime (`xqua-cli` also uses `ureq` for `xqua upgrade`). `xqua-cas`, `xqua-build`, `xqua-engine`, `xqua-daemon`, `xqua-workspace`, and `xqua-home` remain strictly network-free via trait dependency inversion (`RemoteActionStore`, `RemoteSharedStore`).
- `xqua-remote` never depends on `xqua-home`, `xqua-workspace`, or `xqua-os-sim`.
- `xqua-bridge` and `xqua-engine` never depend on `xqua-session` or `xqua-record`; `xqua-cli` resolves session context and seals evidence/events around builds.
- `xqua-engine` never depends on `toml_edit`; TOML config scanning stays in `xqua-bridge`, `xqua-eco-rust`, `xqua-eco-js`, `xqua-eco-python`, and `xqua-eco-go`.
- `xqua-prove` never depends on `xqua-os-sim`, `xqua-remote`, `ureq`, `xqua-session`, `xqua-engine`, `xqua-intel`, `xqua-record`, or `xqua-sim`; `xqua-cli` mediates `--affected` impact selection, target compilation, built-in `xqua-sim` dispatch, and `EvidenceLog` sealing.

## The Single OS Seam (`xqua-os`)

Every production crate performs filesystem, clock, lock, and fault operations through `xqua_os::Host<'a>`:

```rust
pub struct Host<'a> {
    pub fs: &'a dyn Fs,
    pub clock: &'a dyn Clock,
    pub fp: &'a dyn Failpoints,
}
```

- **Production**: `Host::real()` binds `RealFs`, `RealClock`, and `NoFailpoints`.
- **Simulation**: tests inject `SimFs`, `SimClock`, and `SimFaults` from `xqua-os-sim` to exercise crash failpoints (`Fault::Crash`), I/O errors (`Fault::Io`), and directory-entry durability ledgers deterministically.
- **I/O counters**: `xqua_os::io_stats()` tracks process-wide fsyncs (`sync_handle`, `sync_dir_path`, and `Fs` sync methods) and directory reads (`read_dir_counted`). Every fsync in production crates must go through `xqua-os`.
- **Probe spawns**: read-only tool probes (`rustc -vV`, `rustc --print=cfg`, `rustup which`, linker version checks, and `git ls-files`) go through `xqua_os::spawn_probe` (or `GIT_OPTIONAL_LOCKS=0`), keeping all process creation auditable.
- **Process supervision**: `xqua_os::ProcessTree` and `SupervisedCommand` manage process-group isolation on Unix (via a hidden supervisor re-execution of the running `xqua` or `xquad` binary connected by a death pipe) and Job Objects with kill-on-close on Windows. The supervisor starts with an empty environment and reads the tool's environment from a pipe. `/proc/self/exe` (Linux) or a device and inode check (macOS) keeps a replaced binary from becoming the supervisor.

All libraries return `xqua_os::Error { code, message, exit }` with standardized exit codes:

| Exit Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `EXIT_OK` | Success |
| `1` | `EXIT_USAGE` | CLI usage or bad user input |
| `2` | `EXIT_OPERATIONAL` | Operational failure (I/O, lock timeout, refused config/argv, failed build) |
| `3` | `EXIT_HOME` | Home refusal (unresolved, relative, temporary, network FS, version ahead) |
| `4` | `EXIT_INVARIANT` | Invariant violation (corruption, self-approval, chain break, invalid state transition, partial landing) |

## Deterministic Simulation (`xqua-rs`)

`xqua-rs` provides the deterministic foundation for `xqua sim` and `xqua-os-sim`:

- `#![forbid(unsafe_code)]` at the crate root.
- Zero external dependencies by default (`std` only); optional `tokio_shim`, `kimojio_shim`, and `dual_runtime` features are off by default.
- Zero floating-point arithmetic (`f32`/`f64`) and zero randomized hash containers (`HashMap`/`HashSet` using `RandomState`) on simulation paths. Ordered maps and sets use `BTreeMap` and `BTreeSet`.
- Probabilities and fault/buggify rates are represented as integer parts per million (`u32`, `<= 1_000_000`).
- Deterministic PRNG (`SimRng`, `SharedSimRng`), virtual clocks (`SimClock`, `SimClusterClock`), virtual filesystems (`VirtualFs`, `SimEphemeralFs`), framed virtual networking (`SimNetwork`, `RpcRouter`), and `CampaignRunner` (`qa`, `integration`, `security`, `all`).

`xqua sim` loads defaults from the nearest `xqua.config.json` walking upward from the working directory, with built-in defaults when absent:

```json
{
  "sim": {
    "suite": "all",
    "seeds": 4,
    "ticks": 16,
    "tick_ns": 1000000,
    "nodes": 2,
    "backend": "instrumented",
    "seed": null,
    "check_determinism": false
  }
}
```

## Content IDs and Canonical JSON

Every digest in `xqua` uses BLAKE3 with explicit domain separation and length-prefixed framing (`crates/xqua-cas/src/hash.rs`):

```text
hash(domain, [f0, f1, ...]) = BLAKE3(domain || 0x00 || u64_le(len(f0)) || f0 || ...)
hash_stream(domain, bytes)  = BLAKE3(domain || 0x00 || bytes)
```

Canonical JSON (`canonical_json`) encodes UTF-8 with lexicographically sorted keys, no insignificant whitespace, and explicit rejection of floating-point numbers (`json.float`).

| Domain | Width (hex) | Purpose |
| --- | --- | --- |
| `xqua/blob/v1` | 64 | Raw CAS blob content |
| `xqua/tree/v1` | 64 | Canonical CAS tree manifest |
| `xqua/record/v1` | 64 | CAS content record payload |
| `xqua/pack-header/v1` | 64 | CAS pack incarnation header frame |
| `xqua/journal/v1` | 64 | Run journal frame checksum |
| `xqua/journal-key/v1` | 64 | Run journal frame key |
| `xqua/journal-synced/v1` | 16 | Journal `.synced` sidecar integrity check |
| `xqua/journal-sealed/v1` | 16 | Journal `.sealed` sidecar integrity check |
| `xqua/evidence/v1` | 64 | Sealed `EvidenceBody` ID |
| `xqua/argv/v1` | 64 | Gate check `argv_digest` |
| `xqua/gate/v1` | 64 | Settings a gate's evidence is bound to (`gate_digest`) |
| `xqua/path/v1` | 64 | `PATH` digest in action platform keys |
| `xqua/repo/v1` | 32 | Canonical repository ID (`repo_id`) |
| `xqua/source/v1` | 16 | Repository source ID (`source_id`) |
| `xqua/checkout/v1` | 32 | Checkout record ID (`checkout_id`) |
| `xqua/tool/v1` | 64 | Executable file digest |
| `xqua/tool-version/v1` | 64 | Tool version output digest |
| `xqua/platform/v1` | 64 | Action platform key |
| `xqua/task/v1` | 64 | Action task key |
| `xqua/action/v1` | 64 | Framed action key |
| `xqua/toolchain/v1` | 64 | Adopted Rust toolchain ID |
| `xqua/pkg/v1` | 64 | Registry package record key |
| `xqua/lock/v1` | 32 | `Cargo.lock` fetch root ID |
| `xqua/toolchain-probe/v1` | 16 | Cached toolchain probe key |
| `xqua/buildcheckout/v1` | 32 | Fallback bridge checkout ID |
| `xqua/buildflags/v1` | 64 | Cargo config + `RUSTFLAGS` digest |
| `xqua/buildkey/v1` | 32 | `--via cargo` build directory key |
| `xqua/vendor/v1` | 32 | Vendored `Cargo.lock` digest (`vendor_id`) |
| `xqua/vendor-crate/v1` | 32 | Registry crate directory (`crate_id`): source, name, version, checksum, and content |
| `xqua/vendor-crates/v1` | 64 | Digest over the crates of one lock (`files_digest` of the native engine) |
| `xqua/vendor-files/v2` | 64 | Vendored directory content and mode digest |
| `xqua/enginekey/v1` | 16 | Native engine directory key |
| `xqua/rustc-meta/v1` | 16 | Unit `-C metadata` suffix |
| `xqua/rustc-extra/v1` | 16 | Unit `-C extra-filename` suffix |
| `xqua/rustc-pre/v2` | 64 | Pre-dep-info rustc compilation key |
| `xqua/rustc/v1` | 64 | Full rustc compilation key |
| `xqua/bs-pre/v2` | 64 | Pre-rerun-if build script run key |
| `xqua/bs/v1` | 64 | Full build script run key |
| `xqua/linker/v1` | 64 | Linker driver + args + `PATH` digest |
| `xqua/script-out/v1` | 64 | Build script directives + `OUT_DIR` digest |
| `xqua/engine-tree/v1` | 64 | Directory tree digest for engine inputs |
| `xqua/shared-outputs/v1` | 64 | Shared compile output digest |
| `xqua/intel-base/v1` | 32 | Per-commit base index cache key (`<home>/intel/commits/<key>.json`) |
| `xqua/intel-payload/v1` | 64 | Canonical JSON integrity hash for `BaseIndexFile` |
| `xqua/intel-file/v1` | 64 | Source file content digest in `FileIndex` |
| `xqua/intel-nontest/v1` | 64 | Span-independent non-`#[cfg(test)]` AST digest |
| `xqua/loop-pack/v1` | 64 | Canonical loop pack content digest (SHA-256) |
| `xqua/shared-envelope/v1` | 64 | Canonical shared-unit remote envelope digest (`SharedUnitEnvelope`) |
| `xqua/token-cmp/v1` | 64 | Fixed-width bearer token comparison digest (`ring::constant_time`) |
| `xqua/test-result/v2` | 64 | Content-addressed test suite/doctest `TestSuiteKey` (`TestResultRecord`) |
| `xqua/test-env/v1` | 64 | Normalized test environment digest (`env_digest`) |
| `xqua/test-quarantine/v1` | 64 | Per-workspace flake ledger identifier (`state/test-quarantine/<ws_key>.json`) |
| `xqua/lean-lib/v1` | 64 | Pinned Lean toolchain `<toolchain>/lib/lean` digest |
| `xqua/prove-corpus/v1` | 64 | Per-workspace `prove/{corpus,formal,locks}` workspace key (`ws_key`) |
| `xqua/prove-formal/v1` | 64 | Content-addressed Lean `FormalActionKey` (`FormalCertificateRecord`) |
| `xqua/prove-cov/v1` | 16 | Zero-instrumentation behavioral coverage digest for native fuzzing |
| `xqua/prove-crash/v1` | 16 | Minimized fuzz crash artifact identifier (`crash_id`) |
| `xqua/prove-sim-trace/v1` | 16 | Fallback DST stdout/stderr trace digest when `XQUA_SIM_TRACE_OUT` is absent |
| `xqua/prove-failure-sig/v1` | 16 | Normalized panic/assertion failure signature for `ddmin` crash shrinking |
| `xqua/bridge-ws/v1` | 64 | Bridge workspace key (`bridge-workspaces/<ws_key>`, GC root `bridge-ws-<ws_key>`) |

`session_id` is 16 OS-random bytes encoded as 32 lowercase hex characters.

## Global Lock Rank Order

All ranked locks are OS file locks (`std::fs::File`) acquired through `xqua_os::lock_with` or `try_lock_with`. A thread-local rank tracker in `crates/xqua-os/src/lock.rs` derives each lock's rank directly from its path and rejects any non-ascending acquisition (`lock.order`, exit `4`). Equal ranks are permitted only when both held and requested locks are `Shared`.

Contended blocking waits (`lock_with`) block in the kernel (on a duplicate file descriptor on Unix, or via `FILE_FLAG_OVERLAPPED` `LockFileEx` and an event wait on Windows) in 2 ms slices up to the monotonic `--lock-timeout` deadline (default 120 s), preventing starvation by fast-reacquiring holders.

| Rank | Lock Path Pattern | Scope / Owner |
| --- | --- | --- |
| `10` | `<home>/.migrate.lock` | Home initialization and v1-to-v2 migration |
| `15` | `registry/locks/crate/<name>-<version>.lock` | Single crate download, checksum verify, extraction, and staging cleanup |
| `16` | `build/vendor/crates.lock` | Crate directories `build/vendor/c`: held shared by a native run to its end, and exclusive to remove a damaged crate |
| `17` | `bridge-workspaces/locks/<ws_key>.lock` | Per-workspace bridge materialize and exec (`xqua remote bridge`). `xqua clean --all` try-locks one workspace at a time and drops the guard before the next |
| `18` | `prove/locks/<ws_key>.lock` | Per-workspace `xqua prove` corpus, crash index, formal index, and CAS GC root commits |
| `19` | `build/shared/turnstile.lock` | Shared output store turnstile (queues new runs during forced shared GC) |
| `20` | `state/roots.lock` | GC root registration/release (`Exclusive`), GC turnstile (`Exclusive`), and fetch publish entry gate (`Shared`) |
| `21` | `build/vendor/locks/<vendor_id>.lock` and `build/js/nm/locks/*` | Use of the crates of one `Cargo.lock` (native engine) and its vendor directory (`--via cargo`), and virtual `node_modules` materialization |
| `22` | `state/xqua-lock.lock` | `xqua.lock` read-modify-write and toolchain adoption |
| `23` | `build/shared/store.lock` and `build/js/store/locks/*` | Shared registry output store and per-package unpacked JS store |
| `24` | `registry/locks/index/<host>[...].lock` | Sparse index `config.json` and per-crate index cache |
| `25` | `state/registry.lock` | Workspace registration, checkout registry, and git repo metadata |
| `26` | `build/engine/locks/<enginekey>.lock` and `build/js/locks/*` | Native engine and JS/TS build directory (waits up to `--lock-timeout`, default `120` s, `0` fails fast, then `engine.busy`) |
| `27` | `build/cargo/locks/<buildkey>.lock` | `--via cargo` per-checkout build directory |
| `28` | `build/actions/<key>/lock` | Single action key execution and result publication (inherited by supervisor group) |
| `29` | `state/roots-publish.lock` | Parallel fetch publish gate (`Shared`) vs CAS GC drain (`Exclusive`) |
| `30` | `cas/gc.lock` | CAS mark-and-sweep garbage collection |
| `31` | `intel/locks/gc.lock` | Code-intelligence base index LRU eviction |
| `32` | `intel/locks/<2-hex>.lock` | Per-shard code-intelligence base index read/build/heal |
| `33` | `loops/locks/store.lock` | Loop pack store `index.json` updates and `loops/staging/` orphan sweep |
| `34` | `loops/locks/<2-hex>.lock` | Per-shard loop pack publish, verify, and read lock |
| `35` | `run/slots/<n>.lock` | Cross-process job concurrency slot |
| `37` | `state/test-quarantine/<ws_key>.lock` | Per-workspace test flake detection and quarantine ledger (`state/test-quarantine/<ws_key>.json`) |
| `38` | `state/shim.lock` | `xqua shim install` and `xqua shim uninstall` updates to the `state/shim.json` record |
| `40` | `registry/locks/root/<name>.lock` | Per-workspace `state/roots/fetch-<id>` read-modify-write mutex (`Exclusive`) |
| `50` | `cas/locks/<k[0..2]>/<k>` | CAS blob or tree publish/verify lock |
| `60` | `cas/packs/<pack_id>.lock` | CAS record pack append/truncate/quarantine |
| `70` | `sessions/<id>/.lock` | Single session record and `pending.json` transitions |
| `74` | `state/leases/queue-multi.lock` | Multi-repo merge queue ticket counter and `state/leases/queue-multi.json` pending enrollment repair |
| `75` | `state/leases/<repo_id>.lock` | Per-repo session registry (`state/leases/<repo_id>.json`): path-lease claim, release, reap, and cleanup release-all, merge-queue lane writes, and landing intents. At most one rank-75 lock is held at a time |
| `80` | `evidence/log.lock` | Evidence chain coordination and migration/repair |
| `90` | `events/log.lock` | Journal segment append, tail truncation, and migration/repair |

Additional rules:

- **Worker rank floor**: Engine worker threads set `xqua_os::rank_floor(28)`, ensuring a worker can never take any coordinator or store lock below rank `28`.
- **Machine locks**: `machine/config.lock`, `machine/supervisor.lock`, and the lock of the helper in its own state folder have no rank. No ranked lock is taken while `config.lock` is held, and the other two are held by the services for as long as they run.
- **Canonical lock chains**:
  - CAS GC: `(20x, 29x, 30x, 50, 60)`
  - Package fetch: `(15, 24)` released, then `(15, 20s -> 29s -> drop 20s)` -> `(15, 29s, 50, 60)` -> `(15, 29s, 40x)`
  - Home migration: `(10, 80, 90)`
  - Native engine run: `(19s)` -> `(20)` released -> `(21s, 23s)` -> release `19` -> `(26x)` -> per unit `(28, 35)` then `(28, 50, 60)` -> optional test coordinator `(37)` -> release `26, 23, 21` -> seal `(80, 90)`
  - `xqua prove` corpus/formal root commit: `(18x, 50, 60)` -> `(18x, 20x)` -> release `18x` -> seal `(80, 90)`
  - Bridge workspace materialize and exec: `(17x -> 50 -> 60)` for CAS blob and tree writes, then `(17x -> 20x)` for `Cas::retain_trees` under GC root `bridge-ws-<ws_key>`. Spawned target processes start with an empty rank stack and do not inherit the rank-17 fd. `xqua clean --all` drops each rank-17 guard before `cas.release` and before the next workspace.
  - Session lease claim and release: `(70x, 75x)` for one repo, release both, then `(90)` for the `session.lease.*` event. `cleanup` release-all takes `(75x)` alone per repo in ascending `repo_id`, only when the registry exists and holds an entry of that session. Gate, land, and recover read the registry lock-free, so rank `75` is never held across `xqua-git`.
  - Session merge queue: single-repo `queue enter` takes `(70x, 80s)` for the origin evidence read, drops both, then takes `(75x)`, releases `75`, then `(90)`. Multi-repo `queue enter` takes `(70x, 80s)`, drops both, then `(74x)` [repairing any pending `queue-multi.json`], loops ascending `repo_id` with `(74x, 75x)`, clears pending, drops `74`, then `(90)`. Pending repair under `(74x)` reads `session.toml` and `pending.json` lock-free (never takes `70` under `74`). Each `queue step` registry write is a short `(75x)` section. A land writes its intent under `(75x)` per repo in ascending `repo_id` after its `prologue`, then drops `75` before `update_ref`. No ranked lock is held across `xqua-git`, a gate run, or an event append; `queue.rs` debug-asserts `xqua_os::held_ranks()` is empty before each.
  - Journal commit (`Journal::commit`) and readers: take no ranked lock.
- **Unranked try-only locks**:
  - Shared-store unit claim locks (`build/shared/claims/<pre>.lock`): unranked, `try_lock` only, inherited by the unit's supervisor process group.
  - Queue drive lock (`sessions/<id>/queue.lock`): unranked, `try_lock` only. It is the only lock held across a queue rebase or gate run, and a busy drive is `queue.busy`.
  - Daemon locks (`run/xquad.instance.lock` and `run/xquad.lock`): unranked, `try_lock` only, always taken in `(instance, liveness)` order by `xquad`. Probes take only `run/xquad.lock` shared with a single `try_lock`.
  - Bridge daemon locks (`run/bridge.instance.lock` and `run/bridge.lock`): unranked, `try_lock` only, taken in `(instance, liveness)` order by `xqua server --bridge`. A second daemon exits while the instance lock is held. Bootstrap reads `<home>/run/bridge.state.json` (`0600`) when that lock is already live.

## Scheduler Daemon (`xquad`)

`xquad` is a cross-platform, auto-started, idle-reaped local-IPC frontend to the action scheduler (`crates/xqua-daemon`). In interactive runs (`[daemon].enabled = true` by default), `xqua run` and cacheable, non-secret `xqua task run` automatically launch `xqua --xqua-internal-daemon` via `xqua_os::spawn_detached` if no daemon is already running and exit cleanly after `[daemon].idle_timeout_secs` (default `900s`, `0` disables idle exit). Auto-start is skipped automatically when `CI` / `GITHUB_ACTIONS` is set (unless `XQUA_DAEMON=1`), when `XQUA_NO_DAEMON=1` / `XQUA_DAEMON=0` is set, or under `[daemon] enabled = false`.

- **Single-user transport and liveness**: On Unix, listens on `<home>/run/xquad.sock` (`0600` inside `0700` `run/`, bounded to `103` bytes on macOS/BSD and `107` on Linux) and verifies peer UID via `SO_PEERCRED` / `getpeereid`. A client must present the secret that the daemon writes to `run/xquad.secret` (`0600`) at each start, in the `access` field of `hello`; without it the daemon answers `daemon.peer_mismatch` and the client runs its work locally. No sandbox policy grants the file. A policy that would cover the home, or a second hard link of a secret file, closes the home before the sandboxed process starts (`xqua_os::protect_home`, marker `run/sandbox-readable`): the secret is emptied and deleted, the daemon stops, and none starts there. A daemon also declines a workspace that contains its home. On Windows, listens on deterministic Named Pipe `\\.\pipe\xqua-d-<hash16>` created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, explicit `TokenUser` Owner + `TokenUser`-only DACL, overlapped full-duplex I/O, client `GetSecurityInfo` Owner SID verification, and detached spawning isolated via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`\\.\NUL` only). Liveness uses an exclusive OS file lock on `<home>/run/xquad.lock` (never a PID file); probes try `run/xquad.lock` shared, while concurrent daemons race on `run/xquad.instance.lock`.
- **Wire protocol & version adoption**: Length-prefixed (`u32_be`, 8 MiB cap) UTF-8 JSON frames. Handshake exchanges `hello {v: 1, client_version, proto: 1}` and `welcome {v: 1, daemon_id, daemon_version, transport, idle_timeout_secs, proto_min, proto_max}`. If a mismatched-version daemon is idle, `ensure_auto` sends `shutdown {if_idle: true}` (or status-checked `shutdown` for pre-`v0.5.0` daemons) and spawns the current binary; busy mismatched daemons fall back locally.
- **Requests, fairness & fallback**: Requests are `submit_action`, `cancel_action`, `subscribe_events {since}`, `status`, `shutdown {if_idle}`, and `intel_query`. Responses are `queued`, `attached`, `stdout`, `stderr`, `result`, `event`, `status`, `intel_result`, and `error {code, message, exit}`. `welcome.capabilities` includes `intel_v1`. Live `stdout`/`stderr` chunks use `data_hex`. Actions queue FIFO per session and run round-robin across active sessions, capping any session at `max(1, max_jobs / active_sessions)` while a peer waits. Secret-bearing tasks never touch `xquad` IPC, `RUN_CANCELLED` propagates cleanly on wave fail-fast, and connection failures fall back locally. If `xquad` dies mid-action, Unix death pipes and Windows kill-on-close Job Objects terminate action trees and release rank-28 locks.
- **Warm code intelligence**: `xquad` keeps a bounded in-memory commit graph and a stat-validated worktree snapshot (`WarmIntelEngine` in `xqua-intel`). Interactive `xqua intel` and `check|clippy|lint|test|fix|prove --affected` auto-start `xquad` outside CI and fall back in-process when the daemon is disabled or unavailable. `xqua mcp`, `xqua doctor`, `xqua store`, and plain `xqua test -- <filter>` never spawn `xquad`; MCP reuses a compatible running daemon (`ConnectOnly`) and otherwise stays in-process with pure JSON-RPC stdout. `xqua daemon status` reports `active_intel` plus `intel` counters (`warm_repos`, `warm_commits`, `warm_bytes`, hit and miss counts) and does not write when `run/xquad.lock` is absent. Idle reap waits until `active_intel` and background intel pre-warm are both zero.

## Remote CAS and Self-Hostable `xqua server`

`xqua-remote` provides a four-transport remote content-addressed cache (`file://`, `https://` / loopback or explicit `http://`, `s3://` with pure-Rust AWS SigV4 via `ring::hmac` + `sha2`, and `ssh://` piping framed binary payloads to `xqua server --stdio`) alongside a zero-external-database HTTP/1.1 server (`xqua server`).

- **Zero-trust content verification & honest trust boundary**: Every blob (`xqua/blob/v1`), tree manifest (`xqua/tree/v1` + `validate_tree_manifest`), action record (`xqua/record/v1` + `XQR1` framing + `record.key` + `ReadPatch` check), and shared unit envelope (`xqua/shared-envelope/v1` + file-only `OUT_DIR` tree digest) is BLAKE3-verified on both server `PUT` and client `GET` before any byte is stored locally or executed against. Remote hits pass through the same `SandboxMode`, `ReadPatchMode`, `rekey`, and poison checks as local hits.
  - `ceiling: remote action records and shared envelopes are BLAKE3 integrity-checked but not producer-signed, revisit: Wave 3c/Wave 4 attested remote records`.
  - `ceiling: the CI seed producer trust root is code on main, including every workspace and dependency build script, proc-macro, and test that runs earlier in the same job (they can poison the seed step through $GITHUB_ENV), plus the runner image and the released xqua binary. Pull requests and forks never hold the write token, revisit: attested remote records`.
  - `ceiling: xqua run/task with remote CAS active runs via in-process Scheduler rather than forwarding remote bearer/AWS secrets into xquad, revisit: if xquad gains per-request credential isolation`.
- **CI job layout**: `.github/workflows/ci.yml` splits Linux x86_64 into parallel jobs. `ubuntu-24.04 (full gate)` runs the dogfood check, formatting, clippy, feature checks, the workspace and `xqua-os` tests, the `xqua-cli` binary unit tests, simulation smoke, and the notices check. `cli part 1` to `cli part 3` run the `xqua-cli` integration suites, and part 3 also the `test-hooks` suites. `script tests` runs `scripts/test_*.py`, also for documentation-only changes. `ubuntu-24.04 (cli integration)` runs nothing itself: it is the required check that fails unless the parts and the script tests passed. A new file in `crates/xqua-cli/tests/` must be added to one part; `scripts/test_ci_suites.py` fails otherwise. The portable matrix covers Linux arm64, macOS, and Windows. `.github/workflows/restart.yml` restarts a CI or release run, at most five times, when its only failures are jobs for which GitHub found no runner. Home caches are saved only on a `push` to `refs/heads/main`; pull requests only restore. There, the remote CAS seed and the Linux x86_64 cache save wait only for the full gate, not for the parts or the script tests, so they also happen when one of those fails. The full gate and the parts share one cache key and only the full gate saves it. On Linux x86_64, a pull request that changes `Cargo.lock` starts from the newest older `main` cache and rebuilds registry crates on every push until `main` saves the new key. The portable jobs key their caches on the installed `xqua` version and `Cargo.lock` with no fallback, because no unit from another version or lock can be reused; such a run starts cold.
- **CI seeding**: The Linux full-gate job runs `xqua remote test --json` and `xqua remote push --all --json` only on a `push` to `refs/heads/main`, and only when the repository variable `XQUA_SEED_URL` is non-empty. It uploads what that job built and does not wait for the CLI integration job. The write token is that step's `XQUA_REMOTE_TOKEN` and is not a workflow or job env. `XQUA_SEED_URL` stays unset until a receipt shows the step finishing in under 10 minutes. `push --all` costs one remote round trip per record and one `put_shared` upload per shared unit. The server evicts by LRU, and a reader misses when a record's blobs were partially evicted. `xqua remote push --json` adds `test_records_pushed` (portable test records actually uploaded, a subset of `records_pushed`). Evidence proof adds `tests:replayed_remote=N` only when `N > 0`. Agents hold a read token strictly weaker than the write token. `xqua server --read-token-env R --write-token-env W` refuses `R == W` with `server.duplicate_tokens`. Consumer home `config.toml`:

  ```toml
  [remote]
  url = "https://<seed-host>"
  mode = "read"
  token_env = "XQUA_SEED_READ_TOKEN"
  [test]
  sandbox = "auto"
  network = false
  env_isolation = "strict"
  ```
- **Which remote counts**: `XQUA_REMOTE_URL`, then `[remote]` in `xqua.toml`, then `[remote]` in the home `config.toml`. The one in `xqua.toml` counts only with a `[[grants]]` entry of the user ([Approval for remote caches](workspaces-and-sessions.md#approval-for-remote-caches)). The decision is made once per command in `crates/xqua-cli/src/remote.rs`, before any token variable of the repository is read, and a native task receives it from its parent.
- **RBAC, bind safety & LRU eviction**: Non-loopback `xqua server --listen` binds without `--write-token-env` and without `--read-only` refuse startup (`server.insecure_bind`). Bearer tokens are compared via constant-time BLAKE3 + `ring::constant_time::verify_slices_are_equal`, separating read-only pull tokens from read-write push tokens. Storage uses a lock-free sharded `ObjectStore` (`v1/{blobs,trees,records,shared,tmp}`) with `StorageIndex` referencer-first LRU eviction (`shared -> records -> trees -> blobs`) that skips objects pinned by `inflight_reads`.
- **Lazy startup & 2-fsync warm no-op preservation**: Remote clients connect lazily on cache miss or push; warm local no-op builds issue zero network requests and preserve the 2-fsync budget.
- **Opt-in remote execution (`exec-v1`, `xqua server --exec` / `xqua remote exec`)**: Executes offloaded commands over HTTP/HTTPS (`file://`, `s3://`, `ssh://`, and `--stdio` fail closed) inside isolated `v1/exec-tmp/<pid>-<nonce>` workspaces using `xqua_os::ProcessTree` with `network = false`, Landlock (`--exec-sandbox require` default, requiring ABI >= 4), and `seccomp-trace-v1` `ReadPatch`, separating `read_token < write_token < exec_token` (`--exec` on non-loopback or alongside read/write tokens requires `--exec-token-env`), capping workspace/stream/concurrency/timeout budgets, and BLAKE3-verifying stdout, stderr, and declared `--out` files before local writes (`ceiling: exec-v1 responses are transport-authenticated and CAS-hash-verified but not producer-signed, revisit: Wave 3c/Wave 4 attested remote records`).
- **Local WSL bridge (`bridge-v1`, `xqua server --bridge` / `xqua remote bridge`)**: Single-user `AF_VSOCK` (Linux) or `AF_HYPERV` (Windows) daemon bound to the target `Home`, its native `Cas`, and `<home>/bridge-workspaces/<ws_key>/`. Framing matches `--stdio`: one UTF-8 JSON header line (`<= 65_536` bytes, no floats) plus `payload_len` raw bytes. `hello` checks a 256-bit nonce with `xqua/token-cmp/v1` before any CAS or filesystem op. The client hashes the source tree locally (`xqua/blob/v1`, `xqua/tree/v1`, workspace id `xqua/bridge-ws/v1`), sends only missing blobs, and `materialize` updates `<ws_key>/work/` with copy/reflink writes (never hardlinks into `cas/blobs`). `exec` streams stdout and stderr live. `xqua server --bridge-stdio` is the same protocol over a pipe when vsock is unavailable. Manual `--bridge` prints `{"v":1,"port":P,"pid":N,"transport":"vsock"}` and never prints the nonce. `--bridge --bootstrap` prints the unified readiness line including `daemon_version` and `nonce`, then exits. Workspace key: `hex(hash("xqua/bridge-ws/v1", [host_os, distro_or_empty, canonical_source_root]))`. GC root: `state/roots/bridge-ws-<ws_key>`.

## Shipped Ecosystems

Rust, TypeScript/JavaScript, Python, and Go ship on the same OS seam, BLAKE3 CAS, run journal, bare git mirrors, gated sessions, action scheduler, MCP protocol (`xqua-mcp`), and loop pack store (`xqua-loops`). JS lockfiles are `package-lock.json` v2/v3, `pnpm-lock.yaml` v6.0/v6.1/v9.0, and text `bun.lock` (`lockfileVersion: 1`); `package-lock.json` wins, then `pnpm-lock.yaml`, then `bun.lock`. Binary `bun.lockb`, `yarn.lock`, and `deno.lock` fail closed (`js.lockfile_unsupported`) unless a supported JS lockfile is present.
