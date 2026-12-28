# Benchmarks and Measurement Runbooks

`xqua` pairs deterministic CI performance budgets (exact `fsync` counts, directory reads, and job-slot bounds) with reproducible wall-clock, disk, and agent-context benchmarks against stock `cargo` and `cargo + sccache` across Linux (`x86_64`, `aarch64`), macOS Apple Silicon (`arm64`), and Windows (`x86_64`). Per [website/README.md](../website/README.md), no performance numbers or tool comparisons appear on `xqua.dev` without archived, reproducible artifacts collected under the rules below.

## Methodology and Honesty Rules

### Method Fixed Before Numbers

Benchmark scenarios, rival flags, quiet-host gates, disk probes, and pass/fail bars are committed in `scripts/bench/` before collecting measurements. Every result file is opened with `O_EXCL` (`"x"`, never overwritten) and records the complete provenance envelope needed to audit or reproduce any claim:

- **`xqua` identity and repository state**: `xqua version`, absolute binary path (`target/release/xqua` or `target\release\xqua.exe`), binary `sha256`, `is_release_path`, `has_test_hooks` (`b"XQUA_TEST_"` prefix scan across the release binary), git `commit`, `dirty` boolean, `diff_sha256`, and archived `corpus_commit`.
- **Rival versions and execution posture**: `rustc -vV`, `cargo -V`, `clippy-driver -V`, `sccache --version` (when enabled), `toolchain.channel`, `daemon_mode` (`off` vs `auto`), `incremental_mode` (`off` vs `auto`), `profile` (`promote` vs `cloud-diagnostic`), `--sandbox` mode, `--read-patch` mode, offline vendor directory configuration, and `CARGO_INCREMENTAL` setting.
- **Host hardware, OS, DMI, and filesystem**: `os`, `arch`, `uname`, `cpu_model`, logical core count (`nproc`), total memory (`mem_bytes`), filesystem type (`fs_type`, such as `ext2`/`ext3` for ext4, `xfs`, `apfs`, or `NTFS`), DMI product string (`dmi_product_name`), virtualization flags (`wsl`, `container`, `virt_kind`, `bare_metal_linux`), `sandbox_backend`, `quiet_source`, and Windows Defender / `atlmfc` diagnostics on Windows.
- **Storage latency envelope (`fsync_probe`)**: a 50-sample 4 KiB write plus `os.fsync` probe taken before and after the suite in `promote.sh`, `bench_portable.py`, and `bench_oss.py` (`fsync_probe.before` and `fsync_probe.after`, recording `n`, `median_us`, `p90_us`, and `max_us`), plus a 5-sample 4 KiB write plus `os.fsync` per-pair probe (`disk_gate_us = 5000`) before and after cold and multi-worktree pairs (`S0`, `S1`, `cold-check`, `cold-check-emptycas`).
- **Concurrency, sample counts, median, spread, and `v0.12.0` receipt timings**: matched `jobs` (`-j`), `worktrees` (`W`), requested `runs` / `reps`, `min_quiet` / `min_quiet_reps`, `total_pairs`, `quiet_pairs`, interleaved execution order (`first`: `xqua` on odd pairs, `cargo` on even pairs), `xqua_median_ms`, `cargo_median_ms`, `xqua_p90_ms`, `cargo_p90_ms`, `ratio_xqua_over_cargo`, `speedup_x`, structured `spread` (`count`, `min_ms`, `max_ms`, `iqr_ms`, `first_sample_ms` in execution order, `first_over_median_ratio`), and auto-extracted `v0.12.0` `receipt_timings` (`coordinator_ms`, `crates_check_ms`, `crates_write_ms`, `crates_wait_ms`, `vendor_verify_ms`, `io_fsyncs`, `io_flushes`, `io_flush_ms`, `io_dirs_read`, `unit_setup_ms_sum`, `unit_finish_ms_sum`, `unit_publish_ms_sum`, and up to 3 slowest `top_units`).

### `measurement_valid` vs `targets_met`

`scripts/bench/promote_report.py` separates whether a benchmark run was a clean, uncontaminated bare-metal measurement from whether `xqua` beat its target bar:

- **`measurement_valid`** (`bool`, paired with sorted deduplicated `measurement_invalid_reasons`): fail-closed bare-metal Linux validity predicate. It is `true` only when every condition below holds:
  - **Unvirtualized Linux host**: `host.os == "Linux"`, `host.wsl == false`, `host.container == false`, and `host.virt_kind == "none"`. AWS Nitro `.metal` bare-metal instances classify as `virt_kind == "none"` (`bare_metal_linux == true`) when `/sys/class/dmi/id/product_name` ends with `.metal` or contains `.metal-` (case-insensitive), `/proc/cpuinfo` lacks the `hypervisor` flag, and `systemd-detect-virt --vm` reports `none`. Virtualized EC2 instances, KVM, QEMU, GCE, VMware, VirtualBox, Xen, Hyper-V, Bochs, containers, WSL, macOS, and Windows record a non-empty `measurement_invalid_reasons` entry (`host_virtualized`, `host_container`, `host_wsl`, or `host_not_linux`).
  - **Clean checkout and full run**: `dirty == false` (no uncommitted modifications or untracked files inside the repository) and `smoke == false`.
  - **Production release binary**: `xqua.is_release_path == true` (built through `target/release`) and `xqua.has_test_hooks == false` (zero `XQUA_TEST_*` byte strings in the binary).
  - **Sample and disk-gate conclusiveness**: `min_quiet >= 8`, the `S0` anchor is included, every measured scenario reaches `quiet_pairs >= min_quiet` (`conclusive == true`), disk-gated scenarios (`S0`, `S1`) reach at least `min_quiet` quiet pairs with `fsync_before_us < 5000` (`disk_gated.conclusive == true`), and `S5` (when requested) has all six conclusive inputs (`S0..S4b`).
  - **Zero semantic failures**: every pair in every measured scenario passes its invariant check (`semantic_checks.failed == 0`). `bench_oss.py` applies the same bare-metal top-level `measurement_valid` and `measurement_invalid_reasons` contract (`host.bare_metal_linux`, `dirty == false`, `smoke == false`, `dry_run == false`, `profile == "promote"`, `xqua.has_test_hooks == false`, `has_failures == false`, and `all_cases_conclusive == true` across all non-skipped projects).
- **`targets_met`** (`bool`): `true` when `S0` meets its cold single-checkout bar (`xqua <= 1.15 x cargo`, `verdict == "PASS"`) and zero measured scenarios have `verdict == "FAIL"`.
- **`publishable`** (`bool`, paired with `publishable_reasons`): equals `measurement_valid && targets_met`, preserving strict fail-closed compatibility for release promotion gates.
- **Honest reporting of valid losses (`--allow-target-loss`)**: when `S0` exceeds `1.15 x cargo` on a clean run (`measurement_valid == true` and `semantic_checks.failed == 0`), `S0` still records `verdict: "FAIL"` and `targets_met: false`. Passing `--allow-target-loss` to `promote.sh`, `promote_report.py`, or `bench_portable.py` exits `0` instead of `1` (and when combined with `--require-publishable`, gates exit `4` on `measurement_valid` rather than `targets_met`) so a valid target miss is archived and reported without hiding the loss. Any semantic check failure (`semantic_checks.failed > 0`) always invalidates `measurement_valid` and always exits `1`.
- **Cloud VM comparisons**: virtualized Linux, macOS `arm64`, and Windows `x64` Cloud VM runs intentionally set `publishable: false` and `measurement_valid: false` (`host_virtualized` / `host_not_linux`). They are used for cross-OS engineering regression tracking and side-by-side comparison via `scripts/bench/compare_os.py`, never as bare-metal promotion claims.

### Machine-Independent Count Benchmarks

Agent-context and code-intelligence count benchmarks (`scripts/bench/bench_counts.py`) measure deterministic quantities that do not vary with CPU clock speed, thermal state, or disk latency:

- UTF-8 byte lengths (`utf8_bytes`), line counts, and deterministic offline token counts (`bpe_approx_tokens`, plus optional `tiktoken` counts when installed) across compiler/test/lockfile failure outputs.
- Standing agent context overhead (`xqua mcp` `tools/list` 7-tool catalog bytes/tokens plus `.agents/rules/xqua.md`) and per-session break-even failure counts.
- Byte-budgeted symbol lookup cones (`xqua intel symbols --json` and `xqua intel context --budget-bytes N --json`) reported transparently against both `Full Files + git grep` (`grep_plus_full_files_tokens`, `saved_vs_grep_plus_full_files_tokens`, `ratio_intel_over_grep_plus_full_files`) and `Full Files only` (`full_files_only_tokens`, `git_grep_only_tokens`, `saved_vs_full_files_only_tokens`, `ratio_intel_over_full_files_only`).
- Conservative affected-target pruning ratios (`selected_targets / total_targets` from `xqua intel impact --json`).

Count benchmarks normalize dynamic OS thread IDs in Rust 1.89+ test panic headers (`thread '<name>' (<TID>) panicked`), Windows `exit code:` vs `exit status:`, and relative path separators (`src/`, `tests/`, `crates/`) before hashing or diffing. They are valid from any clean checkout once `bench_counts.py --verify-match <OTHER_JSON>` confirms byte-identical deterministic count fields across two distinct machines (`0` on exact match, `1` on any mismatch).

### Where `xqua` May Tie or Lose

`xqua` optimizes multi-worktree sharing, hermetic verification, tamper-evident receipts, and bounded agent context. Under the eight conditions below, `xqua` is expected to tie or trail stock `cargo` or `cargo + sccache`:

| # | Condition | Why `xqua` May Tie or Trail | Mitigation or Scope |
| --- | --- | --- | --- |
| 1 | **First cold build (`cold_virgin`)** | A virgin home hashes fetched crate trees into BLAKE3 CAS, materializes immutable shared-store records, traces build scripts (`ReadPatch`), and seals journal/evidence frames on top of `rustc` execution. | `S0` enforces an honest overhead ceiling (`xqua <= 1.15 x cargo`) rather than claiming a cold single-build speedup; subsequent worktrees hit `build/shared/` (`S1`). |
| 2 | **Single large-crate edit without `-C incremental`** | By default (`--incremental off`), content-keyed compilation disables `rustc` `-C incremental` so unit artifacts stay deterministic and shareable across checkouts. Editing a monolithic crate recompiles that crate whole, whereas `cargo` dev builds reuse intra-crate query caches. | Split large crates along workspace boundaries, or benchmark opt-in `--incremental auto` (with a warm incremental seed edit) where local single-checkout edit latency matters most. |
| 3 | **2-fsync warm no-op floor on high-latency disks** | Every warm no-op dev build performs `2` whole-process `fsync` calls (`test_noop_fsync_budget`) to seal write-ahead journal and evidence durability; `cargo` checks `mtime` fingerprints without fsyncing an audit log. | On local NVMe (`fsync < 500 us`) the 2-fsync cost is ~1 ms; on network block volumes with 5..15 ms `fsync`, those 2 fsyncs set a hard latency floor. |
| 4 | **Non-shared test binary builds across checkouts** | Library and proc-macro units share across worktrees via `<home>/build/shared/`, whereas leaf test harness binaries link per checkout. | `xqua test --affected` (`S2`) prunes unaffected test targets before linking, and 4-pillar `TestResultRecord` caching (`S6`) skips re-running verified unchanged suites. |
| 5 | **`--via cargo` fallback repositories** | Workspaces using unsupported Cargo features (`[patch]`, `[replace]`, git dependencies, custom target runners) execute stock `cargo` inside `<home>/build/cargo/dirs/<buildkey>`, adding bridge validation and receipt overhead without native unit sharing. | Use native `xqua` manifests where possible; `--via cargo` exists for compatibility and offline vendor confinement, not build speedup. |
| 6 | **Plain terminal output vs structured `--json` / MCP** | Human-oriented terminal output (`xqua` without `--json`) prints context notes and readable spans that can equal or exceed `cargo --message-format=short` in raw bytes. | Agents should consume `xqua mcp` or `--json` (diagnostic cascade compression + budgeted `failure_context`); `bench_counts.py` reports all four output modes openly. |
| 7 | **Single-checkout disk footprint** | Storing immutable CAS blobs/trees/packs (`<home>/cas/`), shared units (`<home>/build/shared/`), and uplifted `target/` outputs takes more disk space for `W = 1` checkout than one `cargo` `target/` directory. | Disk savings emerge at `W >= 2` concurrent worktrees or sessions (`S1`), and `xqua clean` / `[gc].budget_bytes` bound total store retention. |
| 8 | **Post-upgrade or flag-shift key transitions** | Unit keys frame the `xqua` engine domain, exact toolchain hashes, flags, and sandbox posture. Upgrading `xqua` across a key-schema boundary or switching `--sandbox require` triggers a clean cold rebuild instead of partial reuse. | Pin `xqua` and `xqua.lock` per repository (`InTacht/xqua` GitHub Action or release tag) so team and CI runs share identical unit keys. |

## Rival Fairness Specification (`cargo` and `cargo + sccache`)

Every paired benchmark enforces symmetric inputs, concurrency, offline isolation, and disk/token accounting across rivals:

- **Offline vendor parity and `CI` environment sanitization**: setup runs `xqua fetch` once (the sole network operation), then invokes `xqua check --via cargo` once to materialize the `Cargo.lock`-keyed directory vendor tree at `$XQUA_HOME/build/vendor/dirs/<vendor_id>`. Stock `cargo` and `cargo + sccache` run with `--locked --offline --config 'source.crates-io.replace-with="xqua-vendor"' --config 'source.xqua-vendor.directory="<vendor_dir>"'` and an isolated `CARGO_HOME`. Every harness strips `bench_common.SANITIZE_ENV_VARS` (`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTC`, `RUSTDOC`, `CARGO_TARGET_DIR`, `CARGO_BUILD_JOBS`, `RUSTFLAGS`, `CARGO_HOME`, `CI`, `GITHUB_ACTIONS`, `BUILDKITE`, `GITLAB_CI`, `CIRCLECI`, `JENKINS_URL`, `TF_BUILD`) so ambient CI variables never silently alter `xquad` auto-start or `--incremental auto` behavior. Zero network traffic occurs during timed runs.
- **Matched `-j` and interleaved quiet pairs**: every tool receives the exact same `-j <JOBS>` flag (`min(nproc, 4)` by default in `promote.sh`, `bench_portable.py`, and `bench_oss.py`; `-j 4` on `bench.sh` cold runs). Before each pair, the runner waits for the OS quiet gate (on Linux `vmstat 1 2` requiring CPU `idle >= 85%` and block writes `bo < 2000`; on macOS `iostat` / load-average idle check; on Windows PerfOS processor idle counter) and sleeps `1.2s` after source edits so filesystem `mtime` compile-window guards settle identically for both tools. Odd pairs run `xqua` first and even pairs run `cargo` first.
- **Process-isolated baseline (`--daemon off`) vs warm daemon (`--daemon auto`)**: all benchmark harnesses default to `--daemon off` (writing `[daemon] enabled = false` in ephemeral `$XQUA_HOME/config.toml` in `bench_portable.py`/`bench_oss.py` so child daemon tests never inherit `XQUA_NO_DAEMON=1`, or isolating single-shot runs in `bench.sh`/`promote.sh`) so `xqua` runs as a standalone process matching stock `cargo`. Passing `--daemon auto` enables `xquad` to measure steady-state file-watcher hash caching (`inotify`, `FSEvents`, `ReadDirectoryChangesW`) and warm scheduler IPC, records `"daemon_mode": "auto"` in result metadata, and runs `xqua daemon stop` on exit.
- **Non-incremental default (`--incremental off`) vs steady-state `--incremental auto`**: `promote.sh`, `bench_portable.py`, and `bench_oss.py` default to `--incremental off` (hermetic cross-checkout shareable unit mode) and record `"incremental_mode"` in output JSON. When `--incremental auto` is selected, harnesses pass `--incremental auto` only to native `xqua` engine commands (never to `check --via cargo` vendor setup or `cargo`/`sccache`) and execute one untimed warm seed edit (`wire.rs` in `S4a`; target source file before rep 1 of `edit_top`, `edit_top_immediate`, `edit_top_settled`, and `edit_base` in `bench_oss.py`, followed by a `1.2s` settle) so timed repetitions measure steady-state incremental cache reuse rather than first-run cache creation.
- **`cold_virgin` vs `cold_warm_vendor` separation**: `bench_oss.py` measures `cold_virgin` (a brand-new `$XQUA_HOME` paying first-time vendor/CAS population) separately from `cold_warm_vendor` (`target/` and `build/shared/` deleted while post-fetch vendor/CAS packages remain populated, matching a developer workstation with a warm `CARGO_HOME` cache). `bench.sh` likewise distinguishes `cold-check` (warm post-fetch CAS) from `cold-check-emptycas` (CAS reset to the exact post-fetch snapshot before every pair).
- **`cargo + sccache` configuration (`bench_oss.py`)**: `sccache` runs with `RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0` (required by `sccache` so `rustc` emits cacheable non-incremental units), an isolated `SCCACHE_DIR` on the same filesystem, and `SCCACHE_CACHE_SIZE=20G`. The `sccache` local server is pre-warmed (`sccache --start-server`) before timed repetitions, wiped cleanly before cold cases, and retained across warm/multi-checkout cases. Disk totals for `sccache` always sum `SCCACHE_DIR + target/` directories alongside `$XQUA_HOME/build + target/` for `xqua` and `target/` for plain `cargo`.
- **Diagnostic and standing-context fairness (`bench_counts.py`)**: failure benchmarks record bytes, lines, and tokens for four outputs on every failure case: (1) `xqua --json` structured diagnostics / `failure_context`, (2) `xqua` plain terminal output, (3) `cargo` default terminal output (`CARGO_TERM_COLOR=never`), and (4) `cargo --message-format=short` (`CARGO_TERM_COLOR=never`). Agent-context reports charge `xqua`'s standing session overhead (`xqua mcp` `tools/list` 7-tool catalog + `.agents/rules/xqua.md`) up front and compute the exact break-even failure count per session.

## Benchmark Harnesses and CLI Reference

### Deterministic CI Budget Gates (`xqua test`)

CI enforces deterministic, wall-clock-free performance invariants on every pull request (run directly via `xqua` against `~/.xqua`, with `RUSTC_WRAPPER` and `RUSTC` unset):

```sh
# 1. Job scheduler CPU and memory slot bounds (cross-platform)
env -u RUSTC_WRAPPER -u RUSTC xqua test -p xqua-build --test budget

# 2. 2-fsync warm no-op budget, O(1) shared-store ledger walk, check/build alternation,
#    and static audit that zero fsyncs bypass xqua-os (Linux x86_64 + 1.97.1 toolchain)
env -u RUSTC_WRAPPER -u RUSTC xqua test -p xqua-cli --test perf_budget

# 3. Steady-state -j 4 concurrency saturation, grant release under errors/SIGINT,
#    and report.py diagnostic disk-gate rules (Linux x86_64 + 1.97.1 toolchain)
env -u RUSTC_WRAPPER -u RUSTC xqua test -p xqua-cli --test capacity_bench

# 4. Opt-in test-hooks worker-panic grant-release verification (--read-patch off avoids
#    outer seccomp tracing interfering with hook fixtures)
env -u RUSTC_WRAPPER -u RUSTC xqua test -p xqua-cli --features test-hooks --read-patch off --test capacity_bench
```

### `scripts/bench/bench.sh` and `scripts/bench/report.py`

Linux paired engine harness comparing warm no-op, second-checkout, tiny-workspace, and cold `check` workloads against offline `cargo`. Requires `XQUA_HOME` under `$HOME/.cache/xqua-*` or `$HOME/.xqua-e2e/*` and `XQUA_BIN` pointing to a `target/release/xqua` binary.

```sh
XQUA_HOME="$HOME/.cache/xqua-bench-run1" \
XQUA_BIN=./target/release/xqua \
  scripts/bench/bench.sh \
    [--runs N] \
    [--workload CSV] \
    [--corpus-rev REV] \
    [--toolchain CHANNEL] \
    [--daemon off|auto] \
    [--archive-dir DIR] \
    [--setup-only]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--runs N` | `10` | Quiet pairs per workload (integer `>= 10`). Cold workloads attempt up to `2 * N` pairs to gather `N` quiet disk-gated pairs. |
| `--workload CSV` | all 8 workloads | Comma-separated subset of `noop-tiny` (`<= cargo + 40 ms`), `noop-tiny-check` (`<= cargo + 40 ms`), `noop-check` (`<= 1.25x`), `noop-build` (`<= 1.25x`), `copy2-check` (`<= 1.25x`), `copy2-build` (`<= 1.25x`), `cold-check` (`<= 1.15x`, `-j 4`), `cold-check-emptycas` (`reported`, `-j 4`). |
| `--corpus-rev REV` | `HEAD` | Git revision archived into the corpus, copy2, and plain-cargo workspaces. |
| `--toolchain CHANNEL` | `1.97.1-<host_triple>` | Override `RUSTUP_TOOLCHAIN` (auto-detects host triple from `rustc -vV`, falling back to `x86_64-unknown-linux-gnu`). |
| `--daemon off\|auto` | `off` | `off` disables `xquad` for process-isolated baselines; `auto` enables `xquad` and stops it on exit, recording `daemon_mode` in the output JSON. |
| `--archive-dir DIR` | unset | Copy `bench-<UTC>.json`, `pairs.ndjson`, and logs into `DIR` (outside both the repo and `$XQUA_HOME`) before cleanup. |
| `--setup-only` | off | Extract workspaces, run `xqua fetch`, materialize the offline vendor directory, warm fixtures, and exit `0`. |

Writes `$XQUA_HOME/results/bench-<UTC>.json` (`O_EXCL`, schema `v: 1`) via `scripts/bench/report.py <pairs.ndjson> <workloads_csv>`. Exit codes: `0` all `PASS`/`REPORTED`, `1` any `FAIL`, `2` usage/setup error, `3` any `INCONCLUSIVE` (`< 8` quiet pairs).

### `scripts/bench/promote.sh` and `scripts/bench/promote_report.py`

End-to-end promotion benchmark suite (`S0..S5`) producing schema `v: 2` artifacts with semantic checks, disk-footprint ratios, unit-execution audits, and the fail-closed publishability predicate. `XQUA_HOME` must reside under `$HOME/.cache/xqua-*` or `$HOME/.xqua-e2e/*` (never `/tmp` or `~/.xqua`).

```sh
XQUA_HOME="$HOME/.cache/xqua-promote-run1" \
XQUA_BIN=./target/release/xqua \
  scripts/bench/promote.sh \
    [--runs N] \
    [--scenarios S0,S1,S2,S3,S4a,S4b,S5] \
    [--corpus-rev REV] \
    [--worktrees W] \
    [--jobs J] \
    [--min-quiet Q] \
    [--ci-rate-usd-per-min R] \
    [--toolchain CHANNEL] \
    [--daemon off|auto] \
    [--incremental off|auto] \
    [--profile promote|cloud-diagnostic] \
    [--archive-dir DIR] \
    [--setup-only] \
    [--smoke] \
    [--require-publishable] \
    [--allow-target-loss]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--runs N` | `10` (`5` in `cloud-diagnostic`, `2` in `--smoke`) | Target pairs per measured scenario (minimum `8`, or `1` with `cloud-diagnostic` / `--smoke`). Disk-gated `S0` and `S1` attempt up to `2 * N` pairs. |
| `--scenarios CSV` | `S0,S1,S2,S3,S4a,S4b,S5` | Comma-separated subset of `S0` (cold single-checkout `check`, bar `<= 1.15x`), `S1` (`W`-worktree shared-store reuse + fair disk ratio), `S2` (leaf edit `test --affected` vs `cargo test --workspace`), `S3` (warm `check -> build -> clippy` alternation, `<= 2` fsyncs/step), `S4a` (leaf edit in `wire.rs`, `1..=2` executed units), `S4b` (`build.rs` comment edit early-cutoff, `2..=3` executed units + Cargo JSON unit audit), `S5` (derived 100-PR CI minutes and USD proxy). |
| `--corpus-rev REV` | `HEAD` | Git commit archived into all scenario checkouts. |
| `--worktrees W` | `3` (`2` in `--smoke`) | Total worktrees in `2..=8` for `S1` (`wt1` warmed once; `wt2..wtW` timed and summed with `build/shared` for disk comparison). |
| `--jobs J` | `min(nproc, 4)` | Concurrency `-j` in `1..=nproc` passed identically to `xqua` and `cargo`. |
| `--min-quiet Q` | `8` (`1` in `cloud-diagnostic` / `--smoke`) | Minimum quiet pairs required for `conclusive: true` (`Q <= --runs`; publishability requires `Q >= 8`). |
| `--ci-rate-usd-per-min R` | `0.008` | Reference Linux CI runner USD/minute rate in `(0, 10.0]` used by `S5`. |
| `--toolchain CHANNEL` | `1.97.1-<host_triple>` | Override `RUSTUP_TOOLCHAIN` (auto-detected via `rustc -vV`). |
| `--daemon off\|auto` | `off` | `off` disables `xquad`; `auto` enables `xquad` and stops it on exit. |
| `--incremental off\|auto` | `off` | `off` disables `rustc` incremental caching; `auto` passes `--incremental auto` to native `xqua` engine commands (never `--via cargo`) and records `incremental_mode` in `meta.json` and v2 output JSON. |
| `--profile promote\|cloud-diagnostic` | `promote` | `promote` enforces 90 s quiet waits and bare-metal publishability rules; `cloud-diagnostic` caps quiet waits at 15 s (`runs=5`, `min_quiet=1`, `measurement_valid: false`). |
| `--archive-dir DIR` | unset | Copy `promote-*.json`, `pairs.ndjson`, logs, and a best-effort partial `promote-*.json` on early exit into `DIR` (outside both the repo and `$XQUA_HOME`). |
| `--setup-only` | off | Materialize corpus fixtures, fetch locked crates, create `vendor-dir`, warm `S1..S4`, and exit `0`. |
| `--smoke` | off | Fast validation run (`runs=2`, `min_quiet=1`, `worktrees=2`; marks `smoke: true` and `measurement_valid: false`). |
| `--require-publishable` | off | Exit `4` when `publishable == false` (or when `measurement_valid == false` if `--allow-target-loss` is also set). |
| `--allow-target-loss` | off | Exit `0` when `S0` exceeds `1.15 x cargo` provided `measurement_valid == true` and zero semantic checks failed (`verdict: "FAIL"` and `targets_met: false` remain recorded). |

`promote.sh` aggregates results through `scripts/bench/promote_report.py`:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/promote_report.py \
  --pairs <pairs.ndjson> \
  --meta <meta.json> \
  --scenarios <S0,S1,S2,S3,S4a,S4b,S5> \
  --out <promote-stamp.json> \
  [--min-quiet 8] \
  [--ci-rate-usd-per-min 0.008] \
  [--require-publishable] \
  [--allow-target-loss]
```

Exit codes for `promote.sh` and `promote_report.py`: `0` ok, `1` scenario/semantic `FAIL`, `2` usage/lock/setup/schema error, `3` `INCONCLUSIVE`, `4` publishability gate unmet.

### `scripts/bench/bench_portable.py` and `scripts/bench/compare_os.py`

Pure-stdlib Python 3 cross-platform runner and multi-OS report generator supporting Ubuntu Linux (`x86_64`, `aarch64`), macOS Apple Silicon (`arm64`), and Windows (`x86_64` MSVC). Intel macOS (`Darwin` + `x86_64`) fails closed with exit `2` (`conformance.platform_unsupported`). `XQUA_HOME` must be under `$HOME/.cache/xqua-*` or `$HOME/.xqua-e2e/*` on Unix (`%USERPROFILE%\.cache\xqua-*` or `%USERPROFILE%\.xqua-e2e\*` on Windows).

```sh
XQUA_HOME="$HOME/.cache/xqua-portable-run1" \
XQUA_BIN=./target/release/xqua \
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_portable.py \
    [--suite promote|bench] \
    [--scenarios S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9] \
    [--workloads CSV] \
    [--runs N] \
    [--min-quiet Q] \
    [--worktrees W] \
    [--jobs J] \
    [--corpus-rev REV] \
    [--toolchain CHANNEL] \
    [--work-dir PATH] \
    [--daemon off|auto] \
    [--incremental off|auto] \
    [--archive-dir PATH] \
    [--profile promote|cloud-diagnostic] \
    [--fail-fast] \
    [--ci-rate-usd-per-min R] \
    [--setup-only] \
    [--smoke] \
    [--dry-run] \
    [--require-publishable] \
    [--allow-target-loss]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--suite promote\|bench` | `promote` | Run either the promotion scenarios (`S0..S5` plus optional `S6,S7,S9`) or the 8 micro/corpus `bench` workloads. |
| `--scenarios CSV` | `S0,S1,S2,S3,S4a,S4b,S5` | Scenarios for `--suite promote`. In addition to `S0..S5`, supports `S6` (warm hermetic `TestResultRecord` replay vs `cargo test --workspace`), `S7` (full uncached `xqua test --workspace --no-test-cache` vs `cargo test --workspace`), and `S9` (cost-of-safety matrix across `--sandbox off\|auto\|require` and `--read-patch off\|auto`, skipping `require` on Windows). Extra scenarios appear under `extra_scenarios`. |
| `--workloads CSV` | all 8 `bench.sh` workloads | Workload list when `--suite bench` is selected. |
| `--runs N` | `10` (`5` in `cloud-diagnostic`, `2` in `--smoke`) | Target quiet pairs per scenario or workload. |
| `--min-quiet Q` | `8` (`1` in `cloud-diagnostic` / `--smoke`) | Minimum quiet pairs for conclusiveness. |
| `--worktrees W` | `3` (`2` in `--smoke`) | Worktree count (`2..=8`) for `S1`. |
| `--jobs J` | `min(cpu_count, 4)` | Concurrency `-j` passed to `xqua` and `cargo`. |
| `--corpus-rev REV` | `HEAD` | Git revision archived for the benchmark corpus. |
| `--toolchain CHANNEL` | `1.97.1-<host_triple>` | Toolchain channel override (resolved via `rustc -vV` when omitted). |
| `--work-dir PATH` | `<XQUA_HOME>-<suite>-ws` | Sibling directory strictly outside `XQUA_HOME` for extracted checkouts (avoids `target_dir.unsafe_root`). |
| `--daemon off\|auto` | `off` | `off` writes `[daemon] enabled = false` in `$XQUA_HOME/config.toml`; `auto` enables `xquad` and stops it on exit. |
| `--incremental off\|auto` | `off` | `off` disables incremental caching; `auto` passes `--incremental auto` to native `xqua` commands (never `--via cargo`), records `incremental_mode`, and runs 1 untimed warm seed edit + `1.2s` settle on `wire.rs` in `S4a`. |
| `--archive-dir PATH` | unset | External directory (outside repo and `XQUA_HOME`) receiving `promote-*.json`, `pairs.ndjson`, per-scenario checkpoints, and logs. |
| `--profile promote\|cloud-diagnostic` | `promote` | `promote` enforces strict bare-metal waits (`90s`); `cloud-diagnostic` uses `15s` quiet waits (`runs=5`, `min_quiet=1`, `measurement_valid: false`). |
| `--fail-fast` | off | Abort immediately on the first scenario failure instead of isolating the failed scenario and continuing. |
| `--ci-rate-usd-per-min R` | `0.008` | Runner cost rate for `S5`. |
| `--setup-only` | off | Materialize and warm fixtures without running timed pairs. |
| `--smoke` | off | Fast smoke configuration (`runs=2`, `min_quiet=1`, `worktrees=2`). |
| `--dry-run` | off | Validate CLI flags, platform checks, host metadata, and output schema plan without executing builds. |
| `--require-publishable` | off | Enforce publishability (`exit 4` on failure, or `measurement_valid` when `--allow-target-loss` is set). |
| `--allow-target-loss` | off | Exit `0` on valid `S0` ratio losses when semantic checks pass. |

Combine JSON v2 artifacts from multiple operating systems, or sign off Day-1 vs Day-2 bare-metal reproducibility on `promote-*.json` and `oss-bench-*.json` runs, with `scripts/bench/compare_os.py`:

```sh
# Side-by-side multi-OS comparison
PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/compare_os.py \
  --inputs ubuntu=/path/to/promote-ubuntu.json macos=/path/to/promote-macos.json windows=/path/to/promote-windows.json \
  --out-md /path/to/compare-3os.md \
  [--out-json /path/to/compare-3os.json]

# Day-1 vs Day-2 reproducibility sign-off (promote v2 JSON or oss-bench JSON)
PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/compare_os.py \
  --verify-repro /path/to/day1.json /path/to/day2.json \
  [--max-delta-pct 5.0] \
  [--max-warm-delta-ms 15] \
  [--allow-host-mismatch] \
  --out-md /path/to/repro.md \
  [--out-json /path/to/repro.json]
```

`--verify-repro` checks provenance equality (`commit`, `xqua.sha256`, `toolchain.channel` when present, and `host.dmi_product_name` unless `--allow-host-mismatch` is passed), verifies both runs are valid (`measurement_valid` for `promote-*.json`, or `not has_failures` and `all_cases_conclusive` for `oss-bench-*.json`), and asserts every shared scenario or `(project, case)` ratio (`ratio_xqua_over_cargo` / `ratio_over_cargo`) differs by at most `--max-delta-pct` (default `5.0%`), or by at most `--max-warm-delta-ms` (default `15` ms) when both `xqua` medians are `<= 300` ms. Exits `0` on pass, `1` on provenance/validity/drift failure, and `2` on usage or file error.

### `scripts/bench/bench_oss.py`

External open-source Rust workspace benchmark runner comparing `xqua` (and optional `xqua-plain` with `--read-patch off`) against stock `cargo` and `cargo + sccache` across cold builds (`cold_virgin` and `cold_warm_vendor`), warm `noop`, `edit_top`, `edit_top_immediate` (zero-sleep `racy -> cold_slot` check), `edit_top_settled` (`1.2s` settle), `edit_base`, `undo_edit`, `second_checkout` (including total disk footprint), `test_cold` (`--no-fail-fast`), `test_replay`, and an untimed `--json --why-rerun` causal post-pass.

```sh
XQUA_BIN=./target/release/xqua \
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_oss.py \
    [--projects hexyl,ripgrep,mdbook] \
    [--flow-rev REV] \
    [--local-dir PATH --name NAME] \
    [--tools cargo,sccache,xqua] \
    [--cases CSV] \
    [--reps N] \
    [--min-quiet-reps Q] \
    [--jobs J] \
    [--min-free-gb GB] \
    [--daemon off|auto] \
    [--incremental off|auto] \
    [--toolchain CHANNEL] \
    [--profile promote|cloud-diagnostic] \
    [--fail-fast] \
    [--no-tests] \
    --out-dir DIR \
    [--smoke] \
    [--dry-run]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--projects CSV` | `hexyl,ripgrep,mdbook` | Comma-separated preset projects: `hexyl` (`sharkdp/hexyl` `v0.17.0`), `ripgrep` (`BurntSushi/ripgrep` `14.1.1`), `mdbook` (`rust-lang/mdBook` `v0.5.4`), and `flow` (`InTacht/flow`, optional `--flow-rev REV`). |
| `--local-dir PATH` / `--name NAME` | unset | Benchmark an arbitrary local Rust workspace directory under label `NAME`. |
| `--tools CSV` | `cargo,sccache,xqua` | Subset of `cargo`, `sccache`, `xqua`, and `xqua-plain` (`xqua` with `--read-patch off`). |
| `--cases CSV` | all 9 build + 2 test cases | Optional subset of `cold_virgin,cold_warm_vendor,noop,edit_top,edit_top_immediate,edit_top_settled,edit_base,undo_edit,second_checkout,test_cold,test_replay` (overrides `--no-tests` and auto-initializes vendor/baseline state even when cold cases are omitted). |
| `--reps N` | `5` (`1` in `--smoke`) | Timed repetitions per case. |
| `--min-quiet-reps Q` | `max(1, (4 * reps + 4) // 5)` (`1` in `--smoke` / `cloud-diagnostic`) | Minimum quiet samples required for `conclusive: true` (`4` when `reps=5`). Retries up to `reps + 2` attempts when a sample is noisy and computes `median_ms` / `p90_ms` over quiet samples (`judged_on: "quiet"`), recording `ungated_median_ms`, `quiet_flags`, and `spread`. |
| `--jobs J` | `min(cpu_count, 4)` | Matched `-j` concurrency across all selected tools. |
| `--min-free-gb GB` | `15` (`60` for `flow`) | Minimum free disk space check before running each project. `flow` automatically requires `60` GB free and records `"skipped_reason": "insufficient_free_disk"` when free disk is lower. |
| `--daemon off\|auto` | `off` | `off` disables `xquad` in `$XQUA_HOME/config.toml`; `auto` permits `xquad` and stops it on cleanup. |
| `--incremental off\|auto` | `off` | `off` disables incremental caching; `auto` passes `--incremental auto` to `xqua` commands (not `cargo`/`sccache`), records `incremental_mode`, and runs 1 untimed warm seed edit before rep 1 of `edit_top`, `edit_top_immediate`, `edit_top_settled`, and `edit_base`. |
| `--toolchain CHANNEL` | `1.97.1-<host_triple>` | Rustup toolchain channel pinned into cloned workspaces lacking one. |
| `--profile promote\|cloud-diagnostic` | `promote` | `promote` enforces 90 s quiet waits and bare-metal `measurement_valid`; `cloud-diagnostic` uses 15 s quiet waits (`measurement_valid: false`). |
| `--fail-fast` | off | Abort immediately on the first project/case/tool error instead of checkpointing partial JSON and continuing. |
| `--no-tests` | off | Skip `test_cold` and `test_replay` cases (overridden when `--cases` is explicitly passed). |
| `--out-dir DIR` | required (unless `--dry-run`) | Directory outside the repository for `O_EXCL` JSON, Markdown, and per-case `<out_dir>/checkpoints/oss-<project>-<case>.json` checkpoints; temporary `work/<project>` trees are deleted after each project completes. |
| `--smoke` | off | 1-repetition validation pass. |
| `--dry-run` | off | Preview project matrix, disk budget checks, and output schema without cloning or building. |

### `scripts/bench/bench_counts.py`

Deterministic, machine-independent count runner covering planted compiler/test/lockfile failures (`failures`), standing MCP context tax, and codebase symbol/impact lookups (`lookup`).

```sh
XQUA_BIN=./target/release/xqua \
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_counts.py \
    [--mode all|failures|lookup] \
    [--repo PATH] \
    [--budget-bytes N] \
    [--out-json PATH] \
    [--out-md PATH] \
    [--verify-match OTHER_JSON] \
    [--price-table-json PATH] \
    [--toolchain CHANNEL] \
    [--dry-run]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--mode all\|failures\|lookup` | `all` | Run both suites, only the 10 planted failure scenarios (`failures`), or only repository symbol/context/impact queries (`lookup`). |
| `--repo PATH` | current repo root | Target repository for `lookup` queries (`xqua intel symbols`, `context`, and `impact`). |
| `--budget-bytes N` | `4096` | Byte cap (`1024..=65536`) passed to `xqua intel context --budget-bytes N --json`. |
| `--out-json PATH` | optional | Write immutable `O_EXCL` JSON count artifact to `PATH`. |
| `--out-md PATH` | optional | Write immutable `O_EXCL` Markdown summary table to `PATH`. |
| `--verify-match OTHER_JSON` | unset | Compare deterministic count fields (after `<TID>` panic-thread, `exit status:`, and `/` separator normalization) against an artifact from another host; exits `0` on exact match and `1` on mismatch. |
| `--price-table-json PATH` | built-in dated table | Optional JSON override for model USD per 1M input-token cost projections. |
| `--toolchain CHANNEL` | `1.97.1-<host_triple>` | Rustup toolchain channel pinned into the synthetic 3-crate `failures` workspace. |
| `--dry-run` | off | Materialize and validate all 10 failure fixtures, standing-context sizing, token/cost math, and report schema without requiring `xqua` on `PATH`. |

## Harness v2.1 Evaluation Guarantees

All benchmark runners share `scripts/bench/bench_common.py` so bare-metal and cross-OS runs capture complete provenance, step timings, and crash-safe checkpoints:

- **Decoupled scenario and per-case checkpoints**: `bench_portable.py` isolates every scenario independently (`S0`, `S1`, `S2`, `S3`, `S4a`, `S4b`, `S6`, `S7`, `S9`), writing separate `checkpoints/scenario-S4a.json` and `checkpoints/scenario-S4b.json` files so an `S4a` failure neither skips `S4b` nor misattributes `S4b` errors. `bench_oss.py` writes atomic `<out_dir>/checkpoints/oss-<project>-<case>.json` checkpoints right after each case finishes, and `promote.sh` flushes a best-effort partial `promote-*.json` from `pairs.ndjson` in its exit trap if interrupted early.
- **Full timed-pair failure attribution (`baseline_failed` vs `xqua_failed`)**: every warmup and `timed_pair` failure across `S0..S9` and `bench_oss.py` preserves `actor` (`xqua_failed` or `baseline_failed`), `phase` (`warmup` or `timed_pair`), `command`, `exit_code`, `excerpt`, `log_file`, and `xqua_observed` (when `xqua` succeeded and `cargo` failed).
- **Bare-metal provenance, `CI` stripping, and hook prefix scan**: `bench_portable.py`, `promote.sh`, and `bench_oss.py` record `git_repo_state` (`commit`, `dirty`, `diff_sha256`), full `host` DMI/`.metal` metadata (`dmi_product_name`, `virt_kind`, `bare_metal_linux`), 50-sample pre/post `fsync_probe`, and `measurement_valid` / `measurement_invalid_reasons`. All runners strip `bench_common.SANITIZE_ENV_VARS` (including `CI`, `GITHUB_ACTIONS`, `BUILDKITE`, `GITLAB_CI`, `CIRCLECI`, `JENKINS_URL`, `TF_BUILD`) and reject any release binary containing the `b"XQUA_TEST_"` prefix (`bench_common.has_test_hooks`).
- **Auto-extracted `v0.12.0` receipt timings and sample `spread`**: `bench_common.extract_receipt_timings` extracts `noop_ms`, `coordinator_ms`, `crates_check_ms`, `crates_write_ms`, `crates_wait_ms`, `vendor_verify_ms`, `io_fsyncs`, `io_flushes` (`io.flushes`), `io_flush_ms` (`io.flush_ms`), `io_dirs_read`, `unit_setup_ms_sum`, `unit_finish_ms_sum`, `unit_publish_ms_sum`, and the 3 slowest `top_units` into pair records and `bench_oss.py` causal telemetry. Every measured summary in `promote_report.py`, `bench_portable.py` (`S6`, `S7`, `S9`), and `bench_oss.py` also records `spread` (`count`, `min_ms`, `max_ms`, `iqr_ms`, `first_sample_ms` before sorting, and `first_over_median_ratio`).
- **Quiet-gated OSS medians, `--cases` subsets, and `--incremental off|auto`**: `bench_oss.py` gates medians on quiet samples (`--min-quiet-reps`, retrying up to `reps + 2` attempts when noisy), supports targeted `--cases <CSV>` slices without requiring cold setup cases in the slice, and shares `--incremental off|auto` (with untimed warm seed edits) with `bench_portable.py` and `promote.sh`.
- **External `--archive-dir`, non-leaking `--daemon off`, degraded partial `S5`, and profiles**: `--archive-dir <PATH>` preserves all JSON, NDJSON, checkpoints, and logs outside `$XQUA_HOME`; `--daemon off` writes `[daemon] enabled = false` in `$XQUA_HOME/config.toml` so child daemon tests in `S6`/`S7` never inherit `XQUA_NO_DAEMON=1`; partial `S0..S4b` runs emit `S5` `verdict: "PARTIAL"`; and `--profile cloud-diagnostic` bounds VM quiet waits (`15s`) while forcing `measurement_valid: false`.
- **Day-1 vs Day-2 reproducibility (`--verify-repro`) and cross-host count normalization**: `compare_os.py --verify-repro` signs off multi-day stability across both `promote-*.json` and `oss-bench-*.json`, and `bench_counts.py` normalizes Rust 1.89+ `<TID>` panic thread IDs and OS path/exit strings while reporting both `Full Files + git grep` and `Full Files only` lookup baselines.

## Three-OS Cloud VM Execution Runbooks

Follow four rules on every benchmark host so artifacts stay valid and comparable:

1. **Keep the repository clean (`dirty == false`)**: verify `git status --porcelain` is empty before starting. Place `$XQUA_HOME`, `--out-dir`, log files, and result archives outside the repository checkout.
2. **Never create `__pycache__`**: invoke Python exclusively with `PYTHONDONTWRITEBYTECODE=1 python3 -B -I`.
3. **Build a hook-free release `xqua` from `HEAD`**: build `target/release/xqua` (`xqua build --release -p xqua-cli`, or `make bootstrap` once on a fresh host with no prior `xqua` binary) and verify zero `XQUA_TEST_*` hook byte strings in the binary before launching benchmarks.
4. **Run long suites timeout-safely and archive before cleanup**: run multi-scenario suites under `nohup` (or a detached PowerShell transcript/process on Windows), copy every `O_EXCL` JSON/Markdown artifact to an external archive directory first, and then remove `$XQUA_HOME`.

### 1. Ubuntu Linux (`x86_64` or `aarch64`, Bare Metal `.metal` or Cloud VM)

```sh
# Pre-flight host and toolchain checks
uname -a
nproc && free -h && df -Th "$HOME"
systemd-detect-virt --vm || true
cat /sys/class/dmi/id/product_name 2>/dev/null || true
# On Ubuntu 24.04 if running user-namespace sandbox tests:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

rustup toolchain install 1.97.1 --profile minimal --component clippy --component rustfmt
sccache --version
test -z "$(git status --porcelain)"

# Build release xqua via xqua (run `make bootstrap` first only if no `xqua` is on PATH)
unset XQUA_HOME RUSTC_WRAPPER RUSTC
xqua build --release -p xqua-cli

# Verify zero XQUA_TEST_* hook byte strings in the release binary
PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c '
data = open("target/release/xqua", "rb").read()
assert b"XQUA_TEST_" not in data, "release binary contains XQUA_TEST_ hooks"
print("ok: zero XQUA_TEST_ hooks")
'

# Prepare archive and ephemeral benchmark homes outside the repository
ARCHIVE="$HOME/bench-archive/ubuntu-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$ARCHIVE" "$HOME/.cache"

# Suite A: Promotion benchmark (use promote.sh on Linux, or bench_portable.py to include S6,S7,S9)
PROMOTE_HOME="$(mktemp -d "$HOME/.cache/xqua-promote-XXXXXX")"
nohup env XQUA_HOME="$PROMOTE_HOME" XQUA_BIN="$PWD/target/release/xqua" \
  scripts/bench/promote.sh --runs 10 --min-quiet 8 --allow-target-loss \
  >"$ARCHIVE/promote.log" 2>&1 </dev/null &
wait $!
cp "$PROMOTE_HOME"/results/promote-*.json "$ARCHIVE/"
chmod -R u+w "$PROMOTE_HOME" "${PROMOTE_HOME}-promote-ws" 2>/dev/null || true && rm -rf "$PROMOTE_HOME" "${PROMOTE_HOME}-promote-ws"

# Suite B: External OSS benchmark against cargo and cargo + sccache
nohup env XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_oss.py \
    --projects hexyl,ripgrep,mdbook \
    --tools cargo,sccache,xqua \
    --reps 5 \
    --out-dir "$ARCHIVE/oss" \
  >"$ARCHIVE/oss.log" 2>&1 </dev/null &
wait $!

# Suite C: Deterministic machine-independent counts
XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_counts.py \
    --mode all \
    --out-json "$ARCHIVE/counts-ubuntu.json" \
    --out-md "$ARCHIVE/counts-ubuntu.md"

test -z "$(git status --porcelain)"
```

#### AWS Bare-Metal Linux (`.metal`) Execution Notes

When collecting publishable bare-metal Linux artifacts on AWS Nitro `.metal` instances (such as `c7i.metal-24xl` or `m7gd.metal`):

1. **Format a single NUMA Node-0 local NVMe (`ext4 -o noatime`) and bind-mount `$HOME/.cache`**: root EBS volumes exhibit multi-millisecond `fsync` spikes that trip `disk_gate_us = 5000`, whereas striping across dual-socket NVMe drives adds cross-NUMA variance. Format one Node-0 local NVMe instance-store device (avoiding the root EBS NVMe device) and bind-mount `/mnt/nvme/cache` onto `"$HOME/.cache"` so every `$HOME/.cache/xqua-*` home, sibling `<XQUA_HOME>-*-ws` workspace, and `SCCACHE_DIR` runs on sub-millisecond local NVMe without symlinks:

   ```sh
   lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,MODEL
   # Replace /dev/nvme1n1 below with the unmounted Node-0 instance-store NVMe device
   sudo mkfs.ext4 -F /dev/nvme1n1
   sudo mkdir -p /mnt/nvme
   sudo mount -o noatime /dev/nvme1n1 /mnt/nvme
   sudo chown "$(id -u):$(id -g)" /mnt/nvme
   mkdir -p /mnt/nvme/cache /mnt/nvme/archive "$HOME/.cache"
   sudo mount --bind /mnt/nvme/cache "$HOME/.cache"
   ```

2. **Pre-warm EBS toolchain binaries into RAM**: `~/.rustup`, `~/.cargo/bin`, `sccache`, and `./target/release/xqua` live on the root EBS volume. Fault their pages into the Linux page cache once after boot so cold EBS reads on `rustc` / `librustc_driver.so` never contaminate `S0` or `cold_virgin`:

   ```sh
   TC_SYSROOT="$(rustup run 1.97.1 rustc --print sysroot)"
   cat "$PWD/target/release/xqua" "$(command -v sccache)" \
     "$TC_SYSROOT"/bin/* "$TC_SYSROOT"/lib/*.so >/dev/null 2>&1 || true
   ```

3. **Run single-pass `bench_portable.py` across `S0..S9`**: execute all core and `v0.11.0+` scenarios (`S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9`) in one pass with `--archive-dir` on `/mnt/nvme/archive`:

   ```sh
   DAY1="/mnt/nvme/archive/day1"
   mkdir -p "$DAY1/promote-archive"
   P_HOME="$(mktemp -d "$HOME/.cache/xqua-metal-p1-XXXXXX")"
   nohup env -u CI -u GITHUB_ACTIONS XQUA_HOME="$P_HOME" XQUA_BIN="$PWD/target/release/xqua" \
     PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/bench_portable.py \
       --suite promote \
       --scenarios S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9 \
       --runs 10 --min-quiet 8 \
       --archive-dir "$DAY1/promote-archive" \
       --allow-target-loss \
     >"$DAY1/portable-s0-s9.log" 2>&1 </dev/null &
   wait $!
   chmod -R u+w "$P_HOME" "${P_HOME}-promote-ws" 2>/dev/null || true
   rm -rf "$P_HOME" "${P_HOME}-promote-ws"
   ```

4. **Run targeted Day-1 diagnostic variants (`--cases`, `--incremental auto`, `--daemon auto`, `--jobs 16`)**: after the default baseline (`--daemon off`, `--incremental off`, `-j 4`) finishes, collect isolated ablation runs into separate archive subdirectories:

   ```sh
   # Targeted OSS edit cases under steady-state --incremental auto (with warm seed edit)
   XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
     python3 -B -I scripts/bench/bench_oss.py \
       --projects hexyl,ripgrep,mdbook,flow \
       --tools cargo,sccache,xqua \
       --cases edit_top_settled,edit_base \
       --incremental auto \
       --reps 5 \
       --out-dir "$DAY1/oss-incremental"

   # Warm xquad file-watcher daemon variant (--daemon auto) and 16-core scaling (--jobs 16)
   for tag_flags in "daemon-auto:--daemon auto" "j16:--jobs 16"; do
     tag="${tag_flags%%:*}"
     flags="${tag_flags#*:}"
     V_HOME="$(mktemp -d "$HOME/.cache/xqua-metal-${tag}-XXXXXX")"
     # shellcheck disable=SC2086
     XQUA_HOME="$V_HOME" XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
       python3 -B -I scripts/bench/bench_portable.py \
         --suite promote --scenarios S0,S1,S2,S3,S4a,S4b,S5 \
         --runs 10 --min-quiet 8 $flags \
         --archive-dir "$DAY1/promote-${tag}" \
         --allow-target-loss
     chmod -R u+w "$V_HOME" "${V_HOME}-promote-ws" 2>/dev/null || true
     rm -rf "$V_HOME" "${V_HOME}-promote-ws"
   done
   ```

5. **Sign off Day-1 vs Day-2 reproducibility (`--verify-repro`)**: repeat the baseline `bench_portable.py` and `bench_oss.py` runs on Day 2 (`$DAY2`) and verify <= 5.0% ratio drift (<= 15 ms on warm medians <= 300 ms) across both suites:

   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/compare_os.py \
     --verify-repro "$DAY1"/promote-archive/promote-*.json "$DAY2"/promote-archive/promote-*.json \
     --max-delta-pct 5.0 \
     --max-warm-delta-ms 15 \
     --out-md "$DAY2/repro-promote.md" \
     --out-json "$DAY2/repro-promote.json"

   PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/compare_os.py \
     --verify-repro "$DAY1"/oss/oss-bench-*.json "$DAY2"/oss/oss-bench-*.json \
     --max-delta-pct 5.0 \
     --max-warm-delta-ms 15 \
     --out-md "$DAY2/repro-oss.md" \
     --out-json "$DAY2/repro-oss.json"
   ```

### 2. macOS Apple Silicon (`arm64` / `aarch64-apple-darwin`)

Standard macOS Cloud VMs typically provide ~30 GiB of free APFS disk space. Keep free disk healthy by: (a) archiving and deleting each ephemeral `$XQUA_HOME` immediately after `bench_portable.py` before starting `bench_oss.py`, and (b) letting `bench_oss.py`'s disk budget guard (`--min-free-gb 15`, automatic `60` GB requirement for `flow`) skip `flow` cleanly (`"skipped_reason": "insufficient_free_disk"`) whenever free disk is below 60 GB. Intel macOS (`x86_64`) is unsupported and refused (`conformance.platform_unsupported`).

```sh
# Pre-flight Apple Silicon and APFS disk checks
test "$(uname -m)" = "arm64"
sysctl -n machdep.cpu.brand_string hw.ncpu hw.memsize
df -g "$HOME"

rustup toolchain install 1.97.1 --profile minimal --component clippy --component rustfmt
sccache --version
test -z "$(git status --porcelain)"

# Build release xqua and confirm zero XQUA_TEST_* hooks
unset XQUA_HOME RUSTC_WRAPPER RUSTC
xqua build --release -p xqua-cli
PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c '
data = open("target/release/xqua", "rb").read()
assert b"XQUA_TEST_" not in data, "release binary contains XQUA_TEST_ hooks"
print("ok: zero XQUA_TEST_ hooks")
'

ARCHIVE="$HOME/bench-archive/macos-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$ARCHIVE" "$HOME/.cache"

# Suite A: Cross-OS portable promotion + extra scenarios (clean home immediately afterward for 30 GiB budget)
PORTABLE_HOME="$(mktemp -d "$HOME/.cache/xqua-portable-XXXXXX")"
nohup env XQUA_HOME="$PORTABLE_HOME" XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_portable.py \
    --suite promote \
    --scenarios S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9 \
    --runs 10 \
    --min-quiet 8 \
    --allow-target-loss \
  >"$ARCHIVE/portable.log" 2>&1 </dev/null &
wait $!
cp "$PORTABLE_HOME"/results/*.json "$ARCHIVE/"
chmod -R u+w "$PORTABLE_HOME" "${PORTABLE_HOME}-promote-ws" 2>/dev/null || true && rm -rf "$PORTABLE_HOME" "${PORTABLE_HOME}-promote-ws"

# Suite B: External OSS benchmark (flow auto-skips cleanly if free disk < 60 GB)
nohup env XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_oss.py \
    --projects hexyl,ripgrep,mdbook,flow \
    --tools cargo,sccache,xqua \
    --reps 5 \
    --min-free-gb 15 \
    --out-dir "$ARCHIVE/oss" \
  >"$ARCHIVE/oss.log" 2>&1 </dev/null &
wait $!

# Suite C: Deterministic machine-independent counts
XQUA_BIN="$PWD/target/release/xqua" PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_counts.py \
    --mode all \
    --out-json "$ARCHIVE/counts-macos.json" \
    --out-md "$ARCHIVE/counts-macos.md"

test -z "$(git status --porcelain)"
```

### 3. Windows (`x86_64-pc-windows-msvc`)

On Windows Cloud VMs, watch two host factors before timing builds:

- **Short `%USERPROFILE%\.cache\xqua-bench` path**: always place `XQUA_HOME` directly under `$env:USERPROFILE\.cache\xqua-bench-*`. Never use `%TEMP%` (refused by `xqua-home` with exit `3`) or deeply nested directories that push vendored crate paths near Win32 `MAX_PATH`.
- **Microsoft Defender real-time scanning**: synchronous antivirus scanning on `.rlib`, `.rmeta`, `.pdb`, and CAS blob creation adds large, non-deterministic I/O stalls. On a dedicated disposable benchmark VM where policy allows, exclude `$env:USERPROFILE\.cache` and the repository directory before running (`Add-MpPreference -ExclusionPath "$env:USERPROFILE\.cache", "$PWD"` in an elevated PowerShell session); otherwise leave Defender untouched so `bench_portable.py` records the active protection posture in `host` metadata. Ensure Visual Studio C++ Build Tools (and `atlmfc` headers if building crates that link ATL/MFC) are installed.

```powershell
$ErrorActionPreference = "Stop"

# Pre-flight host, NTFS free space, Defender posture, and toolchain checks
[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfLogicalProcessors
Get-PSDrive ($PWD.Drive.Name) | Select-Object Used, Free
Get-MpPreference | Select-Object DisableRealtimeMonitoring, ExclusionPath

rustup toolchain install 1.97.1-x86_64-pc-windows-msvc --profile minimal --component clippy --component rustfmt
sccache --version
if (git status --porcelain) { throw "repository must be clean" }

# Optional on an isolated disposable VM (Administrator PowerShell):
# Add-MpPreference -ExclusionPath "$env:USERPROFILE\.cache", "$PWD"

# Build release xqua.exe and verify zero XQUA_TEST_* hook byte strings
Remove-Item Env:XQUA_HOME, Env:RUSTC_WRAPPER, Env:RUSTC -ErrorAction SilentlyContinue
xqua build --release -p xqua-cli
$env:PYTHONDONTWRITEBYTECODE = "1"
python -B -I -c "data = open(r'target\release\xqua.exe', 'rb').read(); assert b'XQUA_TEST_' not in data, 'XQUA_TEST_ hook found'; print('ok: zero XQUA_TEST_ hooks')"

$Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$Archive = "$env:USERPROFILE\bench-archive\windows-$Stamp"
$PortableHome = "$env:USERPROFILE\.cache\xqua-bench-$Stamp"
New-Item -ItemType Directory -Force -Path $Archive, "$env:USERPROFILE\.cache" | Out-Null

# Suite A: Portable promotion + extra scenarios (S9 automatically skips --sandbox require on Windows)
$env:XQUA_HOME = $PortableHome
$env:XQUA_BIN = "$PWD\target\release\xqua.exe"
Start-Process -FilePath "python" -NoNewWindow -Wait `
  -RedirectStandardOutput "$Archive\portable.out.log" `
  -RedirectStandardError "$Archive\portable.err.log" `
  -ArgumentList "-B", "-I", "scripts\bench\bench_portable.py", `
    "--suite", "promote", `
    "--scenarios", "S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9", `
    "--runs", "10", "--min-quiet", "8", "--allow-target-loss"
Copy-Item "$PortableHome\results\*.json" -Destination $Archive
Remove-Item Env:XQUA_HOME -ErrorAction SilentlyContinue
Get-ChildItem -Path $PortableHome -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.Attributes -band [IO.FileAttributes]::ReadOnly) {
    $_.Attributes = $_.Attributes -bxor [IO.FileAttributes]::ReadOnly
  }
}
Remove-Item -Recurse -Force $PortableHome, "$PortableHome-promote-ws" -ErrorAction SilentlyContinue

# Suite B: External OSS benchmark
Start-Process -FilePath "python" -NoNewWindow -Wait `
  -RedirectStandardOutput "$Archive\oss.out.log" `
  -RedirectStandardError "$Archive\oss.err.log" `
  -ArgumentList "-B", "-I", "scripts\bench\bench_oss.py", `
    "--projects", "hexyl,ripgrep,mdbook", `
    "--tools", "cargo,sccache,xqua", `
    "--reps", "5", `
    "--out-dir", "$Archive\oss"

# Suite C: Deterministic machine-independent counts
python -B -I scripts\bench\bench_counts.py `
  --mode all `
  --out-json "$Archive\counts-windows.json" `
  --out-md "$Archive\counts-windows.md"

if (git status --porcelain) { throw "repository became dirty" }
```

### Cross-OS Comparison and Count Determinism Verification

After copying the archived JSON artifacts from the three hosts onto one workstation, verify machine-independent count determinism across hosts and generate the unified 3-OS comparison report:

```sh
# 1. Confirm byte-identical deterministic counts across distinct machines
XQUA_BIN=./target/release/xqua PYTHONDONTWRITEBYTECODE=1 \
  python3 -B -I scripts/bench/bench_counts.py \
    --mode all \
    --repo . \
    --verify-match /path/to/archive/counts-ubuntu.json

# 2. Render side-by-side 3-OS host fingerprint and scenario comparison tables
PYTHONDONTWRITEBYTECODE=1 python3 -B -I scripts/bench/compare_os.py \
  --inputs \
    ubuntu=/path/to/archive/promote-ubuntu.json \
    macos=/path/to/archive/promote-macos.json \
    windows=/path/to/archive/promote-windows.json \
  --out-md /path/to/archive/compare-3os.md \
  --out-json /path/to/archive/compare-3os.json
```
