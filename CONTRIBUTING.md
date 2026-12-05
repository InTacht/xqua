# Contributing Guide

Contributions are welcome. Before writing code, read [AGENTS.md](AGENTS.md) and the architecture notes under [docs/](docs/architecture.md) for workspace invariants, lock ranks, and verification commands.

Keep each pull request focused on one thing, avoid unrelated refactors or reformatting, and never emit em dashes (`\u2014`) in code comments, docs, or prose.

## Scope

`xqua` comprises the `xqua` CLI (`xqua-cli`), the optional `xquad` daemon (`xqua-daemon`), the deterministic simulation crates (`xqua-rs`, `xqua-sim`, `xqua-sim-packs`), the OS seam and storage crates (`xqua-os`, `xqua-os-sim`, `xqua-home`, `xqua-cas`, `xqua-record`), workspace/session management (`xqua-git`, `xqua-workspace`, `xqua-session`), and the Rust build toolchain (`xqua-build`, `xqua-eco-rust`, `xqua-fetch`, `xqua-bridge`, `xqua-engine`, `xqua-test-support`).

All production dependency edges are guarded by `crates/xqua-cas/tests/dag.rs` (`test_dag_no_sim_in_production`). Any new third-party dependency must be exact-pinned in `[workspace.dependencies]` and justified against the allowlist; after any `Cargo.lock` change, run `make notices` to regenerate `THIRD_PARTY_NOTICES.md` (CI checks it with `python3 scripts/notices.py --check`). Never commit `xqua.lock` to the repository root.

## Checks

Run these checks before opening a pull request:

```sh
cargo +nightly fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked -p xqua-cli --no-default-features
cargo check -p xqua-rs --features tokio_shim --all-targets
cargo check -p xqua-rs --features dual_runtime --all-targets
env -u XQUA_HOME cargo test --locked --workspace
```

The native engine and bridge suites (`engine`, `cargo_bridge`, `native_test`, `shared_cache`, `perf_budget`, `capacity_bench`, `journal_wal`, and `xqua-bridge`'s `locks`) drive the real toolchain `1.97.1` on Linux `x86_64`; install it with `rustup toolchain install 1.97.1 --component clippy --component rustfmt`. On any other target those files compile to nothing. CI pins every toolchain version it uses in `.github/workflows/ci.yml` (`RUST_STABLE`, `RUST_NIGHTLY`, `RUST_ENGINE`); move a pin there when a newer release has passed the checks above.

When touching scheduler crash windows, capacity grants, or the write-ahead barrier, also run the opt-in `test-hooks` suites:

```sh
cargo test --locked -p xqua-cli --features test-hooks --test scheduler --test journal_wal --test capacity_bench
cargo test --locked -p xqua-daemon --features test-hooks
```

For end-to-end and self-dogfooding verification (using an isolated `XQUA_HOME` outside `/tmp` and `~/.xqua`):

```sh
make dogfood
XQUA_HOME=$HOME/.xqua-e2e/run1-a scripts/e2e/foundation.sh --slice a
XQUA_HOME=$HOME/.xqua-e2e/run1-b scripts/e2e/foundation.sh --slice b
XQUA_HOME=$HOME/.xqua-e2e/run1-c scripts/e2e/foundation.sh --slice c --daemon down
XQUA_HOME=$HOME/.xqua-e2e/run1-cd scripts/e2e/foundation.sh --slice c --daemon up
for s in lock bridge engine shared test; do
  XQUA_HOME=$HOME/.xqua-e2e/run2 scripts/e2e/toolchain.sh --slice "$s"
done
```

Performance benchmarks live in `scripts/bench/bench.sh` and `scripts/bench/report.py`.

## Commits and Pull Requests

Commit subjects and pull request titles name the area first, then state what changed as an imperative sentence:

```text
<area>: <What the change does>
```

The area is a crate name without its `xqua-` prefix (`cli`, `rs`, `sim`, `sim-packs`, `os`, `os-sim`, `home`, `cas`, `record`, `git`, `workspace`, `session`, `build`, `daemon`, `eco-rust`, `fetch`, `bridge`, `engine`, `test-support`), or `docs`, `ci`, `scripts`, `website`, `repo`. The first commits of this history import whole components and use broader names (`store`, `sessions`, `scheduler`, `rust`, `engine`). Do not use conventional commit prefixes (`fix:`, `feat:`, `chore:`). Wrap commit bodies at 72 columns and explain why the change was made.

## AI-Assisted Contributions

AI-assisted development is welcome. The contributor remains responsible for the result: changes must be focused, verified by real tests, and reviewed against [AGENTS.md](AGENTS.md).

## Security and License

Report security issues privately per [SECURITY.md](SECURITY.md). Notable changes are tracked in [CHANGELOG.md](CHANGELOG.md). Licensed under [Apache-2.0](LICENSE).
