## What and why

<!-- One focused change. Title: `<area>: <What the change does>` (see CONTRIBUTING.md). -->

## Checks

<!-- Tick what you ran. CONTRIBUTING.md lists the exact commands. -->

- [ ] `cargo +nightly fmt --all -- --check`
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings`
- [ ] Feature matrix: `cargo check --locked -p xqua-cli --no-default-features` and the two `xqua-rs` feature checks
- [ ] `env -u XQUA_HOME cargo test --locked --workspace`
- [ ] `test-hooks` suites, if this touches scheduler crash windows, capacity grants, or the write-ahead barrier
- [ ] `make notices`, if `Cargo.lock` changed
- [ ] `CHANGELOG.md` under `## [Unreleased]`, if users see the change
