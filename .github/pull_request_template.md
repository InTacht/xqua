## What and why

<!-- One focused change. Title: `<area>: <What the change does>` (see CONTRIBUTING.md). -->

## Checks

<!-- Tick what you ran. CONTRIBUTING.md lists the exact commands. -->

- [ ] `xqua fmt --toolchain nightly --all --check`
- [ ] `xqua clippy --workspace --all-targets -- -D warnings`
- [ ] Feature matrix: `xqua check -p xqua-cli --no-default-features` and the two `xqua-rs` feature checks
- [ ] `xqua test --workspace`
- [ ] `test-hooks` suites, if this touches scheduler crash windows, capacity grants, or the write-ahead barrier
- [ ] `make notices`, if `Cargo.lock` changed
- [ ] CHANGELOG.md updated under [Unreleased] if behaviour changed
