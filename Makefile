# Maintainer commands. Users do not need this file:
# they build from source or install from a GitHub Release.
#
#   make dev            build the CLI (debug) and run the tests
#   make check          format, clippy, and feature-matrix checks
#   make dogfood        build release xqua and run fetch, check, build, test on this repo
#   make notices        regenerate THIRD_PARTY_NOTICES.md from cargo metadata
#   make release        bump, tag, build in dist/ (no upload)
#
# DRY_RUN=1 with bump, tag, or release prints the plan and changes nothing.

BUMP ?= patch

.PHONY: dev build test check dogfood notices clean version bump tag release release-dry cli

dev: build test

build:
	env -u CARGO_TARGET_DIR cargo build -p xqua-cli

test:
	# The whole workspace, the default `sim` feature included.
	cargo test --workspace

check:
	cargo +nightly fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo check -p xqua-cli --no-default-features
	cargo check -p xqua-rs --features tokio_shim --all-targets
	cargo check -p xqua-rs --features dual_runtime --all-targets

dogfood:
	env -u CARGO_TARGET_DIR cargo build --release -p xqua-cli --bin xqua
	rm -rf $(CURDIR)/target/dogfood-home
	mkdir -p $(CURDIR)/target/dogfood-home
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(CURDIR)/target/release/xqua fetch && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(CURDIR)/target/release/xqua check --workspace --all-targets && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(CURDIR)/target/release/xqua build --workspace && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(CURDIR)/target/release/xqua test --workspace; \
	status=$$?; \
	chmod -R u+w $(CURDIR)/target/dogfood-home 2>/dev/null || true; \
	rm -rf $(CURDIR)/target/dogfood-home; \
	exit $$status

notices:
	python3 scripts/notices.py

clean:
	cargo clean
	rm -rf dist

version:
	./scripts/release.sh version

bump:
	BUMP=$(BUMP) DRY_RUN=$(DRY_RUN) ./scripts/release.sh bump

tag:
	DRY_RUN=$(DRY_RUN) ./scripts/release.sh tag

release:
	BUMP=$(BUMP) DRY_RUN=$(DRY_RUN) ./scripts/release.sh release

cli:
	./scripts/release.sh cli

release-dry:
	BUMP=$(BUMP) DRY_RUN=1 ./scripts/release.sh release
