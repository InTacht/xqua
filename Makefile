# Maintainer commands. Users do not need this file:
# they build from source or install from a GitHub Release.
#
#   make bootstrap      one-time cargo build of release xqua when no xqua binary is on PATH
#   make dev            build the CLI (debug) and run workspace tests via xqua
#   make check          format, native clippy, and feature-matrix checks via xqua
#   make dogfood        run fetch, fmt, clippy, check, build, test on this repo via xqua
#   make notices        regenerate THIRD_PARTY_NOTICES.md from Cargo.lock and xqua CAS
#   make release        bump, tag, build in dist/ (no upload)
#
# DRY_RUN=1 with bump, tag, or release prints the plan and changes nothing.

BUMP ?= patch
XQUA ?= xqua
XQUA_HOME ?= $(HOME)/.xqua
FMT_TOOLCHAIN ?= nightly

.PHONY: bootstrap dev build test check dogfood notices clean version bump tag release release-dry cli

bootstrap:
	env -u CARGO_TARGET_DIR cargo build --release -p xqua-cli --bin xqua

dev: build test

build:
	mkdir -p $(XQUA_HOME)
	XQUA_HOME=$(XQUA_HOME) $(XQUA) build -p xqua-cli

test:
	# The whole workspace, the default `sim` feature included.
	mkdir -p $(XQUA_HOME)
	XQUA_HOME=$(XQUA_HOME) $(XQUA) test --workspace

check:
	mkdir -p $(XQUA_HOME)
	XQUA_HOME=$(XQUA_HOME) $(XQUA) fmt --toolchain $(FMT_TOOLCHAIN) --all --check
	XQUA_HOME=$(XQUA_HOME) $(XQUA) clippy --workspace --all-targets -- -D warnings
	XQUA_HOME=$(XQUA_HOME) $(XQUA) check -p xqua-cli --no-default-features
	XQUA_HOME=$(XQUA_HOME) $(XQUA) check -p xqua-rs --features tokio_shim --all-targets
	XQUA_HOME=$(XQUA_HOME) $(XQUA) check -p xqua-rs --features dual_runtime --all-targets

dogfood:
	rm -rf $(CURDIR)/target/dogfood-home
	mkdir -p $(CURDIR)/target/dogfood-home
	printf '[test]\nsandbox = "trace"\n' > $(CURDIR)/target/dogfood-home/config.toml && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) lock --check && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) fetch && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) fmt --toolchain $(FMT_TOOLCHAIN) --all --check && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) clippy --workspace --all-targets -- -D warnings && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) check --workspace --all-targets && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) build --workspace && \
	XQUA_HOME=$(CURDIR)/target/dogfood-home $(XQUA) test --workspace; \
	status=$$?; \
	chmod -R u+w $(CURDIR)/target/dogfood-home 2>/dev/null || true; \
	rm -rf $(CURDIR)/target/dogfood-home; \
	exit $$status

notices:
	mkdir -p $(XQUA_HOME)
	XQUA_HOME=$(XQUA_HOME) $(XQUA) fetch
	XQUA_HOME=$(XQUA_HOME) python3 scripts/notices.py

clean:
	rm -rf target dist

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
