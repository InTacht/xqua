# Contributing Guide

Contributions are welcome. Before writing code, read [AGENTS.md](AGENTS.md) and the architecture notes under [docs/](docs/architecture.md) for workspace invariants, lock ranks, and verification commands.

Keep each pull request focused on one thing, avoid unrelated refactors or reformatting, and never emit em dashes (`\u2014`) in code comments, docs, or prose.

## Scope

`xqua` comprises the `xqua` CLI (`xqua-cli`), the optional `xquad` daemon (`xqua-daemon`), the deterministic simulation crates (`xqua-rs`, `xqua-sim`, `xqua-sim-packs`), the OS seam and storage crates (`xqua-os`, `xqua-os-sim`, `xqua-home`, `xqua-cas`, `xqua-record`), workspace/session/loop management (`xqua-git`, `xqua-workspace`, `xqua-session`, `xqua-loops`), the Rust build and code-intelligence toolchain (`xqua-build`, `xqua-eco-rust`, `xqua-fetch`, `xqua-bridge`, `xqua-engine`, `xqua-intel`), the stdio MCP protocol crate (`xqua-mcp`), and test fixtures (`xqua-test-support`).

All production dependency edges are guarded by `crates/xqua-cas/tests/dag.rs` (`test_dag_no_sim_in_production`). Any new third-party dependency must be exact-pinned in `[workspace.dependencies]` and justified against the allowlist; after any `Cargo.lock` change, run `make notices` to regenerate `THIRD_PARTY_NOTICES.md` (CI checks it with `python3 scripts/notices.py --check`). Never commit `xqua.lock` to the repository root.

## Checks

`InTacht/xqua` strictly dogfoods `xqua` for all self-verification gates against your single `~/.xqua` home (see [AGENTS.md](AGENTS.md) Invariants 8 and 9):

```sh
unset XQUA_HOME
xqua lock --check --json
xqua fetch
xqua fmt --toolchain nightly --all --check
xqua clippy --workspace --all-targets -- -D warnings
xqua check -p xqua-cli --no-default-features
xqua check -p xqua-rs --features tokio_shim --all-targets
xqua check -p xqua-rs --features dual_runtime --all-targets
xqua test --workspace
```

The test fixtures of this repository live in `~/.cache/xt` and start sandboxes, daemons, and toolchains of their own, which the sandbox of `xqua test` does not allow. It is off by default. If you turned it on in your `~/.xqua/config.toml`, pass `--sandbox trace` here.

The native engine and bridge suites (`engine`, `cargo_bridge`, `native_test`, `shared_cache`, `perf_budget`, `capacity_bench`, `journal_wal`, and `xqua-bridge`'s `locks`) drive the real toolchain `1.97.1` on Linux `x86_64`; install it with `rustup toolchain install 1.97.1 --component clippy --component rustfmt`. On any other target those files compile to nothing. CI pins every toolchain version it uses in `.github/workflows/ci.yml` (`RUST_STABLE`, `RUST_NIGHTLY`, `RUST_ENGINE`); move a pin there when a newer release has passed the checks above.

The `sandbox` suite makes bind mounts in a user namespace (`grant_bind_mounts_rejected`). Ubuntu 24.04 restricts these, so the test fails there until you run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. The setting lasts until the next boot.

When touching scheduler crash windows, capacity grants, or the write-ahead barrier, also run the opt-in `test-hooks` suites:

```sh
xqua test -p xqua-cli --features test-hooks --test scheduler --test journal_wal --test capacity_bench --test native_test --test incremental
xqua test -p xqua-daemon --features test-hooks
```

For destructive end-to-end and crash-test suites (which intentionally corrupt journals or reset state), use an ephemeral directory under `$HOME/.cache/` and delete it immediately afterward:

```sh
make dogfood
E2E=$(mktemp -d "$HOME/.cache/xqua-e2e-XXXXXX")
XQUA_HOME="$E2E/run1-a" scripts/e2e/foundation.sh --slice a
XQUA_HOME="$E2E/run1-b" scripts/e2e/foundation.sh --slice b
XQUA_HOME="$E2E/run1-c" scripts/e2e/foundation.sh --slice c --daemon down
XQUA_HOME="$E2E/run1-cd" scripts/e2e/foundation.sh --slice c --daemon up
for s in lock bridge engine shared test; do
  XQUA_HOME="$E2E/run2" scripts/e2e/toolchain.sh --slice "$s"
done
chmod -R u+w "$E2E" 2>/dev/null || true && rm -rf "$E2E"
```

Performance and agent-context benchmarks live in `scripts/bench/` (`bench.sh`, `report.py`, `promote.sh`, `promote_report.py`, `bench_portable.py`, `compare_os.py`, `bench_oss.py`, and `bench_counts.py`); see [docs/benchmarks.md](docs/benchmarks.md) for methodology, CLI flags, and 3-OS Cloud VM runbooks.

## Self-Session Contributor Workflow

On Linux `x86_64`, you can develop `xqua` inside an `xqua` work session with Landlock `require` gates and independent review approval before opening a pull request:

```sh
# 1. Initialize an isolated workspace and register the canonical repository
xqua workspace init --name xqua-dev <ws-dir>
xqua repo add --url https://github.com/InTacht/xqua
(cd <ws-dir> && xqua workspace add --pin main https://github.com/InTacht/xqua)
```

Add the three required gates (`check`, `test`, and `clippy`) to `<ws-dir>/xqua.toml` with `sandbox = "require"` and `network = false`:

```toml
[gates]
required = ["check", "test", "clippy"]

[[gates.checks]]
name = "check"
argv = ["xqua", "check", "--workspace", "--all-targets"]
sandbox = "require"
network = false

[[gates.checks]]
name = "test"
argv = ["xqua", "test", "--workspace"]
sandbox = "require"
network = false

[[gates.checks]]
name = "clippy"
argv = ["xqua", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]
sandbox = "require"
network = false
```

```sh
# 2. Open a work session and pre-fetch vendor sources for offline gates
xqua session new --workspace xqua-dev --slug <slug>
xqua session open <work-id>
cd <worktree>
xqua fetch

# 3. Edit, commit inside the worktree, check formatting under Landlock, then run all three required gates
xqua fmt --toolchain nightly --all --check --sandbox require
xqua run --gate check --json -- xqua check --workspace --all-targets
xqua run --gate test --json -- xqua test --workspace
xqua run --gate clippy --json -- xqua clippy --workspace --all-targets -- -D warnings

# 4. Open an independent review session, list gate evidence IDs (with gate names), approve each, and gate
xqua session new --kind review --workspace xqua-dev --slug <review-slug> --base commit:<head>
xqua evidence ls --session <work-id> --kind gate
xqua evidence approve <evidence-id> --session <review-id>
xqua session gate <work-id>

# 5. Push to origin and open a pull request against protected main
git push origin HEAD:refs/heads/session/<work-id>/<slug>

# 6. After the PR merges on GitHub, reconcile the local session cleanly to landed
xqua session reconcile <work-id> --fetch
```

Because `main` is protected on GitHub and merges through pull requests, run `xqua session reconcile <work-id> --fetch` after the PR merges (instead of `xqua session land`) to verify ancestry or exact gated root tree inclusion, fast-forward the bare store's `main`, and clean up the worktree. If upstream moved before merge and changed files outside the gated tree, `reconcile` fails closed with `reconcile.unverified` (exit `4`).

## Commits and Pull Requests

Commit subjects and pull request titles name the area first, then state what changed as an imperative sentence:

```text
<area>: <What the change does>
```

The area is a crate name without its `xqua-` prefix (`cli`, `rs`, `sim`, `sim-packs`, `os`, `os-sim`, `home`, `cas`, `record`, `git`, `workspace`, `session`, `build`, `daemon`, `eco-rust`, `fetch`, `bridge`, `engine`, `test-support`), or `docs`, `ci`, `scripts`, `website`, `repo`. The first commits of this history import whole components and use broader names (`store`, `sessions`, `scheduler`, `rust`, `engine`). Do not use conventional commit prefixes (`fix:`, `feat:`, `chore:`). Wrap commit bodies at 72 columns and explain why the change was made.

Each pull request that changes behaviour adds its entries to [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]`. Release notes come from them: `make bump` dates that section, refusing an empty one, and the release workflow publishes the dated section as the GitHub Release notes (`scripts/release_notes.py`).

## Releases and the Website

### Versioning

`xqua` follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The workspace version in `Cargo.toml` is the one version of every crate and of the CLI. While the major is `0`:

- **minor** (`0.1.0` to `0.2.0`): any breaking change to the CLI, its JSON output, exit codes, or the home layout.
- **patch** (`0.1.0` to `0.1.1`): compatible fixes and additions only.
- **prerelease** (`0.2.0-rc.1`, `0.2.0-preview.1`): a preview of the next version. It sorts before that version.

Release tags are `vMAJOR.MINOR.PATCH` with an optional `-<prerelease>`, never build metadata (`+...`), and must equal `v` plus the crate version exactly. The release workflow rejects anything else before it builds. Record each release in [CHANGELOG.md](CHANGELOG.md).

### Compatibility, home adoption, and breaking changes

Every `xqua` release must remain maximally backward-compatible and adopt an existing `~/.xqua` home directory from any prior release without conflicts. When a breaking change cannot be avoided, `CHANGELOG.md` MUST contain a `### Breaking Changes` section for that version with explicit **Impact**, **Mitigation / Migration**, and **Rollback** guidance (`scripts/release_notes.py` enforces this before publishing GitHub Release notes).

### Cutting a release

```sh
make bump BUMP=0.2.0-rc.1   # or BUMP=patch|minor, or BUMP=x.y.z
make tag                    # tags v<version> locally
git push origin main v0.2.0-rc.1
```

Both steps need a clean tree. `make bump` writes the new version into `Cargo.toml` (the workspace version and the internal path dependencies) and `Cargo.lock` (`cargo update -w --offline`), renames the CHANGELOG's `## [Unreleased]` section to `## [X.Y.Z] - YYYY-MM-DD` with today's UTC date, opens a new empty `## [Unreleased]` section above it, and commits the three files as `release: vX.Y.Z`. It refuses to bump while `## [Unreleased]` is empty, since that section becomes the release notes. `make tag` checks that `Cargo.lock` matches (`cargo metadata --locked --offline`) and tags `v` plus the crate version on `HEAD`.

The first release, `v0.1.0`, has no bump: the crate version already is the version to ship. Run only `make tag`. It finds the undated `## [0.1.0] - Unreleased` entry, dates it, commits that as `release: v0.1.0`, and tags that commit, so every tag sits on a commit whose CHANGELOG entry is dated.

`BUMP=patch` from a prerelease ships that version (`0.2.0-rc.1` to `0.2.0`). The tag push runs `.github/workflows/release.yml`, which builds every archive, writes `SHA256SUMS`, attests the archives, and creates the GitHub Release:

- `vX.Y.Z` is a production release, marked latest. `install.sh`, `install.ps1` and `xqua upgrade` follow `releases/latest`, which only ever names a production release; `xqua upgrade` also skips prereleases in the release feed.
- `xqua upgrade` installs the newest compatible production release under the Cargo caret rule: the same major from `1.0.0`, the same `0.y` for `0.y.z`, and no automatic upgrade for `0.0.z`. It names a newer incompatible release, states that boundary, and prints `xqua upgrade --major` and `xqua upgrade --version <VER>`. `xqua upgrade --major`, or a pinned `XQUA_VERSION` for the installers, crosses that boundary on purpose.
- `vX.Y.Z-<pre>` is a preview release: a GitHub prerelease, never marked latest. Install one only by pinning it: `XQUA_VERSION=0.2.0-rc.1 sh install.sh` (or `$env:XQUA_VERSION = "0.2.0-rc.1"` before `install.ps1`). There is no upgrade flag for previews.

### The website

`website/` deploys as the Cloudflare Worker `xqua-dev` through `.github/workflows/website.yml`, with wrangler pinned in `website/package-lock.json`:

- `website/wrangler.jsonc` is assets only: no Worker script and no `run_worker_first`.
- A pull request from this repository that touches `website/` uploads a preview version (`wrangler versions upload --preview-alias pr-<n>`) and keeps one PR comment with its URL current. A version upload takes no traffic and attaches no domain. Pull requests from forks only build and check the bundle, since they get no secrets.
- A push to `main` that touches `website/`, a manual run on `main`, or a production release that `release.yml` marks latest runs `wrangler deploy`, which serves the site and attaches the `xqua.dev` custom domain from `website/wrangler.jsonc`. `release.yml` calls `website.yml` through `workflow_call` only when the release is not a prerelease and its `latest` output is true, so an older backport tag does not replace the live site. The call checks out the release tag, so the homepage version matches that tag's `Cargo.toml`. Production deploys queue and never overlap. Prereleases do not deploy the site.

### Maintainer setup

In the GitHub repository settings:

- **Secrets** (repository or per environment): `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. No other secret is used, and none belongs in a file.
- **Environments**: `preview` (PR previews) and `production` (the live site). Add required reviewers to `production` to gate each deploy, and restrict its deployment branches to `main` and tags `v*`. A latest production release deploys from its tag.
- Releases need nothing extra: the workflow uses the built-in `GITHUB_TOKEN`.

In Cloudflare, the `xqua.dev` zone must be active in the same account. Create a custom API token with exactly:

- **Account > Workers Scripts > Edit**, for this account only (uploads, deploys, and the [custom domain API](https://developers.cloudflare.com/api/resources/workers/subresources/domains/methods/update/)).
- **Zone > Workers Routes > Edit**, for zone `xqua.dev` only.

See [Workers GitHub Actions](https://developers.cloudflare.com/workers/ci-cd/external-cicd/github-actions/) for creating the token. Creating a brand-new Worker can need wider Workers rights than this token holds: if the first CI deploy is refused, a maintainer runs `npm ci && npm run deploy` once from `website/` with their own login, after which CI deploys with the narrow token. Run that first production deploy before the first preview, since a version upload expects the Worker to exist.

## AI-Assisted Contributions

AI-assisted development is welcome. The contributor remains responsible for the result: changes must be focused, verified by real tests, and reviewed against [AGENTS.md](AGENTS.md).

## Security and License

Report security issues privately per [SECURITY.md](SECURITY.md). Notable changes are tracked in [CHANGELOG.md](CHANGELOG.md). Licensed under [Apache-2.0](LICENSE).
