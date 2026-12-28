#!/usr/bin/env bash
# Maintainer release script. The Makefile is the interface.
#
#   ./scripts/release.sh version
#   ./scripts/release.sh bump          # BUMP=patch|minor|major|x.y.z|x.y.z-<pre>
#   ./scripts/release.sh tag           # tag v<crate version> on a dated CHANGELOG
#   ./scripts/release.sh cli           # build CLI binaries and checksums into dist/release
#   ./scripts/release.sh release       # bump, tag and build the CLI archives
#
# This repo builds and checksums into dist/ and stops. Publishing is the
# release automation's job: it builds the same archives, writes SHA256SUMS and
# creates the GitHub Release. No hosting credentials are in this repo.
#
# DRY_RUN=1 bump, tag, or release runs the read-only checks, prints the plan,
# and does not edit, commit, build, or tag.
# The published binary is `xqua` from crates/xqua-cli. Default features include
# `sim`, so the archive ships `xqua sim`. Do not pass `--no-default-features`.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

MODE=${1:-release}
BUMP=${BUMP:-patch}
DIST="$ROOT/dist/release"
CARGO_TOML="$ROOT/Cargo.toml"
CHANGELOG="$ROOT/CHANGELOG.md"
XQUA="${XQUA:-xqua}"

die() { printf "error: %b\n" "$*" >&2; exit 1; }

current_version() {
  python3 - "$CARGO_TOML" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
match = re.search(r'(?m)^version = "([^"]+)"', text)
if not match:
    raise SystemExit("no version in Cargo.toml")
print(match.group(1))
PY
}

compute_version() {
  python3 - "$1" "$2" <<'PY'
import os, re, sys
cur, kind = sys.argv[1], sys.argv[2]
# SemVer 2.0.0 without build metadata: release tags carry none.
NUM = r"(0|[1-9]\d*)"
IDENT = r"(0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(rf"{NUM}\.{NUM}\.{NUM}(-{IDENT}(\.{IDENT})*)?")
def refuse_major(new_major, old_major):
    if new_major > old_major and os.environ.get("ALLOW_MAJOR") != "1":
        raise SystemExit("major stays 0. Use BUMP=patch or BUMP=minor. Set ALLOW_MAJOR=1 only when you mean to ship 1.0.0.")
if not SEMVER.fullmatch(cur):
    raise SystemExit(f"Cargo.toml version {cur} is not SemVer MAJOR.MINOR.PATCH[-PRERELEASE]")
if SEMVER.fullmatch(kind):
    refuse_major(int(kind.split(".")[0]), int(cur.split(".")[0]))
    print(kind)
    raise SystemExit
if kind not in ("patch", "minor", "major"):
    raise SystemExit(f"BUMP must be patch, minor, major, or x.y.z[-pre] (SemVer, no build metadata), not {kind}")
core, _, pre = cur.partition("-")
major, minor, patch = (int(part) for part in core.split("."))
if kind == "major":
    refuse_major(major + 1, major)
if pre and kind == "patch":
    # A patch bump from a prerelease ships that version: 0.2.0-rc.1 -> 0.2.0.
    pass
elif kind == "patch":
    patch += 1
elif kind == "minor":
    minor += 1
    patch = 0
else:
    major += 1
    minor = 0
    patch = 0
print(f"{major}.{minor}.{patch}")
PY
}

write_version() {
  local ver=$1
  python3 - "$CARGO_TOML" "$ver" <<'PY'
import re, sys
cargo, ver = sys.argv[1:]
text = open(cargo, encoding="utf-8").read()
text, n = re.subn(r'(?m)^version = "[^"]+"', f'version = "{ver}"', text, count=1)
if n != 1:
    raise SystemExit("could not update Cargo.toml version")
# Internal path dependencies carry the workspace version too. A stale one
# stops resolving after a minor or prerelease bump (^0.1.0 rejects 0.2.0-rc.1).
text = re.sub(
    r'(?m)^(\S+ = \{ path = "crates/[^"]+", version = ")[^"]+"',
    lambda m: f'{m.group(1)}{ver}"',
    text,
)
open(cargo, "w", encoding="utf-8").write(text)
PY
}

# Date the CHANGELOG entry for $1 with today's UTC date and open an empty
# `## [Unreleased]` section above it. The entry dated is the open
# `## [Unreleased]` section, or a `## [<version>] - Unreleased` one.
# Exits 1, changing nothing, when the entry for $1 is already dated, and 2
# when the entry to date is empty: release notes come from it.
# With a second argument `check`, it only reports: 0 would date, 1 dated.
date_changelog() {
  python3 - "$CHANGELOG" "$1" "$(date -u +%Y-%m-%d)" "${2:-write}" <<'PY'
import re, sys
path, ver, day, mode = sys.argv[1:]
text = open(path, encoding="utf-8").read()
if re.search(rf"(?m)^## \[{re.escape(ver)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", text):
    raise SystemExit(1)
match = re.search(r"(?m)^## \[(Unreleased\]|[^\]]+\] - Unreleased)$", text)
if not match:
    print(f"error: CHANGELOG.md has no Unreleased section to date as {ver}", file=sys.stderr)
    raise SystemExit(2)
following = re.search(r"(?m)^## ", text[match.end() :])
body = text[match.end() : match.end() + following.start()] if following else text[match.end() :]
if not body.strip():
    print(
        f"error: the CHANGELOG.md {match.group(0)[3:]} section is empty. The release notes for {ver} "
        "come from it: add entries under it before bumping",
        file=sys.stderr,
    )
    raise SystemExit(2)
if mode == "check":
    raise SystemExit(0)
text = text[: match.start()] + f"## [Unreleased]\n\n## [{ver}] - {day}" + text[match.end() :]
open(path, "w", encoding="utf-8").write(text)
PY
}

commit_release() {
  git add "$CARGO_TOML" "$ROOT/Cargo.lock" "$CHANGELOG"
  git commit -q -m "release: v$1"
}

dry_run() {
  [[ -n "${DRY_RUN:-}" ]]
}

# Write the version into Cargo.toml and Cargo.lock, date the CHANGELOG, and
# commit the three files. A dry run checks, prints the plan, and stops.
do_bump() {
  local ver=$1 rc=0
  require_clean
  if tag_taken "$ver"; then
    die "tag v$ver already exists"
  fi
  # Check the CHANGELOG before writing anything, so a refusal changes nothing.
  date_changelog "$ver" check || rc=$?
  [[ $rc -le 1 ]] || die "could not date CHANGELOG.md for $ver"
  if dry_run; then
    echo "dry run: would set the version to $ver (from $(current_version)) in Cargo.toml and Cargo.lock"
    if [[ $rc -eq 0 ]]; then
      echo "dry run: would date the CHANGELOG entry as [$ver] - $(date -u +%Y-%m-%d) and open a new [Unreleased]"
    else
      echo "dry run: the CHANGELOG entry for $ver is already dated"
    fi
    echo "dry run: would commit the three files as release: v$ver"
    echo "dry run: nothing changed"
    return
  fi
  write_version "$ver"
  env -u RUSTC_WRAPPER -u RUSTC "$XQUA" lock --update --workspace --offline
  rc=0
  date_changelog "$ver" || rc=$?
  [[ $rc -le 1 ]] || die "could not date CHANGELOG.md for $ver"
  commit_release "$ver"
  echo "version is now $ver (committed)"
}

# Tag v<crate version>. The first release has no bump commit, so an undated
# CHANGELOG entry is dated and committed here, before the tag. A dry run
# checks, prints the plan, and stops.
do_tag() {
  local ver rc=0
  ver=$(current_version)
  require_clean
  if tag_taken "$ver"; then
    die "tag v$ver already exists"
  fi
  env -u RUSTC_WRAPPER -u RUSTC "$XQUA" metadata --locked --offline --format-version 1 >/dev/null ||
    die "Cargo.lock does not match Cargo.toml. Run xqua lock --update --workspace --offline and commit it"
  if dry_run; then
    date_changelog "$ver" check || rc=$?
    case $rc in
      0) echo "dry run: would date the CHANGELOG entry for $ver and commit it as release: v$ver" ;;
      1) ;;
      *) die "could not date CHANGELOG.md for $ver" ;;
    esac
    echo "dry run: would tag v$ver on $(git rev-parse --short HEAD) (annotated, local, not pushed)"
    echo "dry run: nothing changed"
    return
  fi
  date_changelog "$ver" || rc=$?
  case $rc in
    0) commit_release "$ver" ;;
    1) ;;
    *) die "could not date CHANGELOG.md for $ver" ;;
  esac
  git tag -a "v$ver" -m "v$ver"
  echo "tagged v$ver"
}

require_macos() {
  [[ "$(uname -s)" == Darwin ]] || die "CLI cross-builds run on macOS"
}

require_clean() {
  local dirty
  dirty=$(git status --porcelain)
  if [[ -n "$dirty" ]]; then
    die "working tree is not clean. Commit or stash before releasing:\n$dirty"
  fi
}

tag_taken() {
  git rev-parse -q --verify "refs/tags/v$1" >/dev/null
}

# Every release CLI, built on this Mac. Apple Silicon uses the macOS SDK.
# Linux and Windows use zig as the linker (cargo-zigbuild). Windows here is
# the GNU target, so a local build needs no Visual Studio; the published
# Windows archive is the MSVC build from the release automation.
CLI_TRIPLES=(
  aarch64-apple-darwin
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-pc-windows-gnu
)

ensure_cross() {
  local triple
  for triple in "${CLI_TRIPLES[@]}"; do
    rustup target add "$triple"
  done
  # Official zig binary. Homebrew's zig formula pulls a multi-gigabyte LLVM.
  # 0.14 understands rustc's --fix-cortex-a53-843419. 0.13 does not.
  local zig_version=0.14.1
  local zig_arch
  case "$(uname -m)" in
    arm64) zig_arch=aarch64 ;;
    x86_64) zig_arch=x86_64 ;;
    *) die "no zig build for $(uname -m)" ;;
  esac
  local zig_name="zig-${zig_arch}-macos-${zig_version}"
  local zig_dir="$ROOT/.tools/$zig_name"
  if [[ ! -x "$zig_dir/zig" ]]; then
    mkdir -p "$ROOT/.tools"
    curl -fL --retry 3 -o "$ROOT/.tools/zig.tar.xz" \
      "https://ziglang.org/download/${zig_version}/${zig_name}.tar.xz"
    tar -xJf "$ROOT/.tools/zig.tar.xz" -C "$ROOT/.tools"
    rm -f "$ROOT/.tools/zig.tar.xz"
  fi
  export PATH="$zig_dir:$PATH"
  # 0.24 drops rustc's --fix-cortex-a53-843419, which Zig still rejects.
  if ! cargo zigbuild --version 2>/dev/null | grep -q 'cargo-zigbuild 0.24.0'; then
    cargo install cargo-zigbuild --version 0.24.0 --locked --force
  fi
}

# Build one CLI triple into $DIST. Default features stay on: the shipped
# `xqua` includes the `sim` subcommand.
build_cli() {
  local triple=$1
  rustup target add "$triple"
  if [[ "$triple" == *linux* || "$triple" == *windows* ]]; then
    env -u CARGO_TARGET_DIR cargo zigbuild --release -p xqua-cli --target "$triple"
  else
    env -u CARGO_TARGET_DIR -u RUSTC_WRAPPER -u RUSTC "$XQUA" build --release -p xqua-cli --target "$triple"
  fi
  local built="$ROOT/target/$triple/release"
  local stage="$DIST/cli-root/$triple"
  rm -rf "$stage"
  mkdir -p "$stage"
  local name
  if [[ -f "$built/xqua.exe" ]]; then
    cp "$built/xqua.exe" "$stage/"
    name=xqua.exe
  else
    cp "$built/xqua" "$stage/xqua"
    name=xqua
  fi
  # Test-only hooks are compiled out of a release binary; their names must not
  # even appear in it.
  if grep -qaF -e XQUA_TEST_HOOKS -e XQUA_TEST_RESULT_WINDOW_MS \
    -e XQUA_TEST_ATTACH_NOTIFY_DIR -e XQUA_TEST_DAEMON_RESULT_WINDOW_MS \
    -e XQUA_TEST_WORKER_PANIC -e XQUA_TEST_WAL_FAIL -e XQUA_TEST_DEV_KILL_AFTER \
    -e XQUA_TEST_LOCAL_UNITS -e XQUA_TEST_NO_BARRIER \
    -e XQUA_TEST_BOOT_ID -e XQUA_TEST_FAIL_UNIT -e XQUA_TEST_INCR_KILL "$stage/$name"; then
    echo "release: $triple binary contains a test-only hook name" >&2
    exit 1
  fi
  # The archive carries the license and the third-party notices.
  cp "$ROOT/LICENSE" "$ROOT/THIRD_PARTY_NOTICES.md" "$stage/"
  local archive="$DIST/xqua-$triple.tar.gz"
  tar -C "$stage" -czf "$archive" "$name" LICENSE THIRD_PARTY_NOTICES.md
  echo "built CLI $triple"
}

# Build every CLI triple into dist/release with sha256 checksums.
build_cli_release() {
  rm -rf "$DIST"
  mkdir -p "$DIST"
  ensure_cross
  local triple
  for triple in "${CLI_TRIPLES[@]}"; do
    build_cli "$triple"
  done
  write_sums
  stage_install
}

# The checksums of every archive in dist/release, in the format the release
# automation writes: the SHA-256 of each file, then its bare name (no `./`).
# GNU coreutils on Linux, `shasum` on macOS.
sums_line() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

write_sums() {
  (
    cd "$DIST" || exit 1
    for archive in *.tar.gz; do
      sums_line "$archive"
    done >SHA256SUMS
  )
  echo "wrote dist/release/SHA256SUMS"
}

# Install scripts are source-of-truth in scripts/install. The release
# automation publishes them with the archives; they are never edited there.
stage_install() {
  local out="$DIST/install"
  mkdir -p "$out"
  cp "$ROOT/scripts/install/install.sh" "$ROOT/scripts/install/install.ps1" "$out/"
  echo "staged installers in dist/release/install"
}

case "$MODE" in
  version)
    current_version
    ;;
  bump)
    do_bump "$(compute_version "$(current_version)" "$BUMP")"
    ;;
  tag)
    do_tag
    ;;
  cli)
    # Rebuild every CLI binary for the current version, with checksums.
    # Does not bump or tag, and does not upload.
    require_macos
    build_cli_release
    echo "staged CLI binaries (not uploaded). The release automation publishes them."
    ;;
  release)
    cur=$(current_version)
    ver=$(compute_version "$cur" "$BUMP")
    if tag_taken "$ver"; then
      die "tag v$ver already exists"
    fi
    if dry_run; then
      echo "dry run: would release v$ver (from $cur, bump $BUMP)"
      echo "dry run: commit Cargo.toml, Cargo.lock and the dated CHANGELOG, then tag v$ver locally (no push)"
      echo "dry run: build ${#CLI_TRIPLES[@]} CLI triples with sha256 checksums into dist/release"
      echo "dry run: stage installers in dist/release/install"
      echo "dry run: stop. Nothing is uploaded from this repo."
      echo "dry run: push the tag; the release automation publishes the archives"
      exit 0
    fi
    require_macos
    do_bump "$ver"
    do_tag
    build_cli_release
    echo "released v$ver locally: tag v$ver, artifacts in dist/release"
    echo "next: push the tag; the release automation publishes the archives"
    ;;
  *)
    die "unknown mode $MODE (version, bump, tag, cli, release)"
    ;;
esac
