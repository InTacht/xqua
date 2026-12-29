#!/usr/bin/env bash
# End-to-end checks for the Rust toolchain, in five cumulative slices:
# lock, bridge, engine, shared, and test.
#
#   XQUA_HOME=$HOME/.xqua-e2e/<run> scripts/e2e/toolchain.sh --slice lock
#   XQUA_HOME=$HOME/.xqua-e2e/<run> scripts/e2e/toolchain.sh --slice bridge
#   XQUA_HOME=$HOME/.xqua-e2e/<run> scripts/e2e/toolchain.sh --slice engine
#   XQUA_HOME=$HOME/.xqua-e2e/<run> scripts/e2e/toolchain.sh --slice shared
#   XQUA_HOME=$HOME/.xqua-e2e/<run> scripts/e2e/toolchain.sh --slice test
#
# Slice bridge continues a home that passed lock, or starts from an empty
# one; slice engine continues a home that passed bridge; slice shared one that
# passed engine and also uses a second home under /dev/shm (tmpfs) for its
# cross-device step; slice test continues a home that passed shared. Step 6
# of the engine slice is the only network step: one `xqua fetch` of this
# repository's lock from crates.io.
# Nothing is written to /tmp or to the real ~/.xqua. Every fixture lives under
# XQUA_HOME, which must be an isolated absolute directory.
set -euo pipefail

SLICE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --slice)
      SLICE="${2:-}"
      shift 2
      ;;
    *)
      echo "e2e-toolchain: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done
case "$SLICE" in
  lock|bridge|engine|shared|test) ;;
  *)
    echo "e2e-toolchain: --slice lock, bridge, engine, shared, or test is required" >&2
    exit 2
    ;;
esac

: "${XQUA_HOME:?e2e-toolchain: XQUA_HOME must be set to an isolated directory}"
case "$XQUA_HOME" in
  /*) ;;
  *)
    echo "e2e-toolchain: XQUA_HOME must be absolute" >&2
    exit 2
    ;;
esac
case "$XQUA_HOME" in
  /tmp|/tmp/*)
    echo "e2e-toolchain: XQUA_HOME must not be under /tmp" >&2
    exit 2
    ;;
esac
HOME_ROOT="$XQUA_HOME"
if [ -e "$HOME_ROOT" ] && [ -n "$(ls -A "$HOME_ROOT" 2>/dev/null)" ]; then
  if ! { [ "$SLICE" = "bridge" ] && [ -e "$HOME_ROOT/.e2e-lock-passed" ]; } \
    && ! { [ "$SLICE" = "engine" ] && [ -e "$HOME_ROOT/.e2e-bridge-passed" ]; } \
    && ! { [ "$SLICE" = "shared" ] && [ -e "$HOME_ROOT/.e2e-engine-passed" ]; } \
    && ! { [ "$SLICE" = "test" ] && [ -e "$HOME_ROOT/.e2e-shared-passed" ]; }; then
    echo "e2e-toolchain: $HOME_ROOT is not empty" >&2
    exit 2
  fi
fi
mkdir -p "$HOME_ROOT"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.97.1-x86_64-unknown-linux-gnu}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME_ROOT/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-sccache}"
# This suite adopts path toolchains it builds under its own scratch home.
export XQUA_TRUSTED_TOOLCHAINS="$HOME_ROOT"
XQUA="${XQUA_BIN:-$CARGO_TARGET_DIR/debug/xqua}"
REGISTRY_BIN="$CARGO_TARGET_DIR/debug/registry-fixture"
SERVER_PID=""

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

fail() {
  echo "e2e-toolchain: FAIL: $*" >&2
  exit 1
}

pass() {
  echo "e2e-toolchain: ok: $*"
}

sha256_file() {
  sha256sum "$1" | cut -d' ' -f1
}

index_path() {
  python3 - "$1" <<'PY'
import sys
name = sys.argv[1].lower()
n = len(name)
if n == 1:
    print(f"1/{name}")
elif n == 2:
    print(f"2/{name}")
elif n == 3:
    print(f"3/{name[0]}/{name}")
else:
    print(f"{name[:2]}/{name[2:4]}/{name}")
PY
}

pick_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

start_server() {
  local root="$1"
  local log="$2"
  PORT="$(pick_port)"
  "$REGISTRY_BIN" --root "$root" --addr "127.0.0.1:$PORT" --log "$log" \
    >"$HOME_ROOT/registry-server.out" 2>&1 &
  SERVER_PID=$!
  local tries=0
  # Any HTTP response (including 404) means the listener is up.
  while ! curl -s -o /dev/null "http://127.0.0.1:$PORT/config.json" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -gt 200 ]; then
      fail "fixture registry did not start"
    fi
    sleep 0.05
  done
}

stop_server() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
}

# make_crate NAME VERSION ROOT
make_crate() {
  local name="$1" version="$2" root="$3"
  local tmp
  tmp="$(mktemp -d "$HOME_ROOT/mk.XXXXXX")"
  mkdir -p "$root/crates/$name/$version"
  mkdir -p "$tmp/$name-$version/src"
  printf 'pub fn %s() {}\n' "$name" >"$tmp/$name-$version/src/lib.rs"
  tar -czf "$root/crates/$name/$version/download" -C "$tmp" "$name-$version"
  rm -rf "$tmp"
}

# write_index ROOT NAME VERSION CHECKSUM YANKED
write_index() {
  local root="$1" name="$2" version="$3" checksum="$4" yanked="$5"
  local path
  path="$(index_path "$name")"
  mkdir -p "$root/$(dirname "$path")"
  printf '{"name":"%s","vers":"%s","deps":[],"cksum":"%s","features":{},"yanked":%s}\n' \
    "$name" "$version" "$checksum" "$yanked" >"$root/$path"
}

# write_workspace DIR NAME VERSION CHECKSUM
write_workspace() {
  local dir="$1" name="$2" version="$3" checksum="$4"
  mkdir -p "$dir/app/src"
  cat >"$dir/Cargo.toml" <<'EOF'
[workspace]
resolver = "2"
members = ["app"]
EOF
  cat >"$dir/app/Cargo.toml" <<EOF
[package]
name = "app"
version = "0.1.0"
edition = "2021"
[lib]
path = "src/lib.rs"
[dependencies]
$name = "=$version"
EOF
  : >"$dir/app/src/lib.rs"
  cat >"$dir/Cargo.lock" <<EOF
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "$name"
version = "$version"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "$checksum"

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "$name",
]
EOF
}

fetch_code() {
  local out
  out="$("$XQUA" fetch "$@" --json 2>&1)" && { echo "$out"; return 0; }
  local code=$?
  echo "$out"
  return "$code"
}

echo "e2e-toolchain: building xqua and the fixture registry"
(cd "$ROOT" && cargo build -p xqua-cli -p xqua-test-support) >"$HOME_ROOT/build.log" 2>&1 \
  || { cat "$HOME_ROOT/build.log" >&2; fail "cargo build"; }
[ -x "$XQUA" ] || fail "xqua binary missing"
[ -x "$REGISTRY_BIN" ] || fail "registry-fixture binary missing"

if [ "$SLICE" = "lock" ]; then
# --- Step 1: fixture workspace and registry under the home. ----------------
REG="$HOME_ROOT/registry-fixture"
WS="$HOME_ROOT/ws"
mkdir -p "$REG/crates/alpha/1.0.0"
make_crate alpha 1.0.0 "$REG"
ALPHA_SHA="$(sha256_file "$REG/crates/alpha/1.0.0/download")"
write_index "$REG" alpha 1.0.0 "$ALPHA_SHA" false
write_workspace "$WS" alpha 1.0.0 "$ALPHA_SHA"
printf '{"dl":"http://127.0.0.1:PORT_PLACEHOLDER/crates"}' >"$REG/config.json"
cat >"$HOME_ROOT/config.toml" <<'EOF'
[gc]
budget_bytes = 10737418240
grace_secs = 0
[registry]
retries = 2
EOF

WS_FILES_BEFORE="$(find "$WS" -type f | sort)"
LOCK_SHA_BEFORE="$(sha256_file "$WS/Cargo.lock")"

# --- Step 2: fetch the crate. ---------------------------------------------
start_server "$REG" "$HOME_ROOT/requests.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$REG/config.json"
OUT="$(fetch_code --manifest-path "$WS/Cargo.toml" --registry "http://127.0.0.1:$PORT/")" \
  || fail "first fetch: $OUT"
echo "$OUT" | grep -q '"downloaded":1' || fail "first fetch downloaded nothing: $OUT"
[ "$(find "$HOME_ROOT/pkgs" -type f | wc -l)" -eq 1 ] || fail "expected one package record"
grep -q '"root"' <<<"$OUT" || fail "fetch output has no root"
[ "$(find "$HOME_ROOT/state/roots" -name 'fetch-*' | wc -l)" -eq 1 ] || fail "no fetch root"
[ "$(find "$HOME_ROOT/cas/blobs" -type f | wc -l)" -ge 1 ] || fail "no blobs materialized"
[ "$(find "$HOME_ROOT/cas/trees" -type f | wc -l)" -ge 1 ] || fail "no trees materialized"
pass "fetch wrote records, blobs, trees, and one fetch root"

# --- Step 3: second fetch makes no request; offline succeeds; miss refuses. -
: >"$HOME_ROOT/requests.log"
OUT="$(fetch_code --manifest-path "$WS/Cargo.toml" --registry "http://127.0.0.1:$PORT/")" \
  || fail "second fetch: $OUT"
echo "$OUT" | grep -q '"cached":true' || fail "second fetch was not cached: $OUT"
[ ! -s "$HOME_ROOT/requests.log" ] || fail "a cached fetch made a request"
stop_server
OUT="$(fetch_code --manifest-path "$WS/Cargo.toml" --offline)" \
  || fail "offline cached fetch: $OUT"
# A lock naming an unfetched crate is an offline miss.
BETA_WS="$HOME_ROOT/ws-beta"
BETA_SHA="$(sha256_file "$REG/crates/alpha/1.0.0/download")"
write_workspace "$BETA_WS" beta 2.0.0 "$BETA_SHA"
set +e
OUT="$(fetch_code --manifest-path "$BETA_WS/Cargo.toml" --offline)"
CODE=$?
set -e
[ "$CODE" -eq 2 ] || fail "offline miss exited $CODE: $OUT"
echo "$OUT" | grep -q 'registry.offline_miss' || fail "offline miss code: $OUT"
pass "cache hit, offline hit, and offline miss"

# --- Step 4: lock serialization on the corpus and a git fixture. ------------
# This repository's own lock and every cargo-generated fixture are mandatory:
# a missing file fails. Other repositories' locks are opt-in through
# XQUA_LOCK_CORPUS=<dir or Cargo.lock>[:<...>] and are never skipped silently.
check_corpus_lock() {
  name="$1"
  lock="$2"
  [ -f "$lock" ] || fail "corpus $name: $lock is not a file"
  dir="$HOME_ROOT/corpus/$name"
  mkdir -p "$dir"
  printf '[workspace]\nresolver = "2"\nmembers = []\n' >"$dir/Cargo.toml"
  cp "$lock" "$dir/Cargo.lock"
  "$XQUA" lock --check --manifest-path "$dir" >/dev/null 2>&1 \
    || fail "lock --check on the $name corpus"
  sha_before="$(sha256_file "$dir/Cargo.lock")"
  "$XQUA" lock --manifest-path "$dir" >/dev/null 2>&1 || fail "lock rewrite on $name"
  sha_after="$(sha256_file "$dir/Cargo.lock")"
  [ "$sha_before" = "$sha_after" ] || fail "lock rewrite changed $name bytes"
}
check_corpus_lock xqua "$ROOT/Cargo.lock"
FIXTURES="$ROOT/crates/xqua-test-support/fixtures/lock"
for name in v3-registry v3-git-hash v4-git-hash v4-two-sources v4-patch-unused \
  v4-multi-version v4-single-package; do
  check_corpus_lock "fixture-$name" "$FIXTURES/$name/Cargo.lock"
done
if [ -n "${XQUA_LOCK_CORPUS:-}" ]; then
  index=0
  old_ifs="$IFS"
  IFS=':'
  for entry in $XQUA_LOCK_CORPUS; do
    IFS="$old_ifs"
    [ -n "$entry" ] || continue
    if [ -d "$entry" ]; then entry="$entry/Cargo.lock"; fi
    index=$((index + 1))
    check_corpus_lock "external-$index" "$entry"
    echo "e2e-toolchain: external corpus ok: $entry"
  done
  IFS="$old_ifs"
  [ "$index" -gt 0 ] || fail "XQUA_LOCK_CORPUS is set but names no lockfile"
else
  echo "e2e-toolchain: NOTICE: XQUA_LOCK_CORPUS is unset; the external Cargo.lock corpus was NOT checked"
fi
GIT_FIXTURE="$ROOT/crates/xqua-test-support/fixtures/lock/v4-git-hash/Cargo.lock"
GIT_DIR="$HOME_ROOT/corpus/git"
mkdir -p "$GIT_DIR"
printf '[workspace]\nresolver = "2"\nmembers = []\n' >"$GIT_DIR/Cargo.toml"
cp "$GIT_FIXTURE" "$GIT_DIR/Cargo.lock"
"$XQUA" lock --check --manifest-path "$GIT_DIR" >/dev/null 2>&1 \
  || fail "git fixture did not round trip"
set +e
OUT="$("$XQUA" fetch --manifest-path "$GIT_DIR" --json 2>&1)"
CODE=$?
set -e
[ "$CODE" -eq 2 ] || fail "fetch accepted a git lock (exit $CODE): $OUT"
echo "$OUT" | grep -q 'lock.git_source_unsupported' || fail "git refusal code: $OUT"
[ "$(sha256_file "$WS/Cargo.lock")" = "$LOCK_SHA_BEFORE" ] || fail "xqua lock changed the workspace lock"
pass "corpus locks round trip; git lock refuses on fetch"

# --- Step 5: toolchain adoption. -------------------------------------------
TC_WS="$HOME_ROOT/tc"
mkdir -p "$TC_WS"
printf '[workspace]\nresolver = "2"\nmembers = []\n' >"$TC_WS/Cargo.toml"
cat >"$TC_WS/rust-toolchain.toml" <<EOF
[toolchain]
channel = "$RUSTUP_TOOLCHAIN"
EOF
"$XQUA" toolchain resolve --manifest-path "$TC_WS" >/dev/null 2>&1 \
  || fail "toolchain resolve"
# xqua.lock is a workspace file; the home holds only the rank-22 lock file.
[ -f "$TC_WS/xqua.lock" ] || fail "toolchain resolve wrote no xqua.lock at the workspace root"
[ ! -e "$HOME_ROOT/xqua.lock" ] || fail "toolchain resolve wrote xqua.lock into the home"
[ -f "$HOME_ROOT/state/xqua-lock.lock" ] || fail "the rank-22 lock file is not in the home"
grep -q "$RUSTUP_TOOLCHAIN" "$TC_WS/xqua.lock" || fail "xqua.lock has no channel"
"$XQUA" toolchain resolve --locked --manifest-path "$TC_WS" >/dev/null 2>&1 \
  || fail "locked toolchain resolve"
# A path toolchain is adopted.
PATH_TC="$HOME_ROOT/tc-path"
mkdir -p "$PATH_TC/bin"
RUSTC_REAL="$(rustup which rustc --toolchain "$RUSTUP_TOOLCHAIN")"
CARGO_REAL="$(rustup which cargo --toolchain "$RUSTUP_TOOLCHAIN")"
ln -sf "$RUSTC_REAL" "$PATH_TC/bin/rustc"
ln -sf "$CARGO_REAL" "$PATH_TC/bin/cargo"
cat >"$TC_WS/rust-toolchain.toml" <<EOF
[toolchain]
path = "$PATH_TC"
EOF
"$XQUA" toolchain resolve --manifest-path "$TC_WS" >/dev/null 2>&1 \
  || fail "path toolchain resolve"
grep -q 'source = "path"' "$TC_WS/xqua.lock" || fail "path source not recorded"
cat >"$TC_WS/rust-toolchain.toml" <<'EOF'
[toolchain]
channel = "9.9.9-x86_64-unknown-linux-gnu"
EOF
set +e
"$XQUA" toolchain resolve --manifest-path "$TC_WS" >/dev/null 2>&1
CODE=$?
set -e
[ "$CODE" -eq 2 ] || fail "missing toolchain exited $CODE"
pass "toolchain rustup and path adoption; missing channel exits 2"

# --- Step 6: negative network and crate cases. -----------------------------
# A non-loopback http registry is refused before any request.
set +e
OUT="$("$XQUA" fetch --manifest-path "$WS/Cargo.toml" --registry "http://example.com/" --json 2>&1)"
CODE=$?
set -e
[ "$CODE" -eq 2 ] || fail "http registry exited $CODE"
echo "$OUT" | grep -q 'registry.tls_required' || fail "http registry code: $OUT"

REG2="$HOME_ROOT/registry-two"
WS2="$HOME_ROOT/ws-two"
mkdir -p "$REG2"
# Redirect index: a sidecar makes a 302 to another host.
mkdir -p "$REG2/ze/ta"
printf 'https://evil.example/index\n' >"$REG2/ze/ta/zeta.location"
# Tampered crate: the index checksum describes the original, the served file is altered.
mkdir -p "$REG2/crates/delta/1.0.0"
make_crate delta 1.0.0 "$REG2"
DELTA_SHA="$(sha256_file "$REG2/crates/delta/1.0.0/download")"
write_index "$REG2" delta 1.0.0 "$DELTA_SHA" false
printf 'tampered\n' >>"$REG2/crates/delta/1.0.0/download"
# Yanked locked crate.
mkdir -p "$REG2/crates/epsilon/1.0.0"
make_crate epsilon 1.0.0 "$REG2"
EPSILON_SHA="$(sha256_file "$REG2/crates/epsilon/1.0.0/download")"
write_index "$REG2" epsilon 1.0.0 "$EPSILON_SHA" true
# A new loopback port shares the cache host name, so drop the old config.
rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
start_server "$REG2" "$HOME_ROOT/requests-two.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$REG2/config.json"
write_workspace "$WS2" zeta 1.0.0 "$(printf '0%.0s' $(seq 1 64))"
set +e
OUT="$(fetch_code --manifest-path "$WS2/Cargo.toml" --registry "http://127.0.0.1:$PORT/")"
CODE=$?
set -e
[ "$CODE" -eq 2 ] || fail "cross-host redirect exited $CODE: $OUT"
echo "$OUT" | grep -q 'registry.redirect_refused' || fail "redirect code: $OUT"
write_workspace "$WS2" delta 1.0.0 "$DELTA_SHA"
set +e
OUT="$(fetch_code --manifest-path "$WS2/Cargo.toml" --registry "http://127.0.0.1:$PORT/")"
CODE=$?
set -e
[ "$CODE" -eq 4 ] || fail "tampered crate exited $CODE: $OUT"
echo "$OUT" | grep -q 'registry.checksum_mismatch' || fail "tampered code: $OUT"
write_workspace "$WS2" epsilon 1.0.0 "$EPSILON_SHA"
OUT="$(fetch_code --manifest-path "$WS2/Cargo.toml" --registry "http://127.0.0.1:$PORT/")" \
  || fail "yanked locked crate: $OUT"
"$XQUA" events --json | grep -q 'fetch.yanked' || fail "no fetch.yanked event"
stop_server
pass "non-loopback http, redirect, tampered crate, and yanked policy"

# --- Step 7: verify and GC. ------------------------------------------------
"$XQUA" store verify --all >/dev/null 2>&1 || fail "store verify --all"
BLOBS_BEFORE="$(find "$HOME_ROOT/cas/blobs" -type f | wc -l)"
"$XQUA" store gc >/dev/null 2>&1 || fail "store gc"
BLOBS_AFTER="$(find "$HOME_ROOT/cas/blobs" -type f | wc -l)"
[ "$BLOBS_BEFORE" -eq "$BLOBS_AFTER" ] || fail "GC collected a rooted tree"
# A --no-retain fetch is collectable.
REG3="$HOME_ROOT/registry-three"
WS3="$HOME_ROOT/ws-three"
mkdir -p "$REG3"
make_crate omega 1.0.0 "$REG3"
OMEGA_SHA="$(sha256_file "$REG3/crates/omega/1.0.0/download")"
write_index "$REG3" omega 1.0.0 "$OMEGA_SHA" false
rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
start_server "$REG3" "$HOME_ROOT/requests-three.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$REG3/config.json"
write_workspace "$WS3" omega 1.0.0 "$OMEGA_SHA"
"$XQUA" fetch --manifest-path "$WS3/Cargo.toml" --registry "http://127.0.0.1:$PORT/" --no-retain \
  >/dev/null 2>&1 || fail "no-retain fetch"
OMEGA_TREE="$(python3 - "$HOME_ROOT/pkgs" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for path in root.glob("*/*"):
    data = json.loads(path.read_text())
    if data["name"] == "omega":
        print(data["tree"])
PY
)"
[ -n "$OMEGA_TREE" ] || fail "no omega record"
stop_server
sleep 0.05
"$XQUA" store gc >/dev/null 2>&1 || fail "second store gc"
OMEGA_TREE_PATH="$HOME_ROOT/cas/trees/${OMEGA_TREE:0:2}/${OMEGA_TREE:2:2}/$OMEGA_TREE"
[ ! -e "$OMEGA_TREE_PATH" ] || fail "--no-retain tree was not collected"
pass "verify passes; GC keeps rooted trees and collects --no-retain"

# --- Step 8: no writes outside the home. -----------------------------------
WS_FILES_AFTER="$(find "$WS" -type f | sort)"
[ "$WS_FILES_BEFORE" = "$WS_FILES_AFTER" ] || fail "fetch wrote into the fixture workspace"
[ "$(sha256_file "$WS/Cargo.lock")" = "$LOCK_SHA_BEFORE" ] || fail "fetch rewrote Cargo.lock"
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  [ -z "$(git -C "$ROOT" status --short)" ] || fail "the e2e dirtied the repository"
fi
pass "no writes outside XQUA_HOME and the fixture workspace"

touch "$HOME_ROOT/.e2e-lock-passed"
echo "e2e-toolchain: slice lock PASSED"
exit 0
fi

# ===========================================================================
# Slice bridge: the --via cargo bridge. Its helpers also serve the engine slice.
# ===========================================================================
B="$HOME_ROOT/$SLICE"
[ ! -e "$B" ] || fail "$B already exists"
mkdir -p "$B"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_OPTIONAL_LOCKS=0
unset RUSTC_WORKSPACE_WRAPPER RUSTFLAGS XQUA_IN_ACTION
GIT_ID=(-c user.name=E2E -c user.email=e2e@example.com)
cat >"$HOME_ROOT/config.toml" <<'CONF'
[gc]
budget_bytes = 10737418240
grace_secs = 0
[daemon]
enabled = false
CONF

# bridge DIR ARGS...: run xqua in DIR (RUSTC_WRAPPER stays exported, so the
# bridge must drop it); stdout to
# $B/out.json, stderr to $B/err.log; sets CODE.
bridge() {
  local dir="$1"
  shift
  set +e
  (cd "$dir" && "$XQUA" "$@") >"$B/out.json" 2>"$B/err.log"
  CODE=$?
  set -e
}
jq_out() {
  python3 - "$B/out.json" "$1" <<'PY'
import json, sys
value = json.load(open(sys.argv[1]))
for part in sys.argv[2].split("."):
    value = value.get(part) if isinstance(value, dict) else None
if value is None:
    print("")
elif isinstance(value, bool):
    print("true" if value else "false")
elif isinstance(value, (dict, list)):
    print(json.dumps(value))
else:
    print(value)
PY
}
expect_ok() {
  [ "$CODE" -eq 0 ] || { cat "$B/out.json" "$B/err.log" >&2; fail "$1 exited $CODE"; }
}
expect_code() {
  local want="$1" what="$2"
  [ "$CODE" -ne 0 ] || fail "$what was not refused"
  grep -q "\"code\":\"$want\"" "$B/out.json" \
    || { cat "$B/out.json" "$B/err.log" >&2; fail "$what: expected $want"; }
}

# make_reg_crate NAME VERSION LIB [BUILD_RS]: a registry crate with a manifest.
make_reg_crate() {
  local name="$1" version="$2" lib="$3" build_rs="${4:-}"
  local tmp="$B/mk/$name-$version"
  mkdir -p "$tmp/src" "$BREG/crates/$name/$version"
  printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n' "$name" "$version" >"$tmp/Cargo.toml"
  printf '%s\n' "$lib" >"$tmp/src/lib.rs"
  [ -z "$build_rs" ] || printf '%s\n' "$build_rs" >"$tmp/build.rs"
  tar -czf "$BREG/crates/$name/$version/download" -C "$B/mk" "$name-$version"
  write_index "$BREG" "$name" "$version" "$(sha256_file "$BREG/crates/$name/$version/download")" false
}

# write_bridge_ws DIR [EXTRA_CRATE]: path crates app and util plus alpha.
write_bridge_ws() {
  local dir="$1" extra="${2:-}"
  mkdir -p "$dir/app/src" "$dir/util/src"
  printf '[workspace]\nresolver = "2"\nmembers = ["app", "util"]\n' >"$dir/Cargo.toml"
  {
    printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nalpha = "=1.0.0"\n'
    [ -z "$extra" ] || printf '%s = "=0.1.0"\n' "$extra"
    printf 'util = { path = "../util" }\n'
  } >"$dir/app/Cargo.toml"
  printf 'fn main() { println!("{} {}", alpha::alpha(), util::util()); }\n' >"$dir/app/src/main.rs"
  printf '[package]\nname = "util"\nversion = "0.1.0"\nedition = "2021"\n' >"$dir/util/Cargo.toml"
  printf 'pub fn util() -> &%sstatic str { "util-v1" }\n#[cfg(test)]\nmod t { #[test] fn ok() { assert_eq!(super::util(), "util-v1"); } }\n' "'" >"$dir/util/src/lib.rs"
  {
    printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n'
    printf '[[package]]\nname = "alpha"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n\n' \
      "$(sha256_file "$BREG/crates/alpha/1.0.0/download")"
    printf '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "alpha",\n'
    [ -z "$extra" ] || printf ' "%s",\n' "$extra"
    printf ' "util",\n]\n\n'
    if [ -n "$extra" ]; then
      printf '[[package]]\nname = "%s"\nversion = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n\n' \
        "$extra" "$(sha256_file "$BREG/crates/$extra/0.1.0/download")"
    fi
    printf '[[package]]\nname = "util"\nversion = "0.1.0"\n'
  } >"$dir/Cargo.lock"
  "$XQUA" lock --manifest-path "$dir" >/dev/null 2>&1 || fail "canonicalize the fixture lock"
  printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$dir/rust-toolchain.toml"
  printf '/target\n' >"$dir/.gitignore"
}

if [ "$SLICE" = "bridge" ]; then
# --- bridge step 1: registry, fixture repository, fetch. ------------------------
BREG="$B/registry"
mkdir -p "$BREG"
make_reg_crate alpha 1.0.0 'pub fn alpha() -> &'"'"'static str { "alpha" }'
make_reg_crate depw 0.1.0 'pub fn depw() {}' \
  'fn main() { let d = std::env::var("CARGO_MANIFEST_DIR").unwrap(); std::fs::write(std::path::Path::new(&d).join("generated.rs"), "").unwrap(); }'
BWS="$B/repo"
write_bridge_ws "$BWS"
git -C "$BWS" init -q -b main
git -C "$BWS" add -A
git -C "$BWS" "${GIT_ID[@]}" commit -q -m init
# The lock slice cached another alpha for the same loopback host name.
rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
rm -rf "$HOME_ROOT/registry/index/127.0.0.1"
start_server "$BREG" "$B/requests.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$BREG/config.json"
"$XQUA" fetch --manifest-path "$BWS/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
  || { cat "$B/fetch.log" >&2; fail "bridge fetch"; }
pass "bridge fixture repository fetched"

# --- bridge step 2: plain checkout and two session worktrees. -------------------
REPO_ID="$("$XQUA" repo add "$BWS" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["repo_id"])')"
XWS="$B/xws"
"$XQUA" workspace init "$XWS" --name xwsbridge >/dev/null 2>&1 || fail "workspace init"
cat >"$XWS/xqua.toml" <<TOML
[workspace]
schema = 1
name = "xwsbridge"
members = [{ repo = "$REPO_ID", pin = "main" }]

[sessions]
landing = "gated"

[gates]
required = []

[[gates.checks]]
name = "bridge"
argv = ["xqua", "build", "--via", "cargo", "-v"]
TOML
new_session() {
  (cd "$XWS" && "$XQUA" session new --workspace xwsbridge --repo repo --slug "$1" --json) >"$B/session.json" \
    || fail "session new $1"
  SID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["id"])' "$B/session.json")"
  SWT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["repos"][0]["worktree"])' "$B/session.json")"
  (cd "$SWT" && "$XQUA" session open "$SID") >/dev/null 2>&1 || fail "session open $1"
}
new_session s1
SID1="$SID"
WT1="$SWT"
new_session s2
SID2="$SID"
WT2="$SWT"
bridge "$BWS" build --json --via cargo
expect_ok "plain checkout build"
jq_out data.receipt.rustc_vv | grep -q 'release: 1.97.1' || fail "receipt rustc -vV"
jq_out data.receipt.cargo_v | grep -q '^cargo 1.97.1' || fail "receipt cargo -V"
[ "$(jq_out data.receipt.cargo_net_offline)" = "true" ] || fail "receipt cargo_net_offline"
VENDOR_MS="$(jq_out data.receipt.vendor_verify_ms)"
bridge "$WT1" build --in "$SID1" --json --via cargo
expect_ok "session s1 build"
bridge "$WT2" build --in "$SID2" --json --via cargo
expect_ok "session s2 build"
for root in "$BWS" "$WT1" "$WT2"; do
  [ "$("$root/target/debug/app")" = "alpha util-v1" ] || fail "artifact in $root"
done
[ "$(ls "$HOME_ROOT/build/cargo/dirs" | wc -l)" -eq 3 ] || fail "expected three build dirs"
# Only --via cargo writes build/vendor/dirs, one directory per lock. The native
# engine has one directory per crate in build/vendor/c.
[ "$(ls "$HOME_ROOT/build/vendor/dirs" | wc -l)" -eq 1 ] || fail "expected one vendor dir"
VDIR="$(ls -d "$HOME_ROOT"/build/vendor/dirs/*)"
[ -z "$(find "$VDIR" -mindepth 1 -perm /222 | head -1)" ] || fail "vendor dir has a writable entry"
python3 - "$VDIR" <<'PY' || fail "vendor checksums"
import hashlib, json, pathlib, sys
for pkg in pathlib.Path(sys.argv[1]).iterdir():
    if not pkg.is_dir():
        continue
    sums = json.loads((pkg / ".cargo-checksum.json").read_text())
    for rel, digest in sums["files"].items():
        assert hashlib.sha256((pkg / rel).read_bytes()).hexdigest() == digest, rel
PY
pass "three checkouts, three build dirs, one read-only vendor dir (verify ${VENDOR_MS} ms)"

# --- bridge step 3: rerun executes and cargo reports Fresh. ---------------------
bridge "$BWS" build --json --via cargo -v
expect_ok "rerun"
[ "$(jq_out data.replayed)" = "false" ] || fail "rerun replayed"
grep -q 'Fresh util' "$B/err.log" || fail "rerun did not run cargo"
pass "rerun executed and cargo reported Fresh"

# --- bridge step 4: offline. ----------------------------------------------------
: >"$B/requests.log"
if unshare -n -r true 2>/dev/null; then
  set +e
  (cd "$BWS" && unshare -n -r "$XQUA" build --json --via cargo) \
    >"$B/out.json" 2>"$B/err.log"
  CODE=$?
  set -e
  expect_ok "build under unshare -n -r"
  OFFLINE_MODE="unshare -n -r"
else
  bridge "$BWS" build --json --via cargo
  expect_ok "offline fallback build"
  OFFLINE_MODE="request counter"
fi
[ ! -s "$B/requests.log" ] || fail "the bridge contacted the registry"
pass "offline build ($OFFLINE_MODE)"

# --- bridge step 5: recorder oracle on a copy of the fixture. -------------------
ORACLE="$B/oracle/ws"
mkdir -p "$B/oracle"
cp -a "$BWS" "$ORACLE"
rm -rf "$ORACLE/target"
(cd "$ROOT" && XQUA_BRIDGE_CORPUS="$ORACLE" XQUA_BRIDGE_CORPUS_HOME="$HOME_ROOT" \
  cargo test -q -p xqua-cli --test cargo_bridge -- --ignored --exact corpus_oracle --nocapture) \
  >"$B/oracle.log" 2>&1 || { cat "$B/oracle.log" >&2; fail "recorder oracle"; }
grep -q 'equal=true' "$B/oracle.log" || fail "oracle did not compare"
pass "recorder oracle: $(grep 'corpus oracle' "$B/oracle.log")"

# --- bridge step 6: negative fixtures. ------------------------------------------
NEG="$B/neg"
neg_reset() {
  rm -rf "$NEG" "$B/.cargo"
  cp -a "$BWS" "$NEG"
  rm -rf "$NEG/target" "$NEG/.git"
}
neg_reset
python3 - "$NEG/Cargo.lock" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read().replace('[[package]]\nname = "util"', '[[package]]\nname = "gitdep"\nversion = "0.1.0"\nsource = "git+https://example.com/gitdep?rev=abc#0123456789abcdef0123456789abcdef01234567"\n\n[[package]]\nname = "util"')
open(p, "w").write(s)
PY
bridge "$NEG" build --json --via cargo
expect_code conformance.git_dependency "git dependency"
neg_reset
printf '\n[patch.crates-io]\nalpha = { path = "util" }\n' >>"$NEG/Cargo.toml"
bridge "$NEG" build --json --via cargo
expect_code conformance.patch "[patch]"
neg_reset
printf '\n[replace]\n"alpha:1.0.0" = { path = "util" }\n' >>"$NEG/Cargo.toml"
bridge "$NEG" build --json --via cargo
expect_code conformance.replace "[replace]"
neg_reset
sed -i 's#registry+https://github.com/rust-lang/crates.io-index#registry+https://example.com/other-index#' "$NEG/Cargo.lock"
bridge "$NEG" build --json --via cargo
expect_code conformance.alternate_registry "alternate registry"
neg_reset
cp -a "$NEG/util" "$B/outside-util"
sed -i 's#path = "../util"#path = "../../outside-util"#' "$NEG/app/Cargo.toml"
bridge "$NEG" build --json --via cargo
expect_code conformance.external_path_dependency "external path"
for entry in \
  'source.crates-io|[source.crates-io]\nreplace-with = "m"' \
  'registries|[registries.r]\nindex = "sparse+https://example.com/"' \
  'patch|[patch.crates-io]\nalpha = { path = "x" }' \
  'paths|paths = ["x"]' \
  'include|include = ["x.toml"]' \
  'unstable|[unstable]\nbuild-std = ["core"]' \
  'build.rustc|[build]\nrustc = "/bin/false"' \
  'build.rustc-wrapper|[build]\nrustc-wrapper = "sccache"' \
  'build.rustc-workspace-wrapper|[build]\nrustc-workspace-wrapper = "x"' \
  'build.rustdoc|[build]\nrustdoc = "x"' \
  'build.target|[build]\ntarget = "wasm32-unknown-unknown"' \
  'target.runner|[target.x86_64-unknown-linux-gnu]\nrunner = "x"' \
  'env.force|[env]\nX = { value = "1", force = true }' \
  'alias.build|[alias]\nbuild = "check"' \
  'alias.shell|[alias]\nhi = "!echo hi"'; do
  key="${entry%%|*}"
  body="${entry#*|}"
  for where in worktree ancestor; do
    neg_reset
    if [ "$where" = worktree ]; then cfg="$NEG/.cargo/config.toml"; else cfg="$B/.cargo/config.toml"; fi
    mkdir -p "$(dirname "$cfg")"
    printf '%b\n' "$body" >"$cfg"
    bridge "$NEG" build --json --via cargo
    expect_code conformance.config_refused "config $key in the $where"
  done
done
neg_reset
for form in "--config x=1" "--config=x=1" "--target-dir t" "--target-dir=t" \
  "--manifest-path app/Cargo.toml" "--manifest-path=app/Cargo.toml" "-Zbuild-std" "+nightly" \
  "--target x86_64-unknown-linux-gnu --target wasm32-unknown-unknown"; do
  # shellcheck disable=SC2086
  bridge "$NEG" build --json --via cargo $form
  expect_code conformance.argv_refused "argv $form"
done
bridge "$NEG" test --json --via cargo -- --config x=1
grep -q 'argv_refused' "$B/out.json" && fail "a form after -- was refused"
MISS="$B/miss"
neg_reset
mv "$NEG" "$MISS"
sed -i 's/^alpha = "=1.0.0"$/alpha = "=1.0.0"\nzzmissing = "=9.9.9"/' "$MISS/app/Cargo.toml"
python3 - "$MISS/Cargo.lock" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read().replace(' "util",\n]', ' "util",\n "zzmissing",\n]')
s += '\n[[package]]\nname = "zzmissing"\nversion = "9.9.9"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "' + "0" * 64 + '"\n'
open(p, "w").write(s)
PY
"$XQUA" lock --manifest-path "$MISS" >/dev/null 2>&1 || fail "canonicalize the miss lock"
bridge "$MISS" build --json --via cargo
expect_code conformance.sources_missing "missing fetch"
neg_reset
printf 'version = 1\n\n[[toolchain.rust]]\nhost = "x86_64-unknown-linux-gnu"\nchannel = "1.97.1"\nrelease = "1.97.1"\ncommit_hash = "0000000000000000000000000000000000000000"\ncargo_version = "cargo 1.97.1 (c980f4866 2026-06-30)"\nsource = "rustup"\n' >"$NEG/xqua.lock"
bridge "$NEG" build --json --via cargo
expect_code toolchain.pin_stale "stale pin"
neg_reset
set +e
(cd "$NEG" && XQUA_IN_ACTION=1 "$XQUA" build --json --via cargo) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code conformance.nested_bridge "nested bridge"
VW="$B/vendor-write"
write_bridge_ws "$VW" depw
"$XQUA" fetch --manifest-path "$VW/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
  || { cat "$B/fetch.log" >&2; fail "fetch depw"; }
bridge "$VW" build --json --via cargo
[ "$CODE" -eq 101 ] || fail "source-writing build script exited $CODE"
[ "$(jq_out data.diagnosis)" = "conformance.vendor_write" ] || fail "vendor_write diagnosis"
grep -q 'error\[conformance.vendor_write\]' "$B/err.log" || fail "vendor_write stderr"
stop_server
rm -rf "$B/.cargo"
pass "negative fixtures refused by name"

# --- bridge step 7: gates. ------------------------------------------------------
FAKE="$B/fake-bin"
mkdir -p "$FAKE"
printf '#!/bin/sh\ntouch %s\nexit 3\n' "$B/child-xqua" >"$FAKE/xqua"
chmod +x "$FAKE/xqua"
set +e
(cd "$WT1" && PATH="$FAKE:$PATH" "$XQUA" run --gate bridge --in "$SID1" --json -- xqua build --via cargo -v) \
  >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_ok "bridge gate"
[ ! -e "$B/child-xqua" ] || fail "the gate spawned a child xqua"
grep -q 'Compiling util' "$B/err.log" || fail "the gate did not recompile util"
grep -q 'Fresh alpha' "$B/err.log" || fail "the gate recompiled alpha"
"$XQUA" evidence ls --session "$SID1" --kind gate --json >"$B/gates.json"
GATE_ID="$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["data"]["records"]; print(r[0]["id"] if len(r) == 1 else "")' "$B/gates.json")"
[ -n "$GATE_ID" ] || fail "expected one gate evidence record"
"$XQUA" evidence show "$GATE_ID" --json >"$B/gate.json"
python3 - "$B/gate.json" <<'PY' || fail "gate evidence body"
import json, sys
body = json.load(open(sys.argv[1]))["data"]["body"]
assert body["body"]["gate_name"] == "bridge", body
assert body["body"]["exit"] == 0
assert body["body"]["input_tree"] == body["body"]["commit_tree"]
assert body["command"]["argv"][0] == "cargo", body["command"]
PY
# A build script that edits a tracked file mid-run.
printf 'fn main() { let d = std::env::var("CARGO_MANIFEST_DIR").unwrap(); std::fs::write(std::path::Path::new(&d).join("stamp.txt"), "changed").unwrap(); }\n' \
  >"$WT2/util/build.rs"
printf 'original\n' >"$WT2/util/stamp.txt"
git -C "$WT2" add -A
git -C "$WT2" "${GIT_ID[@]}" commit -q -m stamp
set +e
(cd "$WT2" && "$XQUA" run --gate bridge --in "$SID2" --json -- xqua build --via cargo -v) \
  >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code gate.tree_changed "tree-changing gate"
"$XQUA" evidence ls --session "$SID2" --kind gate --json >"$B/gates2.json"
python3 -c 'import json,sys; sys.exit(0 if not json.load(open(sys.argv[1]))["data"]["records"] else 1)' "$B/gates2.json" \
  || fail "a tree-changing gate sealed evidence"
git -C "$WT2" checkout -q -- util/stamp.txt
pass "bridge gate in process; tree change refused"

# --- bridge step 8: tamper one vendor file. -------------------------------------
LIB="$VDIR/alpha-1.0.0/src/lib.rs"
chmod u+w "$(dirname "$LIB")" "$LIB"
printf '// tampered\n' >>"$LIB"
bridge "$BWS" build --json --via cargo
expect_ok "build after tamper"
"$XQUA" events --json | grep -q '"vendor.repaired"' || fail "no vendor.repaired event"
[ -z "$(find "$VDIR" -mindepth 1 -perm /222 | head -1)" ] || fail "repaired vendor dir is writable"
pass "tampered vendor file trashed and rematerialized"

# --- bridge step 9: GC. ---------------------------------------------------------
GONE="$B/gone"
cp -a "$BWS" "$GONE"
rm -rf "$GONE/target" "$GONE/.git"
bridge "$GONE" build --json --via cargo
expect_ok "build in a checkout to release"
GONE_KEY="$(jq_out data.buildkey)"
rm -rf "$GONE"
bridge "$BWS" build --json --via cargo
expect_ok "build after release"
[ ! -e "$HOME_ROOT/build/cargo/dirs/$GONE_KEY" ] || fail "released build dir kept"
WT1_KEY="$(python3 - "$HOME_ROOT/build/cargo/owners" "$WT1" <<'PY'
import json, os, pathlib, sys
for p in pathlib.Path(sys.argv[1]).glob("*.json"):
    o = json.loads(p.read_text())
    if os.path.realpath(o["root"]) == os.path.realpath(sys.argv[2]):
        print(p.stem)
PY
)"
[ -n "$WT1_KEY" ] || fail "no owner for s1"
DIRS_BEFORE="$(ls "$HOME_ROOT/build/cargo/dirs" | wc -l)"
cp "$HOME_ROOT/config.toml" "$B/config.saved"
printf '[build]\ndir_budget_bytes = 1\n' >>"$HOME_ROOT/config.toml"
exec 9>"$HOME_ROOT/build/cargo/locks/$WT1_KEY.lock"
flock -x 9
bridge "$BWS" build --json --via cargo
exec 9>&-
expect_ok "build over budget"
[ -d "$HOME_ROOT/build/cargo/dirs/$WT1_KEY" ] || fail "a locked build dir was evicted"
[ "$(ls "$HOME_ROOT/build/cargo/dirs" | wc -l)" -eq 2 ] \
  || fail "over-budget dirs were not evicted ($DIRS_BEFORE before)"
"$XQUA" events --json | grep -q '"build.evicted"' || fail "no build.evicted event"
cp "$B/config.saved" "$HOME_ROOT/config.toml"
"$XQUA" store gc >/dev/null 2>&1 || fail "store gc"
"$XQUA" store verify --all >/dev/null 2>&1 || fail "store verify --all"
ls "$HOME_ROOT/state/roots" | grep -q '^vendor-' || fail "no vendor root"
bridge "$BWS" build --json --via cargo
expect_ok "build after store gc"
pass "GC: released and over-budget evicted, locked skipped, vendor roots protect trees"

# --- bridge step 10: no writes outside. -----------------------------------------
[ -z "$(git -C "$BWS" status --porcelain)" ] || fail "the bridge dirtied the fixture repository"
[ -z "$(git -C "$WT1" status --porcelain)" ] || fail "the bridge dirtied session s1"
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  [ -z "$(git -C "$ROOT" status --short)" ] || fail "the e2e dirtied the repository"
fi
pass "no writes outside the target dirs and XQUA_HOME"

touch "$HOME_ROOT/.e2e-bridge-passed"
echo "e2e-toolchain: slice bridge PASSED"
exit 0
fi

# ===========================================================================
# Slice engine: the native engine (`xqua build|check` without `--via`).
# ===========================================================================
# The engine refuses a caller compiler wrapper (conformance.rustc_override,
# checked in step 4), so the wrapper exported above for the bridge and for
# cargo's own builds is dropped for the whole slice, and handed back only to
# cargo's own build of the oracle test binary.
CARGO_RUSTC_WRAPPER="$RUSTC_WRAPPER"
unset RUSTC_WRAPPER
# engine DIR SUB ARGS...: run `xqua SUB --json ARGS...` in DIR; stdout to
# $B/out.json, stderr to $B/err.log; sets CODE.
engine() {
  local dir="$1" sub="$2"
  shift 2
  bridge "$dir" "$sub" --json "$@"
}
# executed LABEL: "true" when the unit labelled LABEL executed in the last run.
executed() {
  python3 - "$B/out.json" "$1" <<'PY'
import json, sys
units = json.load(open(sys.argv[1]))["data"]["receipt"]["units"]
match = [u for u in units if u["unit"] == sys.argv[2]]
assert match, f"no unit {sys.argv[2]}"
print("false" if match[0]["fresh"] else "true")
PY
}
expect_executed() {
  [ "$(executed "$1")" = "$2" ] || fail "$3: $1 executed=$(executed "$1"), want $2"
}
# Sources written in the last second are racy (no slot is written).
settle() { sleep 1.1; }
REAL_RUSTC="$(rustup which rustc --toolchain "$RUSTUP_TOOLCHAIN")"
# hook_toolchain DIR CTL: a path toolchain whose rustc waits on $CTL/go while
# compiling crate `util` once $CTL/hold exists (touching $CTL/started).
hook_toolchain() {
  local dir="$1" ctl="$2"
  mkdir -p "$dir/bin" "$ctl"
  cat >"$dir/bin/rustc" <<HOOK
#!/bin/sh
case " \$* " in *" --crate-name util "*)
  if [ -e $ctl/hold ]; then touch $ctl/started; while [ ! -e $ctl/go ]; do sleep 0.05; done; fi;;
esac
exec $REAL_RUSTC "\$@"
HOOK
  chmod +x "$dir/bin/rustc"
  ln -s "$(rustup which cargo --toolchain "$RUSTUP_TOOLCHAIN")" "$dir/bin/cargo"
  ln -s "$(rustup which rustdoc --toolchain "$RUSTUP_TOOLCHAIN")" "$dir/bin/rustdoc"
}

# --- engine step 1: fixture, build and check, second run executes nothing. ------
BREG="$B/registry"
mkdir -p "$BREG"
make_reg_crate alpha 1.0.0 'pub fn alpha() -> &'"'"'static str { "alpha" }'
make_reg_crate bsreg 0.1.0 'pub fn bsreg() -> u32 { if cfg!(bsreg_on) { 1 } else { 0 } }' \
  'fn main() { println!("cargo:rerun-if-changed=build.rs"); println!("cargo:rustc-check-cfg=cfg(bsreg_on)"); println!("cargo:rustc-cfg=bsreg_on"); }'
EWS="$B/repo"
write_engine_ws() {
  local dir="$1"
  mkdir -p "$dir/app/src" "$dir/util/src" "$dir/sys/src" "$dir/pm/src"
  printf '[workspace]\nresolver = "2"\nmembers = ["app", "util", "sys", "pm"]\n' >"$dir/Cargo.toml"
  printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nalpha = "=1.0.0"\nbsreg = "=0.1.0"\nutil = { path = "../util" }\nsys = { path = "../sys" }\npm = { path = "../pm" }\n' >"$dir/app/Cargo.toml"
  printf 'fn main() {\n    println!("{} {} {} {} {} {}", alpha::alpha(), bsreg::bsreg(), util::util(), sys::sys(), pm::answer!(), env!("DEMO_ROOT"));\n}\n' >"$dir/app/src/main.rs"
  cat >"$dir/app/build.rs" <<'RS'
fn main() {
    println!("cargo:rerun-if-env-changed=DEP_DEMO_ROOT");
    println!("cargo:rerun-if-changed=vers.map");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-arg-bins=-Wl,--version-script={dir}/vers.map");
    println!("cargo:rustc-env=DEMO_ROOT={}", std::env::var("DEP_DEMO_ROOT").unwrap());
}
RS
  printf '{ global: main; local: *; };\n' >"$dir/app/vers.map"
  printf '[package]\nname = "util"\nversion = "0.1.0"\nedition = "2021"\n' >"$dir/util/Cargo.toml"
  printf 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n\npub fn util() -> u32 {\n    if cfg!(util_cfg) { GEN } else { 0 }\n}\n' >"$dir/util/src/lib.rs"
  cat >"$dir/util/build.rs" <<'RS'
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=data.txt");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/refs/heads/main");
    println!("cargo:rustc-check-cfg=cfg(util_cfg)");
    println!("cargo:rustc-cfg=util_cfg");
    let data = std::fs::read_to_string("data.txt").unwrap();
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(std::path::Path::new(&out).join("gen.rs"), format!("pub const GEN: u32 = {};\n", data.trim())).unwrap();
}
RS
  printf '7\n' >"$dir/util/data.txt"
  printf '[package]\nname = "sys"\nversion = "0.1.0"\nedition = "2021"\nlinks = "demo"\n' >"$dir/sys/Cargo.toml"
  printf 'pub fn sys() -> u32 {\n    3\n}\n' >"$dir/sys/src/lib.rs"
  printf 'fn main() {\n    println!("cargo:rerun-if-changed=build.rs");\n    println!("cargo:root=/demo/root");\n}\n' >"$dir/sys/build.rs"
  printf '[package]\nname = "pm"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n' >"$dir/pm/Cargo.toml"
  printf 'use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_input: TokenStream) -> TokenStream {\n    "42".parse().unwrap()\n}\n' >"$dir/pm/src/lib.rs"
  {
    printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n'
    printf '[[package]]\nname = "alpha"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n\n' \
      "$(sha256_file "$BREG/crates/alpha/1.0.0/download")"
    printf '[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "alpha",\n "bsreg",\n "pm",\n "sys",\n "util",\n]\n\n'
    printf '[[package]]\nname = "bsreg"\nversion = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%s"\n\n' \
      "$(sha256_file "$BREG/crates/bsreg/0.1.0/download")"
    printf '[[package]]\nname = "pm"\nversion = "0.1.0"\n\n[[package]]\nname = "sys"\nversion = "0.1.0"\n\n[[package]]\nname = "util"\nversion = "0.1.0"\n'
  } >"$dir/Cargo.lock"
  "$XQUA" lock --manifest-path "$dir" >/dev/null 2>&1 || fail "canonicalize the engine fixture lock"
  printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$dir/rust-toolchain.toml"
  printf '/target\n' >"$dir/.gitignore"
}
if [ "$SLICE" = "shared" ]; then
# ===========================================================================
# Slice shared: registry units shared across checkouts through build/shared.
# ===========================================================================
# shared_facts: "executed_portable shared_hits shared_units withheld" of the
# last run.
shared_facts() {
  python3 - "$B/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))["data"]
units = d["receipt"]["units"]
shared = [u for u in units if u.get("placement") == "shared"]
withheld = [u for u in units if (u.get("shared") or "").startswith("withheld")]
print(d["executed_portable"], d["shared_hits"], len(shared), len(withheld))
PY
}
# expect_all_hits WHAT: oracle 1 on the last run.
expect_all_hits() {
  local facts
  facts="$(shared_facts)"
  read -r ep hits shared withheld <<<"$facts"
  [ "$ep" = 0 ] && [ "$hits" = "$shared" ] && [ "$shared" -gt 0 ] && [ "$withheld" = 0 ] \
    || fail "$1: executed_portable=$ep shared_hits=$hits shared=$shared withheld=$withheld"
  echo "$facts"
}
# shared_gc_has KEY VALUE: a receipt shared_gc note with data[KEY] == VALUE.
shared_gc_has() {
  python3 - "$B/out.json" "$1" "$2" <<'PY'
import json, sys
notes = json.load(open(sys.argv[1]))["data"]["receipt"]["shared_gc"]
sys.exit(0 if any(str(n["data"].get(sys.argv[2])).lower() == sys.argv[3] for n in notes) else 1)
PY
}
STORE="$HOME_ROOT/build/shared"
cp "$HOME_ROOT/config.toml" "$B/config.saved"

# --- shared steps 1 to 3: fixture oracles 1, 2a to 2d, 4, and the gate rule. ---
(cd "$ROOT" && RUSTC_WRAPPER="$CARGO_RUSTC_WRAPPER" cargo test -q --locked -p xqua-cli --test shared_cache -- --nocapture) \
  >"$B/shared_cache.log" 2>&1 || { tail -60 "$B/shared_cache.log" >&2; fail "shared_cache process tests"; }
grep -q "test result: ok. 12 passed" "$B/shared_cache.log" || { tail -20 "$B/shared_cache.log" >&2; fail "shared_cache: expected 12 passed"; }
(cd "$ROOT" && RUSTC_WRAPPER="$CARGO_RUSTC_WRAPPER" cargo test -q --locked -p xqua-cli --test engine -- --exact test_shared_gate_rule) \
  >"$B/gate-rule.log" 2>&1 || { tail -40 "$B/gate-rule.log" >&2; fail "test_shared_gate_rule"; }
pass "fixture oracle 1 (build, check, dev, release), oracles 2a to 2d, oracle 4, claims, window, gate rule"

# --- fixture copies A and B on one home. -----------------------------------
write_engine_ws "$EWS"
git -C "$EWS" init -q -b main
git -C "$EWS" add -A
git -C "$EWS" "${GIT_ID[@]}" commit -q -m init
EWS2="$B/copies/repo-two"
mkdir -p "$B/copies"
cp -a "$EWS" "$EWS2"
rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
rm -rf "$HOME_ROOT/registry/index/127.0.0.1"
start_server "$BREG" "$B/requests.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$BREG/config.json"
for ws in "$EWS" "$EWS2"; do
  "$XQUA" fetch --manifest-path "$ws/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
    || { cat "$B/fetch.log" >&2; fail "shared fetch"; }
done
settle
APP_OUT="alpha 1 7 3 42 /demo/root"
engine "$EWS" build
expect_ok "copy A build"
engine "$EWS2" build
expect_ok "copy B build"
FIX_FACTS="$(expect_all_hits "fixture copy B")"
[ "$("$EWS2/target/debug/app")" = "$APP_OUT" ] || fail "copy B output"
pass "fixture copy B: executed_portable shared_hits shared withheld = $FIX_FACTS"

# --- shared step 5: a tampered store file is corrupt, and the build is right. --
# The link output of a compile entry copy B fetched (the store also holds
# the engine slice corpus entries, so the entry is picked by copy B's receipt).
ENTRY="$(python3 - "$B/out.json" "$STORE/u" <<'PY'
import json, os, sys
units = json.load(open(sys.argv[1]))["data"]["receipt"]["units"]
keys = {u["key"] for u in units if u.get("shared") == "hit" and u["kind"] != "run"}
for root, _dirs, files in sorted(os.walk(sys.argv[2])):
    if os.path.basename(root) in keys and "link" in files:
        print(os.path.join(root, "link"))
        break
PY
)"
[ -n "$ENTRY" ] || fail "no fetched compile output to tamper with"
chmod u+w "$ENTRY"
printf 'tampered' >>"$ENTRY"
rm -rf "$EWS2/target"
remove_engine_dir() {
  local key
  key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["enginekey"])' "$B/out.json")"
  chmod -R u+w "$HOME_ROOT/build/engine/dirs/$key"
  rm -rf "$HOME_ROOT/build/engine/dirs/$key"
}
remove_engine_dir
engine "$EWS2" build
expect_ok "build over a tampered entry"
"$XQUA" events --json | grep -q '"build.shared_corrupt"' || fail "no build.shared_corrupt event"
[ "$("$EWS2/target/debug/app")" = "$APP_OUT" ] || fail "output over a tampered entry"
pass "tampered store file: build.shared_corrupt, pre poisoned, correct output"

# --- shared step 6: shared GC, busy skips, forced entry. -----------------------
printf '\n[build]\nshared_budget_bytes = 0\nshared_gc_wait_secs = 30\n' >>"$HOME_ROOT/config.toml"
engine "$EWS" build
expect_ok "GC build"
shared_gc_has kind shared || fail "budget 0 evicted no shared entry with no run active"
# Within budget again, so only busy skips can force the next entry. A zero
# interval makes every run's full pass due (the shared GC ledger rule: otherwise a run with the
# ledger under budget and nothing pending never tries 23x).
cp "$B/config.saved" "$HOME_ROOT/config.toml"
printf '\n[build]\nshared_gc_wait_secs = 30\nshared_gc_interval_secs = 0\n' >>"$HOME_ROOT/config.toml"
HOLD_DONE="$B/hold-done"
HOLD_RELEASE="$B/hold-release"
rm -f "$HOLD_DONE" "$HOLD_RELEASE"
# A run's rank-23 shared hold, simulated by flock(1) until the forced GC is
# seen waiting (a signal file, never a fixed sleep).
flock -s "$STORE/store.lock" -c "while [ ! -e '$HOLD_RELEASE' ]; do sleep 0.05; done; touch '$HOLD_DONE'" &
HOLDER=$!
for _ in $(seq 1 100); do
  flock -n -x "$STORE/store.lock" true 2>/dev/null || break
  sleep 0.05
done
for skip in 1 2 3; do
  engine "$EWS" check
  expect_ok "busy GC $skip"
  shared_gc_has shared_gc busy || fail "GC $skip did not report shared_gc: busy"
done
(cd "$EWS" && "$XQUA" check --json) >"$B/out.json" 2>"$B/err.log" &
FORCED=$!
# The forced GC holds the turnstile (rank 19) exclusive while it waits for 23x.
for _ in $(seq 1 600); do
  flock -n -s "$STORE/turnstile.lock" true 2>/dev/null || break
  sleep 0.05
done
flock -n -s "$STORE/turnstile.lock" true 2>/dev/null && fail "the forced GC never took the turnstile"
touch "$HOLD_RELEASE"
wait "$FORCED" || fail "forced GC run"
shared_gc_has mode forced || fail "the fourth GC did not enter forced mode"
[ -e "$HOLD_DONE" ] || fail "forced GC completed while the run still held rank 23"
wait "$HOLDER"
cp "$B/config.saved" "$HOME_ROOT/config.toml"
pass "shared GC: evicts with no run active, busy x3 while 23s is held, then forced and complete"

# --- shared step 7: an engine gate in copy B. -----------------------------------
# Covered on a session worktree by test_shared_gate_rule (step 1 to 3).

# --- shared step 8: a cross-device home on tmpfs, checkouts on ext4. -----------
SHM="/dev/shm/xqua-e2e-shared-$$"
[ -d /dev/shm ] || fail "no /dev/shm for the cross-device home"
rm -rf "$SHM"
mkdir -p "$SHM"
trap 'cleanup; chmod -R u+w "$SHM" 2>/dev/null; rm -rf "$SHM"' EXIT
cp "$B/config.saved" "$SHM/config.toml"
XDEV1="$B/xdev/one"
XDEV2="$B/xdev/copies/two"
mkdir -p "$B/xdev/copies"
cp -a "$EWS" "$XDEV1"
cp -a "$EWS" "$XDEV2"
rm -rf "$XDEV1/target" "$XDEV2/target"
for ws in "$XDEV1" "$XDEV2"; do
  XQUA_HOME="$SHM" "$XQUA" fetch --manifest-path "$ws/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
    || { cat "$B/fetch.log" >&2; fail "tmpfs home fetch"; }
done
stop_server
settle
(cd "$XDEV1" && XQUA_HOME="$SHM" "$XQUA" build --json) >"$B/out.json" 2>"$B/err.log" || fail "tmpfs copy 1"
(cd "$XDEV2" && XQUA_HOME="$SHM" "$XQUA" build --json) >"$B/out.json" 2>"$B/err.log" || fail "tmpfs copy 2"
XDEV_FACTS="$(expect_all_hits "tmpfs home copy 2")"
[ "$(stat -f -c %T "$SHM")" = "tmpfs" ] || fail "$SHM is not tmpfs"
[ "$(stat -c %d "$SHM")" != "$(stat -c %d "$XDEV2")" ] || fail "the tmpfs home shares a device with the checkouts"
pass "cross-device home (tmpfs, checkouts on another device): $XDEV_FACTS, zero withheld"

# --- shared step 4: the corpus, copy 2 and an empty-store rebuild. -------------
CORPUS="$HOME_ROOT/engine/corpus/ws"
[ -d "$CORPUS" ] || fail "no engine-slice corpus at $CORPUS"
(cd "$ROOT" && XQUA_ENGINE_CORPUS="$CORPUS" XQUA_ENGINE_CORPUS_HOME="$HOME_ROOT" \
  RUSTC_WRAPPER="$CARGO_RUSTC_WRAPPER" cargo test -q --locked -p xqua-cli --test shared_cache -- --ignored --exact corpus_shared_engine --nocapture) \
  >"$B/corpus-shared.log" 2>&1 || { tail -60 "$B/corpus-shared.log" >&2; fail "corpus_shared_engine"; }
grep -E '^corpus' "$B/corpus-shared.log" | sed 's/^/e2e-toolchain:   /'
grep -q '^corpus: bins byte-identical' "$B/corpus-shared.log" || fail "corpus byte identity"
grep -q "^corpus: bins byte-identical .*release/xqua" "$B/corpus-shared.log" || fail "corpus release bins not compared"
pass "corpus copy 2: executed_portable 0 for dev and release build and check; every bin equal to an empty-store rebuild"

# --- shared step 9: the engine slice warm no-op stop rule on corpus copy 2. -------------
COPY2="$HOME_ROOT/engine/corpus/corpus-copy2"
PLAIN="$HOME_ROOT/engine/corpus/oracle-engine"
NOOP_X="$CORPUS/target/release/xqua"
[ -x "$NOOP_X" ] || fail "no engine-built release xqua from the engine slice"
printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$COPY2/rust-toolchain.toml"
(cd "$COPY2" && "$NOOP_X" build --json) >"$B/noop.json" 2>"$B/noop.log" || { tail -20 "$B/noop.log" >&2; fail "copy 2 warm-up"; }
# Stock cargo needs the directory source, which only --via cargo writes.
(cd "$COPY2" && "$NOOP_X" check --via cargo --json) >/dev/null 2>>"$B/noop.log" || { tail -20 "$B/noop.log" >&2; fail "copy 2 directory source"; }
VDIR2F="$HOME_ROOT/build/vendor/dirs/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["receipt"]["vendor_id"])' "$B/noop.json")"
plain_cargo() {
  (cd "$PLAIN/plain-ws" && env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER -u RUSTC -u RUSTDOC \
    CARGO_HOME="$PLAIN/plain-cargo-home" cargo build --locked --offline \
    --config 'source.crates-io.replace-with="xqua-vendor"' \
    --config "source.xqua-vendor.directory=\"$VDIR2F\"" --target-dir "$PLAIN/noop-target") >>"$B/noop-cargo.log" 2>&1
}
plain_cargo || { tail -20 "$B/noop-cargo.log" >&2; fail "warm-up cargo build"; }
sleep 1.1
(cd "$COPY2" && "$NOOP_X" build --json) >"$B/noop.json" 2>>"$B/noop.log" || fail "settling copy 2 build"
ENGINE_MS=()
CARGO_MS=()
for _ in 1 2 3 4 5 6 7 8 9 10; do
  s=$(date +%s%N)
  (cd "$COPY2" && "$NOOP_X" build --json) >"$B/noop.json" 2>>"$B/noop.log" || fail "no-op copy 2 build"
  ENGINE_MS+=($(( ($(date +%s%N) - s) / 1000000 )))
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["data"]; sys.exit(0 if d["executed"] == 0 else 1)' "$B/noop.json" \
    || fail "a warm copy 2 run executed units"
  s=$(date +%s%N)
  plain_cargo || fail "no-op cargo build"
  CARGO_MS+=($(( ($(date +%s%N) - s) / 1000000 )))
done
median() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
NOOP_ENGINE="$(median "${ENGINE_MS[@]}")"
NOOP_CARGO="$(median "${CARGO_MS[@]}")"
echo "noop copy2 engine_ms=${ENGINE_MS[*]} median=$NOOP_ENGINE cargo_ms=${CARGO_MS[*]} median=$NOOP_CARGO" | tee "$B/noop-timing.txt"
[ "$NOOP_ENGINE" -le $(( NOOP_CARGO + 500 )) ] \
  || fail "warm no-op stop rule on copy 2: engine median ${NOOP_ENGINE} ms exceeds cargo median ${NOOP_CARGO} ms + 500"
pass "warm no-op on copy 2: engine median ${NOOP_ENGINE} ms, cargo median ${NOOP_CARGO} ms"

# --- shared step 10: no writes outside. -----------------------------------------
for ws in "$EWS" "$EWS2" "$XDEV1" "$XDEV2"; do
  [ -z "$(git -C "$ws" status --porcelain)" ] || fail "the engine dirtied $ws"
done
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  [ -z "$(git -C "$ROOT" status --short)" ] || fail "the e2e dirtied the repository"
fi
pass "no writes outside the copies' target dirs and the homes"

touch "$HOME_ROOT/.e2e-shared-passed"
echo "e2e-toolchain: slice shared PASSED"
exit 0
fi

if [ "$SLICE" = "test" ]; then
# ===========================================================================
# Slice test: native `xqua test`, test targets, doctests, and self-dogfooding.
# ===========================================================================
[ -e "$HOME_ROOT/.e2e-shared-passed" ] || fail "slice test requires a home that passed shared (.e2e-shared-passed)"

# --- test step 1: native_test process tests (fixtures, write-ahead barrier, gate, oracle). -
(cd "$ROOT" && RUSTC_WRAPPER="$CARGO_RUSTC_WRAPPER" cargo test -q --locked -p xqua-cli --features test-hooks --test native_test -- --nocapture) \
  >"$B/native_test.log" 2>&1 || { tail -60 "$B/native_test.log" >&2; fail "native_test process tests"; }
grep -q 'test oracle: .* equal=true' "$B/native_test.log" || fail "native_test test oracle did not pass"
grep -q "test result: ok. 4 passed" "$B/native_test.log" || { tail -20 "$B/native_test.log" >&2; fail "native_test: expected 4 passed"; }
pass "native_test process tests (targets, doctests, write-ahead barrier, gate, Cargo 1.97.1 test oracle)"

# --- test step 2: CLI fixture suites, --no-run warm, --no-fail-fast, gate. ---
mkdir -p "$BREG"
make_reg_crate alpha 1.0.0 'pub fn alpha() -> &'"'"'static str { "alpha" }'
ALPHA_SHA="$(sha256_file "$BREG/crates/alpha/1.0.0/download")"
TWS="$B/ws"
mkdir -p "$TWS/app/src" "$TWS/app/tests" "$TWS/util/src"
cat >"$TWS/Cargo.toml" <<'EOF'
[workspace]
resolver = "2"
members = ["app", "util"]
EOF
cat >"$TWS/app/Cargo.toml" <<'EOF'
[package]
name = "app"
version = "0.1.0"
edition = "2021"

[features]
fail_both = ["util/fail_both"]

[dependencies]
alpha = "=1.0.0"
util = { path = "../util" }

[[test]]
name = "custom_harness"
path = "tests/custom_harness.rs"
harness = false
EOF
cat >"$TWS/app/src/main.rs" <<'EOF'
fn main() {
    println!("APP {} {}", alpha::alpha(), util::add(1, 2));
}
#[cfg(test)]
mod tests {
    #[test]
    fn bin_ok() {
        assert_eq!(util::add(2, 3), 5);
    }
}
EOF
cat >"$TWS/app/tests/it.rs" <<'EOF'
#[test]
fn it_bin_and_tmp() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_app")).output().expect("app");
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "APP alpha 3");
    assert!(std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).is_dir());
}
#[cfg(feature = "fail_both")]
#[test]
fn it_fail() {
    panic!("fail_it");
}
EOF
cat >"$TWS/app/tests/custom_harness.rs" <<'EOF'
fn main() {
    println!("CUSTOM_HARNESS_OK");
}
EOF
cat >"$TWS/util/Cargo.toml" <<'EOF'
[package]
name = "util"
version = "0.1.0"
edition = "2021"

[features]
fail_both = []
EOF
cat >"$TWS/util/src/lib.rs" <<'EOF'
/// ```
/// assert_eq!(util::add(1, 2), 3);
/// ```
/// ```compile_fail
/// let x: u32 = "bad";
/// ```
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    #[test]
    fn util_ok() { assert_eq!(super::add(4, 5), 9); }
    #[cfg(feature = "fail_both")]
    #[test]
    fn util_fail() { panic!("fail_util"); }
}
EOF
cat >"$TWS/Cargo.lock" <<EOF
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "alpha"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "$ALPHA_SHA"

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "alpha",
 "util",
]

[[package]]
name = "util"
version = "0.1.0"
EOF
"$XQUA" lock --manifest-path "$TWS" >/dev/null 2>&1 || fail "test lock"
printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$TWS/rust-toolchain.toml"
printf '/target\n' >"$TWS/.gitignore"
git -C "$TWS" init -q -b main
git -C "$TWS" add -A
git -C "$TWS" "${GIT_ID[@]}" commit -q -m init

rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
rm -rf "$HOME_ROOT/registry/index/127.0.0.1"
start_server "$BREG" "$B/requests.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$BREG/config.json"
"$XQUA" fetch --manifest-path "$TWS/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
  || { cat "$B/fetch.log" >&2; fail "test fetch"; }
stop_server
settle

engine "$TWS" test
expect_ok "test fixture test"
[ "$(jq_out data.tests.failed)" = "0" ] || fail "test fixture test failed"
[ "$(jq_out data.tests.passed)" -ge 3 ] || fail "test fixture passed count"
[ "$(jq_out data.tests.doctests_passed)" -ge 2 ] || fail "test fixture doctests count"
grep -q 'CUSTOM_HARNESS_OK' "$B/err.log" || fail "harness=false did not run"

engine "$TWS" test --no-run
expect_ok "test --no-run 1"
engine "$TWS" test --no-run
expect_ok "test --no-run 2"
[ "$(jq_out data.executed)" = "0" ] || fail "warm --no-run executed units"
[ "$(jq_out data.tests.no_run)" = "true" ] || fail "warm --no-run flag"

engine "$TWS" test -p app -p util --features fail_both --tests --no-fail-fast
[ "$CODE" -eq 101 ] || fail "fail_both exited $CODE, want 101"
[ "$(jq_out data.tests.failed)" -ge 2 ] || fail "--no-fail-fast did not run all failing suites"

REPO_ID="$("$XQUA" repo add "$TWS" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["repo_id"])')"
XWS="$B/xws"
"$XQUA" workspace init "$XWS" --name xwstest >/dev/null 2>&1 || fail "workspace init"
cat >"$XWS/xqua.toml" <<TOML
[workspace]
schema = 1
name = "xwstest"
members = [{ repo = "$REPO_ID", pin = "main" }]

[sessions]
landing = "gated"

[gates]
required = ["test"]

[[gates.checks]]
name = "test"
argv = ["xqua", "test"]
TOML
(cd "$XWS" && "$XQUA" session new --workspace xwstest --repo ws --slug s1 --json) >"$B/session.json" \
  || fail "session new"
SID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["id"])' "$B/session.json")"
SWT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["repos"][0]["worktree"])' "$B/session.json")"
(cd "$SWT" && "$XQUA" session open "$SID") >/dev/null 2>&1 || fail "session open"
settle
(cd "$SWT" && "$XQUA" run --gate test --in "$SID" --json -- xqua test) >"$B/out.json" 2>"$B/err.log" \
  || { cat "$B/err.log" >&2; fail "test-slice gate"; }
[ "$("$XQUA" evidence ls --session "$SID" --kind gate --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]["records"]))')" -eq 1 ] \
  || fail "test gate did not seal"

printf 'orig\n' >"$SWT/util/stamp.txt"
printf '#[test]\nfn mutate() { let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../util/stamp.txt"); std::fs::write(p, "changed").unwrap(); }\n' >"$SWT/app/tests/mutate.rs"
git -C "$SWT" add -A
git -C "$SWT" "${GIT_ID[@]}" commit -q -m mutate
settle
set +e
(cd "$SWT" && "$XQUA" run --gate test --in "$SID" --json -- xqua test) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code gate.tree_changed "test tree-changing test gate"
pass "fixture suites, --no-run warm 0, --no-fail-fast exit 101, test gate + gate.tree_changed"

# --- test step 3: live self-dogfooding on an archive copy of this repo. -------
CORPUS_TEST="$B/corpus-test/ws"
mkdir -p "$CORPUS_TEST"
git -C "$ROOT" archive HEAD | tar -x -C "$CORPUS_TEST"
printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$CORPUS_TEST/rust-toolchain.toml"
"$XQUA" fetch --manifest-path "$CORPUS_TEST/Cargo.toml" >"$B/corpus-fetch.log" 2>&1 \
  || { cat "$B/corpus-fetch.log" >&2; fail "test corpus fetch"; }
settle

engine "$CORPUS_TEST" check --workspace --all-targets
expect_ok "dogfood check --workspace --all-targets"
engine "$CORPUS_TEST" build --workspace
expect_ok "dogfood build --workspace"
engine "$CORPUS_TEST" test --workspace --sandbox trace
expect_ok "dogfood test --workspace"
[ "$(jq_out data.tests.failed)" = "0" ] || fail "dogfood test --workspace failed"
[ "$(jq_out data.tests.passed)" -gt 0 ] || fail "dogfood test --workspace passed=0"
engine "$CORPUS_TEST" test -p xqua-cli --features test-hooks --test journal_wal --sandbox trace
expect_ok "dogfood test journal_wal (test-hooks)"
[ "$(jq_out data.tests.failed)" = "0" ] || fail "dogfood journal_wal failed"
settle
engine "$CORPUS_TEST" test --workspace --no-run --sandbox trace
expect_ok "dogfood warm test --no-run"
[ "$(jq_out data.executed)" = "0" ] || fail "dogfood warm --no-run executed $(jq_out data.executed) units"
[ "$(jq_out data.tests.no_run)" = "true" ] || fail "dogfood warm --no-run tests.no_run"
pass "self-dogfooding: check --all-targets, build, test --workspace, journal_wal (test-hooks), warm --no-run 0 units"

# --- test step 4: repository cleanliness (no committed xqua.lock). -----------
[ ! -e "$ROOT/xqua.lock" ] || fail "xqua.lock was created in the repository root"
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  [ -z "$(git -C "$ROOT" status --short)" ] || fail "the e2e dirtied the repository"
fi
pass "repo clean and no xqua.lock at root"

touch "$HOME_ROOT/.e2e-test-passed"
echo "e2e-toolchain: slice test PASSED"
exit 0
fi

write_engine_ws "$EWS"
git -C "$EWS" init -q -b main
git -C "$EWS" add -A
git -C "$EWS" "${GIT_ID[@]}" commit -q -m init
rm -f "$HOME_ROOT/registry/config/127.0.0.1.json" "$HOME_ROOT/registry/config/127.0.0.1.json.meta.json"
rm -rf "$HOME_ROOT/registry/index/127.0.0.1"
start_server "$BREG" "$B/requests.log"
printf '{"dl":"http://127.0.0.1:%s/crates"}' "$PORT" >"$BREG/config.json"
"$XQUA" fetch --manifest-path "$EWS/Cargo.toml" --registry "http://127.0.0.1:$PORT/" >"$B/fetch.log" 2>&1 \
  || { cat "$B/fetch.log" >&2; fail "engine fetch"; }
stop_server
settle
APP_OUT="alpha 1 7 3 42 /demo/root"
engine "$EWS" build
expect_ok "engine build"
[ "$(jq_out data.engine)" = "native" ] || fail "build did not run the native engine"
[ "$(jq_out data.fresh)" = "0" ] || fail "a cold build reused units"
[ "$("$EWS/target/debug/app")" = "$APP_OUT" ] || fail "uplifted app output"
[ ! "$EWS/target/debug/app" -ef "$(ls "$HOME_ROOT"/build/engine/dirs/*/debug/deps/app-* | grep -v '\.d$' | head -1)" ] \
  || fail "the uplifted bin is a hardlink"
UNITS="$(jq_out data.units)"
engine "$EWS" build
expect_ok "engine rebuild"
[ "$(jq_out data.executed)" = "0" ] || fail "a second build executed $(jq_out data.executed) units"
engine "$EWS" check
expect_ok "engine check"
engine "$EWS" check
expect_ok "engine recheck"
[ "$(jq_out data.executed)" = "0" ] || fail "a second check executed units"
pass "fixture: build ($UNITS units) and check, bins uplifted by copy, second runs execute nothing"

# --- engine step 2: content changed with an older mtime. ------------------------
printf 'pub fn sys() -> u32 {\n    5\n}\n' >"$EWS/sys/src/lib.rs"
touch -d 2020-01-01 "$EWS/sys/src/lib.rs"
engine "$EWS" build
expect_ok "older-mtime build"
expect_executed "sys 0.1.0 (lib)" true "older-mtime edit"
expect_executed "app 0.1.0 (bin app)" true "older-mtime edit"
expect_executed "util 0.1.0 (lib)" false "older-mtime edit"
[ "$("$EWS/target/debug/app")" = "alpha 1 7 5 42 /demo/root" ] || fail "older-mtime edit output"
git -C "$EWS" checkout -q -- sys/src/lib.rs
settle
engine "$EWS" build
expect_ok "restore sys"
pass "an edit with an older mtime executes the unit and its dependents"

# --- engine step 3: script reruns. ----------------------------------------------
printf '8\n' >"$EWS/util/data.txt"
settle
engine "$EWS" build
expect_ok "declared input"
expect_executed "util 0.1.0 (build-script run)" true "declared input"
[ "$("$EWS/target/debug/app")" = "alpha 1 8 3 42 /demo/root" ] || fail "declared input output"
printf 'notes\n' >"$EWS/util/notes.txt"
settle
engine "$EWS" build
expect_ok "undeclared input"
expect_executed "util 0.1.0 (build-script run)" false "undeclared input"
rm -f "$EWS/util/notes.txt"
git -C "$EWS" checkout -q -- util/data.txt
git -C "$EWS" "${GIT_ID[@]}" commit -q --allow-empty -m "equal tree"
settle
engine "$EWS" build
expect_ok "git head stamp"
expect_executed "util 0.1.0 (build-script run)" true "a new commit with an equal tree"
printf '{ global: main; local: *; };\n# v2\n' >"$EWS/app/vers.map"
settle
engine "$EWS" build
expect_ok "link-arg file"
expect_executed "app 0.1.0 (build-script run)" true "link-arg file"
expect_executed "app 0.1.0 (bin app)" true "own bin relink on a link-arg file"
expect_executed "util 0.1.0 (lib)" false "link-arg file"
git -C "$EWS" checkout -q -- app/vers.map
settle
engine "$EWS" build
expect_ok "restore vers.map"
pass "scripts rerun on declared inputs, a git HEAD stamp, and an own link-arg file; not on undeclared ones"

# --- engine step 4: refusals by code and engine.busy. ---------------------------
NEG="$B/neg"
neg_reset() {
  rm -rf "$NEG"
  cp -a "$EWS" "$NEG"
  rm -rf "$NEG/target"
}
refuse() {
  local code="$1" what="$2"
  shift 2
  engine "$NEG" "$@"
  [ "$CODE" -eq 2 ] || { cat "$B/err.log" >&2; fail "$what exited $CODE, want 2"; }
  expect_code "$code" "$what"
  [ -z "$(find "$HOME_ROOT"/build/engine/dirs/*/debug/deps -newer "$B/refuse.stamp" -type f 2>/dev/null | head -1)" ] \
    || fail "$what compiled before refusing"
}
WS_MEMBERS='[workspace]\nresolver = "2"\nmembers = ["app", "util", "sys", "pm"]\n'
neg_reset
touch "$B/refuse.stamp"
refuse conformance.argv_unsupported "--frobnicate" build --frobnicate
refuse conformance.argv_unsupported "--target" build --target x86_64-unknown-linux-gnu
set +e
(cd "$NEG" && XQUA_IN_ACTION=1 "$XQUA" build --json) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code conformance.nested_engine "nested engine"
set +e
(cd "$NEG" && RUSTFLAGS=-Copt-level=1 "$XQUA" build --json) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code conformance.rustflags "caller RUSTFLAGS"
set +e
(cd "$NEG" && RUSTC_WRAPPER=sccache "$XQUA" build --json) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code conformance.rustc_override "caller RUSTC_WRAPPER"
refuse build.feature_unknown "unknown feature" build -p util --features nope
printf '[workspace]\nmembers = ["app", "util", "sys", "pm"]\n' >"$NEG/Cargo.toml"
refuse conformance.resolver_v1 "resolver 1" build
neg_reset
printf "$WS_MEMBERS"'\n[profile.dev]\nlto = "thin"\n' >"$NEG/Cargo.toml"
refuse conformance.profile_key "lto thin" build
neg_reset
printf "$WS_MEMBERS"'\n[profile.dev]\nlto = true\n' >"$NEG/Cargo.toml"
sed -i 's/^\[dependencies\]$/[build-dependencies]\nutil = { path = "..\/util" }\n[dependencies]/' "$NEG/app/Cargo.toml"
refuse conformance.lto_shape "util as bitcode and object code" build
neg_reset
printf '[lib]\ncrate-type = ["cdylib"]\n' >>"$NEG/util/Cargo.toml"
refuse conformance.target_kind "cdylib" build
neg_reset
sed -i 's/^edition = "2021"$/edition = "2021"\nlinks = "demo"/' "$NEG/util/Cargo.toml"
refuse conformance.links_duplicate "duplicate links" build
neg_reset
printf '[dependencies]\nsys = { path = "../sys" }\n' >>"$NEG/util/Cargo.toml"
refuse conformance.lock_mismatch "path edge missing from the lock" build
for entry in \
  'conformance.linker|[target.x86_64-unknown-linux-gnu]\nlinker = "cc"' \
  'conformance.rustflags|[build]\nrustflags = ["-Copt-level=1"]' \
  'conformance.rustflags|[target.'"'"'cfg(unix)'"'"']\nrustflags = ["-Copt-level=1"]' \
  'conformance.config_refused|[target.x86_64-unknown-linux-gnu.demo]\nrustc-link-lib = ["z"]' \
  'conformance.config_refused|[env]\nKNOB = { value = "x", force = true }' \
  'conformance.config_refused|[env]\nKNOB = { value = "x", other = 1 }'; do
  neg_reset
  mkdir -p "$NEG/.cargo"
  printf '%b\n' "${entry#*|}" >"$NEG/.cargo/config.toml"
  refuse "${entry%%|*}" "config ${entry#*|}" build
done
neg_reset
cp "$HOME_ROOT/config.toml" "$B/config.saved"
printf '[build]\nlow_disk_bytes = 9223372036854775807\n' >>"$HOME_ROOT/config.toml"
refuse build.disk_full "low disk" check
cp "$B/config.saved" "$HOME_ROOT/config.toml"
neg_reset
printf 'fn main() {\n    println!("cargo::rustc-frobnicate=1");\n}\n' >"$NEG/sys/build.rs"
settle
engine "$NEG" build
[ "$CODE" -eq 2 ] || fail "an unknown directive exited $CODE"
[ "$(jq_out data.diagnosis)" = "conformance.script_directive" ] || fail "script_directive diagnosis"
python3 - "$B/out.json" <<'PY' || fail "a consumer of sys started after the refused directive"
import json, sys
units = {u["unit"]: u for u in json.load(open(sys.argv[1]))["data"]["receipt"]["units"]}
assert units["sys 0.1.0 (lib)"]["action_key"] is None
assert units["app 0.1.0 (bin app)"]["action_key"] is None
PY
# engine.busy: a run held inside util's rustc, then a second run.
neg_reset
hook_toolchain "$B/tc-hook" "$B/ctl"
printf '[toolchain]\npath = "%s"\n' "$B/tc-hook" >"$NEG/rust-toolchain.toml"
touch "$B/ctl/hold"
settle
(cd "$NEG" && "$XQUA" build --json >"$B/held.json" 2>"$B/held.log") &
HELD=$!
tries=0
until [ -e "$B/ctl/started" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 2400 ] || { kill "$HELD" 2>/dev/null; fail "the held run never reached util"; }
  sleep 0.05
done
BUSY_START=$(date +%s%N)
engine "$NEG" check --lock-timeout 0
BUSY_MS=$(( ($(date +%s%N) - BUSY_START) / 1000000 ))
touch "$B/ctl/go"
wait "$HELD" || fail "the held run failed"
expect_code engine.busy "concurrent run"
[ "$BUSY_MS" -lt 1000 ] || fail "engine.busy took ${BUSY_MS} ms"
pass "refusals by code before any compile, script_directive before consumers, engine.busy in ${BUSY_MS} ms"

# --- engine step 5: engine gate and gate.tree_changed. --------------------------
REPO_ID="$("$XQUA" repo add "$EWS" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["repo_id"])')"
XWS="$B/xws"
"$XQUA" workspace init "$XWS" --name xwsengine >/dev/null 2>&1 || fail "workspace init"
cat >"$XWS/xqua.toml" <<TOML
[workspace]
schema = 1
name = "xwsengine"
members = [{ repo = "$REPO_ID", pin = "main" }]

[sessions]
landing = "gated"

[gates]
required = []

[[gates.checks]]
name = "engine"
argv = ["xqua", "build"]
TOML
new_session_engine() {
  (cd "$XWS" && "$XQUA" session new --workspace xwsengine --repo repo --slug "$1" --json) >"$B/session.json" \
    || fail "session new $1"
  SID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["id"])' "$B/session.json")"
  SWT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["repos"][0]["worktree"])' "$B/session.json")"
  (cd "$SWT" && "$XQUA" session open "$SID") >/dev/null 2>&1 || fail "session open $1"
}
new_session_engine g1
FAKE="$B/fake-bin"
mkdir -p "$FAKE"
printf '#!/bin/sh\ntouch %s\nexit 3\n' "$B/child-xqua" >"$FAKE/xqua"
chmod +x "$FAKE/xqua"
settle
set +e
(cd "$SWT" && PATH="$FAKE:$PATH" "$XQUA" run --gate engine --in "$SID" --json -- xqua build) \
  >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_ok "engine gate"
[ ! -e "$B/child-xqua" ] || fail "the gate spawned a child xqua"
"$XQUA" evidence ls --session "$SID" --kind gate --json >"$B/gates.json"
GATE_ID="$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["data"]["records"]; print(r[0]["id"] if len(r) == 1 else "")' "$B/gates.json")"
[ -n "$GATE_ID" ] || fail "expected one engine gate evidence record"
"$XQUA" evidence show "$GATE_ID" --json >"$B/gate.json"
python3 - "$B/gate.json" "$HOME_ROOT/build/receipts" <<'PY' || fail "engine gate evidence and receipt"
import json, pathlib, sys
body = json.load(open(sys.argv[1]))["data"]["body"]
assert body["body"]["gate_name"] == "engine", body
assert body["body"]["exit"] == 0
assert body["body"]["input_tree"] == body["body"]["commit_tree"]
assert body["command"]["argv"] == ["xqua", "build"], body["command"]
gates = [json.loads(p.read_text()) for p in pathlib.Path(sys.argv[2]).glob("engine-*.json")]
gates = [r for r in gates if r["purpose"] == "gate"]
assert gates, "no gate receipt"
for unit in max(gates, key=lambda r: r["started_at"])["units"]:
    if unit["unit"].split()[0] in ("app", "util", "sys", "pm"):
        assert not unit["fresh"], unit["unit"]
PY
new_session_engine g2
printf 'fn main() {\n    std::fs::write("stamp.txt", "changed\\n").unwrap();\n    println!("cargo:root=/demo/root");\n}\n' >"$SWT/sys/build.rs"
printf 'original\n' >"$SWT/sys/stamp.txt"
git -C "$SWT" add -A
git -C "$SWT" "${GIT_ID[@]}" commit -q -m stamp
settle
set +e
(cd "$SWT" && "$XQUA" run --gate engine --in "$SID" --json -- xqua build) >"$B/out.json" 2>"$B/err.log"
CODE=$?
set -e
expect_code gate.tree_changed "tree-changing engine gate"
"$XQUA" evidence ls --session "$SID" --kind gate --json >"$B/gates2.json"
python3 -c 'import json,sys; sys.exit(0 if not json.load(open(sys.argv[1]))["data"]["records"] else 1)' "$B/gates2.json" \
  || fail "a tree-changing engine gate sealed evidence"
pass "engine gate in process (path units executed, one gate record); tree change refused"

# --- engine step 6 and 7: fetch this repository's lock, corpus and script oracle.
CORPUS="$B/corpus/ws"
mkdir -p "$CORPUS"
git -C "$ROOT" archive HEAD | tar -x -C "$CORPUS"
CORPUS_COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
cp "$B/config.saved" "$HOME_ROOT/config.toml"
"$XQUA" fetch --manifest-path "$CORPUS/Cargo.toml" >"$B/corpus-fetch.log" 2>&1 \
  || { cat "$B/corpus-fetch.log" >&2; fail "xqua fetch of the corpus lock from crates.io"; }
# The oracle clears the plain cargo run's environment (no wrapper) and
# asserts each rustc's parent; the test binary itself builds as usual.
(cd "$ROOT" && XQUA_ENGINE_CORPUS="$CORPUS" XQUA_ENGINE_CORPUS_HOME="$HOME_ROOT" \
  RUSTC_WRAPPER="$CARGO_RUSTC_WRAPPER" cargo test -q --locked -p xqua-cli --test engine -- --ignored --exact corpus_oracle_engine --nocapture) \
  >"$B/corpus-oracle.log" 2>&1 || { tail -60 "$B/corpus-oracle.log" >&2; fail "corpus oracle"; }
for case in "check" "build" "build populated store" "check release" "build release" "check cli no-default-features"; do
  grep -q "^corpus $case: processes=[1-9][0-9]* scripts=[0-9]* equal=true" "$B/corpus-oracle.log" \
    || fail "corpus oracle case $case"
done
grep -E '^(corpus |[a-z ]+: (engine|cargo) cold|[a-z ]+: [0-9]+ processes)' "$B/corpus-oracle.log" | sed 's/^/e2e-toolchain:   /'
grep -q "^corpus build populated store: .* equal=true hits=[1-9]" "$B/corpus-oracle.log" \
  || fail "corpus oracle: the populated store served no unit"
pass "corpus oracle at $CORPUS_COMMIT: five cases and one populated-store case equal, script directives and OUT_DIR names equal"

# --- engine step 8: the engine-built xqua. --------------------------------------
PLAIN="$B/corpus/oracle-engine"
for profile in debug release; do
  plain_dir="$PLAIN/plain-target-build"
  [ "$profile" = debug ] || plain_dir="$PLAIN/plain-target-build-release"
  [ -x "$CORPUS/target/$profile/xqua" ] || fail "no engine-built $profile xqua"
  [ "$("$CORPUS/target/$profile/xqua" version)" = "$("$plain_dir/$profile/xqua" version)" ] \
    || fail "engine-built $profile xqua version differs from cargo's"
done
FOUNDATION_C="$B/foundation-c-home"
(cd "$ROOT" && XQUA_HOME="$FOUNDATION_C" XQUA_BIN="$CORPUS/target/debug/xqua" scripts/e2e/foundation.sh --slice c --daemon down) \
  >"$B/foundation-c.log" 2>&1 || { tail -40 "$B/foundation-c.log" >&2; fail "foundation slice c with the engine-built xqua"; }
pass "engine-built xqua: version equals cargo's (debug, release); foundation slice c passed"

# --- engine step 9: warm no-op timing and the stop rule. ----------------------
for dir in "$CORPUS" "$PLAIN/plain-ws"; do
  printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$dir/rust-toolchain.toml"
done
NOOP_X="$CORPUS/target/release/xqua"
(cd "$CORPUS" && "$NOOP_X" build --json) >"$B/noop.json" 2>"$B/noop.log" || { tail -20 "$B/noop.log" >&2; fail "warm-up engine build"; }
# Stock cargo needs the directory source, which only --via cargo writes.
(cd "$CORPUS" && "$NOOP_X" check --via cargo --json) >/dev/null 2>>"$B/noop.log" || { tail -20 "$B/noop.log" >&2; fail "corpus directory source"; }
VDIR2D="$HOME_ROOT/build/vendor/dirs/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["receipt"]["vendor_id"])' "$B/noop.json")"
plain_cargo() {
  (cd "$PLAIN/plain-ws" && env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER -u RUSTC -u RUSTDOC \
    CARGO_HOME="$PLAIN/plain-cargo-home" cargo build --locked --offline \
    --config 'source.crates-io.replace-with="xqua-vendor"' \
    --config "source.xqua-vendor.directory=\"$VDIR2D\"" --target-dir "$PLAIN/noop-target") >>"$B/noop-cargo.log" 2>&1
}
plain_cargo || { tail -20 "$B/noop-cargo.log" >&2; fail "warm-up cargo build"; }
# The warm-up recorded the vendor stat tuples once they were older than the
# clock margin; one more engine run settles them before timing.
sleep 1.1
(cd "$CORPUS" && "$NOOP_X" build --json) >"$B/noop.json" 2>>"$B/noop.log" || fail "settling engine build"
ENGINE_MS=()
CARGO_MS=()
for _ in 1 2 3 4 5 6 7 8 9 10; do
  s=$(date +%s%N)
  (cd "$CORPUS" && "$NOOP_X" build --json) >"$B/noop.json" 2>>"$B/noop.log" || fail "no-op engine build"
  ENGINE_MS+=($(( ($(date +%s%N) - s) / 1000000 )))
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["data"]; r=d["receipt"]; sys.exit(0 if (d["executed"], r["vendor_verify"], r["toolchain_probe"]) == (0, "stat", "cached") else 1)' "$B/noop.json" \
    || fail "a warm engine run executed units, rehashed the vendor dir, or probed the toolchain"
  s=$(date +%s%N)
  plain_cargo || fail "no-op cargo build"
  CARGO_MS+=($(( ($(date +%s%N) - s) / 1000000 )))
done
median() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
NOOP_ENGINE="$(median "${ENGINE_MS[@]}")"
NOOP_CARGO="$(median "${CARGO_MS[@]}")"
echo "noop engine_ms=${ENGINE_MS[*]} median=$NOOP_ENGINE cargo_ms=${CARGO_MS[*]} median=$NOOP_CARGO receipt_noop_ms=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["receipt"]["noop_ms"])' "$B/noop.json")" \
  | tee "$B/noop-timing.txt"
# Stop rule: the engine median stays within cargo's plus 500 ms.
[ "$NOOP_ENGINE" -le $(( NOOP_CARGO + 500 )) ] \
  || fail "warm no-op stop rule: engine median ${NOOP_ENGINE} ms exceeds cargo median ${NOOP_CARGO} ms + 500"
pass "warm no-op (engine-built release xqua, 10 runs): engine median ${NOOP_ENGINE} ms, cargo median ${NOOP_CARGO} ms, within cargo + 500 ms"

# --- engine step 10: no writes outside. -----------------------------------------
[ -z "$(git -C "$EWS" status --porcelain)" ] || fail "the engine dirtied the fixture repository"
if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  [ -z "$(git -C "$ROOT" status --short)" ] || fail "the e2e dirtied the repository"
fi
pass "no writes outside the target dirs and XQUA_HOME"

touch "$HOME_ROOT/.e2e-engine-passed"
echo "e2e-toolchain: slice engine PASSED"
