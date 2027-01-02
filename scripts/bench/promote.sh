#!/usr/bin/env bash
# Honest promotion benchmark suite (S0..S5) paired against stock cargo over an
# identical offline vendor snapshot, interleaved and quiet-gated.
#
#   XQUA_HOME=$HOME/.cache/xqua-promote-<run> \
#   XQUA_BIN=./target/release/xqua \
#     scripts/bench/promote.sh \
#       [--runs N] \
#       [--scenarios S0,S1,S2,S3,S4a,S4b,S5] \
#       [--corpus-rev REV] \
#       [--worktrees W] \
#       [--jobs J] \
#       [--min-quiet Q] \
#       [--ci-rate-usd-per-min R] \
#       [--toolchain CHANNEL] \
#       [--daemon off|auto] \
#       [--incremental off|auto] \
#       [--profile promote|cloud-diagnostic] \
#       [--archive-dir DIR] \
#       [--setup-only] \
#       [--smoke] \
#       [--require-publishable] \
#       [--allow-target-loss]
#
# Exit codes:
#   0  all requested scenarios PASS / REPORTED / DERIVED (or pure S0 bar miss under --allow-target-loss)
#   1  any scenario FAIL, nonzero timed command exit, or semantic check failure
#   2  usage, lock, setup, binary, or schema error
#   3  any scenario INCONCLUSIVE (fewer than --min-quiet quiet pairs or missing S5 inputs)
#   4  --require-publishable set and publishable == false (or measurement_valid == false under --allow-target-loss)
set -euo pipefail

RUNS=""
MIN_QUIET=""
WORKTREES=""
JOBS=""
SCENARIOS="S0,S1,S2,S3,S4a,S4b,S5"
CORPUS_REV="HEAD"
CI_RATE="0.008"
TOOLCHAIN=""
DAEMON_MODE="off"
INCREMENTAL_MODE="off"
PROFILE="promote"
ARCHIVE_DIR=""
SETUP_ONLY=0
SMOKE=0
REQUIRE_PUBLISHABLE=0
ALLOW_TARGET_LOSS=0
FAILED_SCENARIO=""
FAILED_MESSAGE=""
PROMOTE_REPORT_WRITTEN=0

die() { echo "promote: $*" >&2; exit 2; }
log() { echo "promote: $*" >&2; }
fail_scenario() {
  FAILED_SCENARIO="$1"
  FAILED_MESSAGE="$2"
  echo "promote: FAIL $1 $2" >&2
  exit 1
}

need_val() {
  [ "$#" -ge 2 ] || die "$1 requires a value"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --runs) need_val "$@"; RUNS="$2"; shift 2 ;;
    --min-quiet) need_val "$@"; MIN_QUIET="$2"; shift 2 ;;
    --scenarios) need_val "$@"; SCENARIOS="$2"; shift 2 ;;
    --corpus-rev) need_val "$@"; CORPUS_REV="$2"; shift 2 ;;
    --worktrees) need_val "$@"; WORKTREES="$2"; shift 2 ;;
    --jobs) need_val "$@"; JOBS="$2"; shift 2 ;;
    --ci-rate-usd-per-min) need_val "$@"; CI_RATE="$2"; shift 2 ;;
    --toolchain) need_val "$@"; [ -n "$2" ] || die "--toolchain must not be empty"; TOOLCHAIN="$2"; shift 2 ;;
    --archive-dir) need_val "$@"; [ -n "$2" ] || die "--archive-dir must not be empty"; ARCHIVE_DIR="$2"; shift 2 ;;
    --daemon) need_val "$@"; DAEMON_MODE="$2"; shift 2 ;;
    --incremental) need_val "$@"; INCREMENTAL_MODE="$2"; shift 2 ;;
    --profile) need_val "$@"; PROFILE="$2"; shift 2 ;;
    --setup-only) SETUP_ONLY=1; shift ;;
    --smoke) SMOKE=1; shift ;;
    --require-publishable) REQUIRE_PUBLISHABLE=1; shift ;;
    --allow-target-loss) ALLOW_TARGET_LOSS=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

case "$DAEMON_MODE" in
  off|auto) ;;
  *) die "--daemon must be off or auto: $DAEMON_MODE" ;;
esac
case "$INCREMENTAL_MODE" in
  off|auto) ;;
  *) die "--incremental must be off or auto: $INCREMENTAL_MODE" ;;
esac
case "$PROFILE" in
  promote|cloud-diagnostic) ;;
  *) die "--profile must be promote or cloud-diagnostic: $PROFILE" ;;
esac

NPROC="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
if [ "$SMOKE" -eq 1 ]; then
  [ -n "$RUNS" ] || RUNS=2
  [ -n "$MIN_QUIET" ] || MIN_QUIET=1
  [ -n "$WORKTREES" ] || WORKTREES=2
  MIN_RUNS_FLOOR=1
  MIN_QUIET_FLOOR=1
  QUIET_WAIT_SECS=15
elif [ "$PROFILE" = "cloud-diagnostic" ]; then
  [ -n "$RUNS" ] || RUNS=5
  [ -n "$MIN_QUIET" ] || MIN_QUIET=1
  [ -n "$WORKTREES" ] || WORKTREES=3
  MIN_RUNS_FLOOR=1
  MIN_QUIET_FLOOR=1
  QUIET_WAIT_SECS=15
else
  [ -n "$RUNS" ] || RUNS=10
  [ -n "$MIN_QUIET" ] || MIN_QUIET=8
  [ -n "$WORKTREES" ] || WORKTREES=3
  MIN_RUNS_FLOOR=8
  MIN_QUIET_FLOOR=8
  QUIET_WAIT_SECS=90
fi
if [ -z "$JOBS" ]; then
  JOBS=$(( NPROC < 4 ? NPROC : 4 ))
fi

is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
is_uint "$RUNS" || die "--runs must be a positive integer"
is_uint "$MIN_QUIET" || die "--min-quiet must be a positive integer"
is_uint "$WORKTREES" || die "--worktrees must be an integer"
is_uint "$JOBS" || die "--jobs must be an integer"

[ "$RUNS" -ge "$MIN_RUNS_FLOOR" ] || die "--runs must be at least $MIN_RUNS_FLOOR"
[ "$MIN_QUIET" -ge "$MIN_QUIET_FLOOR" ] || die "--min-quiet must be at least $MIN_QUIET_FLOOR"
[ "$MIN_QUIET" -le "$RUNS" ] || die "--min-quiet ($MIN_QUIET) must be <= --runs ($RUNS)"
[ "$WORKTREES" -ge 2 ] && [ "$WORKTREES" -le 8 ] || die "--worktrees must be in 2..=8"
[ "$JOBS" -ge 1 ] && [ "$JOBS" -le "$NPROC" ] || die "--jobs must be in 1..=$NPROC"

PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$CI_RATE" <<'EOF' || die "invalid --ci-rate-usd-per-min: $CI_RATE"
from decimal import Decimal, InvalidOperation
import sys
try:
    d = Decimal(sys.argv[1])
except InvalidOperation:
    sys.exit(1)
if not d.is_finite() or d <= 0 or d > Decimal("10.0"):
    sys.exit(1)
EOF

SCENARIO_LIST=()
SCENARIO_CSV=""
for s in ${SCENARIOS//,/ }; do
  case "$s" in
    S0|S1|S2|S3|S4a|S4b|S5) ;;
    *) die "unknown scenario: $s" ;;
  esac
  dup=0
  for existing in "${SCENARIO_LIST[@]:-}"; do
    [ "$existing" = "$s" ] && dup=1
  done
  if [ "$dup" -eq 0 ]; then
    SCENARIO_LIST+=("$s")
    SCENARIO_CSV="${SCENARIO_CSV:+$SCENARIO_CSV,}$s"
  fi
done
[ "${#SCENARIO_LIST[@]}" -gt 0 ] || die "--scenarios must not be empty"

: "${XQUA_HOME:?promote: XQUA_HOME must be set}"
: "${XQUA_BIN:?promote: XQUA_BIN must name a release xqua}"

case "$XQUA_HOME" in
  /tmp|/tmp/*) die "XQUA_HOME must not be under /tmp" ;;
  "$HOME/.xqua"|"$HOME/.xqua"/*) die "XQUA_HOME must not be under $HOME/.xqua" ;;
  "$HOME"/.cache/xqua-?*|"$HOME"/.xqua-e2e/?*) ;;
  *) die "XQUA_HOME must be under $HOME/.cache/xqua-* or $HOME/.xqua-e2e/" ;;
esac
case "$XQUA_HOME" in *..*) die "XQUA_HOME must not contain .." ;; esac

[ -x "$XQUA_BIN" ] || die "XQUA_BIN is not executable: $XQUA_BIN"
XQUA_BIN="$(readlink -f "$XQUA_BIN")"
IS_RELEASE_PATH=false
case "$XQUA_BIN" in
  */release/*) IS_RELEASE_PATH=true ;;
  *) die "XQUA_BIN must be a release build (a path through target/release): $XQUA_BIN" ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HAS_TEST_HOOKS="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$ROOT/scripts/bench" "$XQUA_BIN" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import bench_common as bc
print("true" if bc.has_test_hooks(sys.argv[2]) else "false")
EOF
)"

if [ -n "$ARCHIVE_DIR" ]; then
  ARCHIVE_DIR="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$ROOT/scripts/bench" "$ARCHIVE_DIR" "$ROOT" "$XQUA_HOME" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import bench_common as bc
try:
    print(bc.validate_archive_dir(sys.argv[2], sys.argv[3], xqua_home=sys.argv[4]))
except bc.BenchCommonError as exc:
    print(f"promote: {exc}", file=sys.stderr)
    sys.exit(2)
EOF
)" || exit 2
fi

export XQUA_HOME
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTDOC CARGO_TARGET_DIR CARGO_BUILD_JOBS RUSTFLAGS CARGO_HOME \
  CI GITHUB_ACTIONS BUILDKITE GITLAB_CI CIRCLECI JENKINS_URL TF_BUILD
if [ -n "$TOOLCHAIN" ]; then
  RUSTUP_TOOLCHAIN="$TOOLCHAIN"
else
  unset RUSTUP_TOOLCHAIN
  HOST_TRIPLE="$({ rustc -vV 2>/dev/null || true; } | awk '/^host:/ {print $2; exit}')"
  [ -n "$HOST_TRIPLE" ] || HOST_TRIPLE="x86_64-unknown-linux-gnu"
  RUSTUP_TOOLCHAIN="1.97.1-$HOST_TRIPLE"
fi
export RUSTUP_TOOLCHAIN

unset XQUA_NO_DAEMON
mkdir -p "$XQUA_HOME"
if [ "$DAEMON_MODE" = "off" ]; then
  if [ ! -f "$XQUA_HOME/config.toml" ]; then
    printf '[daemon]\nenabled = false\n' >"$XQUA_HOME/config.toml"
  else
    PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import bench_common as bc
bc.configure_home_daemon(sys.argv[2], "off")
' "$(dirname "$0")" "$XQUA_HOME"
  fi
fi

rustc -vV >/dev/null 2>&1 || die "missing rustc for toolchain $RUSTUP_TOOLCHAIN"
cargo -V >/dev/null 2>&1 || die "missing cargo for toolchain $RUSTUP_TOOLCHAIN"
clippy-driver -V >/dev/null 2>&1 || die "missing clippy-driver for toolchain $RUSTUP_TOOLCHAIN"

H="$XQUA_HOME"
P="${H}-promote-ws"
S0_XQUA="$P/s0/xqua"
S0_CARGO="$P/s0/cargo"
S1_XQUA="$P/s1/xqua"
S1_CARGO="$P/s1/cargo"
S2_XQUA="$P/s2/xqua"
S2_CARGO="$P/s2/cargo"
S3_XQUA="$P/s3/xqua"
S3_CARGO="$P/s3/cargo"
S4_XQUA="$P/s4/xqua"
S4_CARGO="$P/s4/cargo"
CARGO_HOME_PLAIN="$P/cargo-home"
DISK_GATE_US=5000

mkdir -p "$P" "$H/promote" "$H/results"
exec 9>"$H/promote/promote.lock"
flock -n 9 || die "promote.home_busy ($H/promote/promote.lock)"

STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STAMP="$(date -u +%Y%m%dT%H%M%S%NZ)"
RUN_DIR="$H/promote/runs/$STAMP"
mkdir -p "$RUN_DIR"

WIRE_REL="crates/xqua-sim-packs/src/wire.rs"
BUILD_RS_REL="crates/xqua-eco-rust/build.rs"

restore_fixtures() {
  local d
  if [ -f "$P/originals/wire.rs" ]; then
    for d in "$S2_XQUA" "$S2_CARGO" "$S4_XQUA" "$S4_CARGO"; do
      [ -d "$d/crates/xqua-sim-packs/src" ] && cp "$P/originals/wire.rs" "$d/$WIRE_REL"
    done
  fi
  if [ -f "$P/originals/build.rs" ]; then
    if [ -e "$P/originals/build_rs_in_corpus" ]; then
      for d in "$S4_XQUA" "$S4_CARGO"; do
        [ -d "$d/crates/xqua-eco-rust" ] && cp "$P/originals/build.rs" "$d/$BUILD_RS_REL"
      done
    else
      rm -f "$S4_XQUA/$BUILD_RS_REL" "$S4_CARGO/$BUILD_RS_REL"
    fi
  fi
}
cleanup_promote() {
  restore_fixtures
  if [ "$PROMOTE_REPORT_WRITTEN" -eq 0 ] && [ -n "${RUN_DIR:-}" ] && [ -s "$RUN_DIR/pairs.ndjson" ]; then
    local partial_out="$H/results/promote-$STAMP.json"
    if [ ! -e "$partial_out" ]; then
      ENDED_AT="${ENDED_AT:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
      FSYNC_BEFORE="${FSYNC_BEFORE:-{\"max_us\":0,\"median_us\":0,\"n\":0,\"p90_us\":0}}"
      FSYNC_AFTER="${FSYNC_AFTER:-$FSYNC_BEFORE}"
      write_meta_json 2>/dev/null || true
      if [ -s "$RUN_DIR/meta.json" ]; then
        PYTHONDONTWRITEBYTECODE=1 python3 -B -I "$ROOT/scripts/bench/promote_report.py" \
          --pairs "$RUN_DIR/pairs.ndjson" \
          --meta "$RUN_DIR/meta.json" \
          --scenarios "$SCENARIO_CSV" \
          --out "$partial_out" \
          --min-quiet "$MIN_QUIET" \
          --ci-rate-usd-per-min "$CI_RATE" >/dev/null 2>&1 || true
      fi
    fi
  fi
  if [ -n "$ARCHIVE_DIR" ] && [ -d "${RUN_DIR:-}" ]; then
    mkdir -p "$ARCHIVE_DIR/logs"
    for lf in engine.log cargo.log fetch.log pairs.ndjson meta.json; do
      [ -f "$RUN_DIR/$lf" ] && cp "$RUN_DIR/$lf" "$ARCHIVE_DIR/logs/$lf" 2>/dev/null || true
    done
    cp "$H"/results/promote-*.json "$ARCHIVE_DIR/" 2>/dev/null || true
  fi
  if [ "$DAEMON_MODE" = "auto" ]; then
    "$XQUA_BIN" daemon stop >/dev/null 2>&1 || true
  fi
}
trap 'cleanup_promote' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pin() { printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$1/rust-toolchain.toml"; }

# engine <dir> <out.json> <subcmd> [args...]
# Places --json (and --incremental auto when enabled, except on --via cargo)
# immediately after <subcmd> so flags always precede any `--` separator.
engine() {
  local dir="$1" out="$2" sub="$3" a via_cargo=0
  shift 3
  for a in "$@"; do
    [ "$a" = "--via" ] && via_cargo=1
  done
  local extra=()
  if [ "$INCREMENTAL_MODE" = "auto" ] && [ "$via_cargo" -eq 0 ]; then
    extra+=(--incremental auto)
  fi
  (cd "$dir" && "$XQUA_BIN" "$sub" --json "${extra[@]+"${extra[@]}"}" "$@") >"$out" 2>>"$RUN_DIR/engine.log"
}

plain_cargo() { # plain_cargo <ws> <target> <subcmd> [args...]
  local ws="$1" target="$2" sub="$3"
  shift 3
  (cd "$ws" && env -u XQUA_HOME CARGO_HOME="$CARGO_HOME_PLAIN" cargo "$sub" --locked --offline \
    --config 'source.crates-io.replace-with="xqua-vendor"' \
    --config "source.xqua-vendor.directory=\"$(cat "$P/vendor-dir")\"" \
    --target-dir "$target" "$@") >>"$RUN_DIR/cargo.log" 2>&1
}

plain_cargo_stdout() { # plain_cargo_stdout <ws> <target> <out> <subcmd> [args...]
  local ws="$1" target="$2" out="$3" sub="$4"
  shift 4
  (cd "$ws" && env -u XQUA_HOME CARGO_HOME="$CARGO_HOME_PLAIN" cargo "$sub" --locked --offline \
    --config 'source.crates-io.replace-with="xqua-vendor"' \
    --config "source.xqua-vendor.directory=\"$(cat "$P/vendor-dir")\"" \
    --target-dir "$target" "$@") >"$out" 2>>"$RUN_DIR/cargo.log"
}

vendor_id_from_json() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["receipt"]["vendor_id"])' "$1"
}

enginekey_from_json() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["enginekey"])' "$1"
}

extract_tree() { # extract_tree <commit> <dir>
  local commit="$1" dir="$2"
  rm -rf "$dir"
  mkdir -p "$dir"
  git -C "$ROOT" archive "$commit" | tar -x -C "$dir"
  pin "$dir"
}

# --- setup (idempotent per corpus commit). -----------------------------------
setup() {
  local commit k d
  commit="$(git -C "$ROOT" rev-parse "$CORPUS_REV^{commit}")" || die "bad --corpus-rev $CORPUS_REV"
  if [ -e "$P/corpus-commit" ] && [ "$(cat "$P/corpus-commit")" != "$commit" ]; then
    die "home was set up for corpus $(cat "$P/corpus-commit"), not $commit"
  fi
  if [ ! -e "$P/corpus-commit" ]; then
    log "extracting corpus $commit into $P"
    rm -rf "$P/s0" "$P/s1" "$P/s2" "$P/s3" "$P/s4" "$P/originals" "$CARGO_HOME_PLAIN"
    mkdir -p "$P/originals" "$CARGO_HOME_PLAIN"
    for d in "$S0_XQUA" "$S0_CARGO" "$S2_XQUA" "$S2_CARGO" "$S3_XQUA" "$S3_CARGO" "$S4_XQUA" "$S4_CARGO"; do
      extract_tree "$commit" "$d"
    done
    cp "$S0_XQUA/$WIRE_REL" "$P/originals/wire.rs"
    if [ -f "$S0_XQUA/$BUILD_RS_REL" ]; then
      cp "$S0_XQUA/$BUILD_RS_REL" "$P/originals/build.rs"
      touch "$P/originals/build_rs_in_corpus"
    else
      printf 'fn main() {\n    println!("cargo:rerun-if-changed=build.rs");\n}\n' >"$P/originals/build.rs"
    fi
    for d in "$S2_XQUA" "$S2_CARGO"; do
      git -C "$d" init -q
      git -C "$d" add -A
      git -C "$d" -c user.name=promote -c user.email=promote@localhost commit -q -m corpus-base
    done
    echo "$commit" >"$P/corpus-commit"
  fi

  for k in $(seq 1 "$WORKTREES"); do
    [ -d "$S1_XQUA/wt$k" ] || extract_tree "$commit" "$S1_XQUA/wt$k"
    [ -d "$S1_CARGO/wt$k" ] || extract_tree "$commit" "$S1_CARGO/wt$k"
  done

  restore_fixtures

  if [ ! -e "$P/fetched" ]; then
    log "fetching corpus lock (sole network step)"
    "$XQUA_BIN" fetch --manifest-path "$S0_XQUA/Cargo.toml" >"$RUN_DIR/fetch.log" 2>&1 \
      || die "xqua fetch failed (see $RUN_DIR/fetch.log)"
    touch "$P/fetched"
  fi

  if [ ! -s "$P/vendor-dir" ]; then
    log "resolving vendor dir via wt1 check"
    engine "$S1_XQUA/wt1" "$RUN_DIR/setup-wt1.json" check -j "$JOBS" || die "setup engine wt1 check"
    enginekey_from_json "$RUN_DIR/setup-wt1.json" >"$P/s1/wt1.enginekey"
    # Stock cargo needs the directory source, which only --via cargo writes.
    engine "$S1_XQUA/wt1" "$RUN_DIR/setup-cargo.json" check --via cargo || die "setup directory source"
    vendor_id_from_json "$RUN_DIR/setup-wt1.json" | sed "s|^|$H/build/vendor/dirs/|" >"$P/vendor-dir"
  fi

  if [ "$SETUP_ONLY" -eq 1 ]; then
    log "warming fixtures for --setup-only"
    warm_s1_wt1
    warm_s2
    warm_s3
    warm_s4
  fi
}

# --- quiet gate and fsync probes. --------------------------------------------
QUIET=false
IDLE=0
BO=0
quiet_gate() {
  local i id bo
  for i in $(seq 1 "$QUIET_WAIT_SECS"); do
    read -r id bo < <(vmstat 1 2 | tail -1 | awk '{print $15, $10}')
    IDLE="$id"
    BO="$bo"
    if [ "$id" -ge 85 ] && [ "$bo" -lt 2000 ]; then
      QUIET=true
      return 0
    fi
  done
  QUIET=false
}

fsync_probe() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$P/fsync-probe.bin" <<'EOF'
import json, os, sys, time
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
buf = b"x" * 4096
ns = []
for _ in range(50):
    os.write(fd, buf)
    t = time.monotonic_ns()
    os.fsync(fd)
    ns.append(time.monotonic_ns() - t)
os.close(fd)
os.unlink(path)
ns.sort()
us = lambda v: v // 1000
print(json.dumps({"n": 50, "median_us": us(ns[24]), "p90_us": us(ns[44]), "max_us": us(ns[-1])}, sort_keys=True))
EOF
}

disk_probe() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$P/fsync-probe-pair.bin" <<'EOF'
import os, sys, time
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
ns = []
for _ in range(5):
    os.write(fd, b"x" * 4096)
    t = time.monotonic_ns()
    os.fsync(fd)
    ns.append(time.monotonic_ns() - t)
os.close(fd)
os.unlink(path)
print(sorted(ns)[2] // 1000)
EOF
}

now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

# record_pair <scenario> <pair_idx> <xqua_ms> <cargo_ms> <first> <sem_ok> <sem_detail_json> [before_us after_us]
record_pair() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$@" "$QUIET" "$IDLE" "$BO" "$DISK_GATE_US" >>"$RUN_DIR/pairs.ndjson" <<'EOF'
import json, sys
probes = sys.argv[8:-4]
sid, idx, x_ms, c_ms, first, sem_ok, sem_json = sys.argv[1:8]
quiet, idle, bo, gate_us = sys.argv[-4:]
pair = {
    "scenario": sid,
    "pair_index": int(idx),
    "xqua_ms": int(x_ms),
    "cargo_ms": int(c_ms),
    "first": first,
    "quiet": quiet == "true",
    "idle": int(idle),
    "bo": int(bo),
    "semantic_ok": sem_ok == "true",
    "semantic_detail": json.loads(sem_json),
}
if probes:
    before, after = int(probes[0]), int(probes[1])
    pair.update({
        "fsync_before_us": before,
        "fsync_after_us": after,
        "disk_ok": before < int(gate_us),
        "disk_after_ok": after < int(gate_us),
    })
print(json.dumps(pair, sort_keys=True))
EOF
}

# --- reset & warmup helpers. -------------------------------------------------
reset_engine_cold() {
  local d
  for d in "$S0_XQUA/target" "$H/build/engine/dirs" "$H/build/shared/u" "$H/build/shared/r" \
    "$H/build/shared/trash" "$H/build/shared/tmp" "$H/state/trash"; do
    if [ -e "$d" ]; then
      chmod -R u+w "$d" 2>/dev/null || true
      rm -rf "$d"
    fi
  done
  rm -f "$H"/build/engine/owners/*.json "$H"/build/shared/ledger \
    "$H"/build/shared/gc.pending "$H"/build/shared/gc.last_full
  mkdir -p "$H/build/shared/u" "$H/build/shared/r" "$H/build/shared/trash" "$H/build/shared/tmp"
}

clean_s1_worktree() { # clean_s1_worktree <k>
  local k="$1" wt="$S1_XQUA/wt$k" ek_file="$P/s1/wt${k}.enginekey" ek
  if [ -e "$wt/target" ]; then
    chmod -R u+w "$wt/target" 2>/dev/null || true
    rm -rf "$wt/target"
  fi
  if [ -s "$ek_file" ]; then
    ek="$(cat "$ek_file")"
    if [ -n "$ek" ] && [ -e "$H/build/engine/dirs/$ek" ]; then
      chmod -R u+w "$H/build/engine/dirs/$ek" 2>/dev/null || true
      rm -rf "$H/build/engine/dirs/$ek"
    fi
    rm -f "$H/build/engine/owners/$ek.json"
  fi
  # Also clean any owner file pointing to this worktree root.
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$H" "$wt" <<'EOF'
import json, os, shutil, sys
h, wt = sys.argv[1], os.path.realpath(sys.argv[2])
owners = os.path.join(h, "build", "engine", "owners")
if not os.path.isdir(owners):
    sys.exit(0)
for fn in os.listdir(owners):
    if not fn.endswith(".json"):
        continue
    p = os.path.join(owners, fn)
    try:
        root = json.load(open(p)).get("root", "")
    except Exception:
        continue
    if root and os.path.realpath(root) == wt:
        ek = fn[:-5]
        d = os.path.join(h, "build", "engine", "dirs", ek)
        if os.path.exists(d):
            shutil.rmtree(d, ignore_errors=True)
        try:
            os.unlink(p)
        except OSError:
            pass
EOF
  rm -rf "$P/s1/cargo-target-$k"
}

warm_s1_wt1() {
  log "S1: warming wt1 once"
  engine "$S1_XQUA/wt1" "$RUN_DIR/s1-warm-wt1.json" check -j "$JOBS" || die "S1 wt1 xqua warmup"
  enginekey_from_json "$RUN_DIR/s1-warm-wt1.json" >"$P/s1/wt1.enginekey"
  plain_cargo "$S1_CARGO/wt1" "$P/s1/cargo-target-1" check -j "$JOBS" || die "S1 wt1 cargo warmup"
}

warm_s2() {
  log "S2: restoring clean HEAD and warming test builds + intel index"
  restore_fixtures
  sleep 1.2
  (cd "$S2_XQUA" && "$XQUA_BIN" intel index --json) >"$RUN_DIR/s2-intel-index.json" 2>>"$RUN_DIR/engine.log" \
    || die "S2 xqua intel index"
  (cd "$S2_XQUA" && "$XQUA_BIN" intel impact --files Cargo.toml --json) >"$RUN_DIR/s2-total-targets.json" 2>>"$RUN_DIR/engine.log" \
    || die "S2 xqua intel impact"
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["data"]["affected_targets"]))' \
    "$RUN_DIR/s2-total-targets.json" >"$P/s2/total-targets"
  engine "$S2_XQUA" "$RUN_DIR/s2-warm-xqua.json" test --no-run -j "$JOBS" || die "S2 xqua test --no-run warmup"
  engine "$S2_XQUA" "$RUN_DIR/s2-warm-xqua-leaf.json" test -p xqua-sim-packs --no-run -j "$JOBS" || die "S2 xqua leaf test warmup"
  plain_cargo "$S2_CARGO" "$P/s2/cargo-target" test --workspace --no-run -j "$JOBS" || die "S2 cargo test --no-run warmup"
  sleep 1.2
}

warm_s3() {
  log "S3: warming check -> build -> clippy + settling cycle"
  engine "$S3_XQUA" "$RUN_DIR/s3-warm-check.json" check -j "$JOBS" || die "S3 xqua check warmup"
  engine "$S3_XQUA" "$RUN_DIR/s3-warm-build.json" build -j "$JOBS" || die "S3 xqua build warmup"
  engine "$S3_XQUA" "$RUN_DIR/s3-warm-clippy.json" clippy --workspace --all-targets -j "$JOBS" -- -D warnings \
    || die "S3 xqua clippy warmup"
  plain_cargo "$S3_CARGO" "$P/s3/cargo-target" check -j "$JOBS" || die "S3 cargo check warmup"
  plain_cargo "$S3_CARGO" "$P/s3/cargo-target" build -j "$JOBS" || die "S3 cargo build warmup"
  plain_cargo "$S3_CARGO" "$P/s3/cargo-target" clippy --workspace --all-targets -j "$JOBS" -- -D warnings \
    || die "S3 cargo clippy warmup"
  sleep 1.2
  engine "$S3_XQUA" "$RUN_DIR/s3-settle-check.json" check -j "$JOBS" || die "S3 xqua check settle"
  engine "$S3_XQUA" "$RUN_DIR/s3-settle-build.json" build -j "$JOBS" || die "S3 xqua build settle"
  engine "$S3_XQUA" "$RUN_DIR/s3-settle-clippy.json" clippy --workspace --all-targets -j "$JOBS" -- -D warnings \
    || die "S3 xqua clippy settle"
  sleep 1.2
}

warm_s4() {
  log "S4: restoring clean HEAD (wire.rs + build.rs) and warming check"
  restore_fixtures
  sleep 1.2
  engine "$S4_XQUA" "$RUN_DIR/s4-warm-xqua.json" check -j "$JOBS" || die "S4 xqua warmup"
  plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || die "S4 cargo warmup"
  sleep 1.2
}

# --- scenarios. --------------------------------------------------------------
S1_DISK_XQUA=0
S1_DISK_CARGO=0
S4B_AUDIT_XQUA="null"
S4B_AUDIT_CARGO="null"

run_s0() {
  local gated=0 attempted=0 i s x_ms c_ms first before after out sem_out sem_ok sem_detail
  log "S0: cold single-checkout anchor (target $RUNS quiet disk-gated pairs, max $((2 * RUNS)))"
  for i in $(seq 1 $((2 * RUNS))); do
    [ "$gated" -lt "$RUNS" ] || break
    attempted=$i
    reset_engine_cold
    rm -rf "$P/s0/cargo-target"
    sync
    quiet_gate
    before="$(disk_probe)"
    out="$RUN_DIR/s0-pair-$i.json"
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms); engine "$S0_XQUA" "$out" check -j "$JOBS" || fail_scenario S0 "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
      s=$(now_ms); plain_cargo "$S0_CARGO" "$P/s0/cargo-target" check -j "$JOBS" || fail_scenario S0 "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms); plain_cargo "$S0_CARGO" "$P/s0/cargo-target" check -j "$JOBS" || fail_scenario S0 "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
      s=$(now_ms); engine "$S0_XQUA" "$out" check -j "$JOBS" || fail_scenario S0 "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
    fi
    after="$(disk_probe)"
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$out" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["data"]
executed = int(d.get("executed") or 0)
ok = executed > 0
print("true" if ok else "false")
print(json.dumps({"executed": executed, "units": d.get("units")}, sort_keys=True))
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    record_pair S0 "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail" "$before" "$after"
    if [ "$QUIET" = true ] && [ "$before" -lt "$DISK_GATE_US" ]; then
      gated=$((gated + 1))
    fi
  done
  log "S0: $attempted pairs attempted, $gated quiet and disk gated"
}

run_s1() {
  local gated=0 attempted=0 i k s x_ms c_ms first before after out sem_out sem_ok sem_detail
  warm_s1_wt1
  log "S1: multi-worktree shared store reuse (W=$WORKTREES, target $RUNS quiet disk-gated pairs)"
  for i in $(seq 1 $((2 * RUNS))); do
    [ "$gated" -lt "$RUNS" ] || break
    attempted=$i
    for k in $(seq 2 "$WORKTREES"); do
      clean_s1_worktree "$k"
    done
    sync
    quiet_gate
    before="$(disk_probe)"
    x_ms=0
    c_ms=0
    local x_outs=()
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms)
      for k in $(seq 2 "$WORKTREES"); do
        out="$RUN_DIR/s1-pair-${i}-wt${k}.json"
        engine "$S1_XQUA/wt$k" "$out" check -j "$JOBS" || fail_scenario S1 "xqua wt$k nonzero on pair $i"
        enginekey_from_json "$out" >"$P/s1/wt${k}.enginekey"
        x_outs+=("$out")
      done
      x_ms=$(( $(now_ms) - s ))
      s=$(now_ms)
      for k in $(seq 2 "$WORKTREES"); do
        plain_cargo "$S1_CARGO/wt$k" "$P/s1/cargo-target-$k" check -j "$JOBS" || fail_scenario S1 "cargo wt$k nonzero on pair $i"
      done
      c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms)
      for k in $(seq 2 "$WORKTREES"); do
        plain_cargo "$S1_CARGO/wt$k" "$P/s1/cargo-target-$k" check -j "$JOBS" || fail_scenario S1 "cargo wt$k nonzero on pair $i"
      done
      c_ms=$(( $(now_ms) - s ))
      s=$(now_ms)
      for k in $(seq 2 "$WORKTREES"); do
        out="$RUN_DIR/s1-pair-${i}-wt${k}.json"
        engine "$S1_XQUA/wt$k" "$out" check -j "$JOBS" || fail_scenario S1 "xqua wt$k nonzero on pair $i"
        enginekey_from_json "$out" >"$P/s1/wt${k}.enginekey"
        x_outs+=("$out")
      done
      x_ms=$(( $(now_ms) - s ))
    fi
    after="$(disk_probe)"
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "${x_outs[@]}" <<'EOF'
import json, sys
per_wt = []
ok = True
total_shared = 0
total_portable = 0
total_executed = 0
for p in sys.argv[1:]:
    d = json.load(open(p))["data"]
    sh = int(d.get("shared_hits") or 0)
    ep = int(d.get("executed_portable") or 0)
    ex = int(d.get("executed") or 0)
    total_shared += sh
    total_portable += ep
    total_executed += ex
    if sh <= 0 or ep != 0:
        ok = False
    per_wt.append({"shared_hits": sh, "executed_portable": ep, "executed": ex})
print("true" if ok else "false")
print(json.dumps({
    "shared_hits": total_shared,
    "executed_portable": total_portable,
    "executed": total_executed,
    "per_worktree": per_wt,
}, sort_keys=True))
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    record_pair S1 "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail" "$before" "$after"
    if [ "$QUIET" = true ] && [ "$before" -lt "$DISK_GATE_US" ]; then
      gated=$((gated + 1))
    fi
  done
  log "S1: $attempted pairs attempted, $gated quiet and disk gated"

  # Measure fair disk usage across all W built worktrees (wt1..wtW + build/shared vs cargo wt1..wtW).
  read -r S1_DISK_XQUA S1_DISK_CARGO < <(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$H" "$P" "$WORKTREES" <<'EOF'
import os, subprocess, sys
h, p, w = sys.argv[1], sys.argv[2], int(sys.argv[3])
def du(path):
    if not os.path.exists(path):
        return 0
    r = subprocess.run(["du", "-sb", path], capture_output=True, text=True)
    return int(r.stdout.split()[0]) if r.returncode == 0 and r.stdout.strip() else 0
x_total = du(os.path.join(h, "build", "shared"))
c_total = 0
for k in range(1, w + 1):
    x_total += du(os.path.join(p, "s1", "xqua", f"wt{k}", "target"))
    ek_path = os.path.join(p, "s1", f"wt{k}.enginekey")
    if os.path.isfile(ek_path):
        ek = open(ek_path).read().strip()
        if ek:
            x_total += du(os.path.join(h, "build", "engine", "dirs", ek))
    c_total += du(os.path.join(p, "s1", f"cargo-target-{k}"))
print(x_total, c_total)
EOF
)
}

run_s2() {
  local i s x_ms c_ms first out sem_out sem_ok sem_detail total_targets
  warm_s2
  total_targets="$(cat "$P/s2/total-targets")"
  log "S2: affected-only tests vs workspace tests ($RUNS pairs, workspace_targets=$total_targets)"
  for i in $(seq 1 "$RUNS"); do
    cp "$P/originals/wire.rs" "$S2_XQUA/$WIRE_REL"
    cp "$P/originals/wire.rs" "$S2_CARGO/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S2: u64 = %d;\n' "$i" >>"$S2_XQUA/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S2: u64 = %d;\n' "$i" >>"$S2_CARGO/$WIRE_REL"
    sleep 1.2
    quiet_gate
    out="$RUN_DIR/s2-pair-$i.json"
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms); engine "$S2_XQUA" "$out" test --affected -j "$JOBS" || fail_scenario S2 "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
      s=$(now_ms); plain_cargo "$S2_CARGO" "$P/s2/cargo-target" test --workspace -j "$JOBS" || fail_scenario S2 "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms); plain_cargo "$S2_CARGO" "$P/s2/cargo-target" test --workspace -j "$JOBS" || fail_scenario S2 "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
      s=$(now_ms); engine "$S2_XQUA" "$out" test --affected -j "$JOBS" || fail_scenario S2 "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
    fi
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$out" "$total_targets" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["data"]
total_targets = int(sys.argv[2])
aff = d.get("affected") or {}
tests = d.get("tests") or {}
widened = aff.get("widened")
skipped_all = aff.get("skipped_all")
selected = aff.get("selected_targets") or []
passed = int(tests.get("passed") or 0)
failed = int(tests.get("failed") or 0)
ok = (
    widened == "none"
    and skipped_all is False
    and len(selected) > 0
    and len(selected) < total_targets
    and passed > 0
    and failed == 0
)
print("true" if ok else "false")
print(json.dumps({
    "widened": widened,
    "skipped_all": skipped_all,
    "selected_targets": len(selected),
    "total_workspace_targets": total_targets,
    "tests_passed": passed,
    "tests_failed": failed,
    "executed": d.get("executed"),
}, sort_keys=True))
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    record_pair S2 "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail"
  done
  restore_fixtures
}

run_s3() {
  local i s x_ms c_ms first out_c out_b out_l sem_out sem_ok sem_detail
  warm_s3
  log "S3: warm mode alternation check -> build -> clippy ($RUNS pairs)"
  xqua_cycle() {
    engine "$S3_XQUA" "$1" check -j "$JOBS" || fail_scenario S3 "xqua check nonzero on pair $4"
    engine "$S3_XQUA" "$2" build -j "$JOBS" || fail_scenario S3 "xqua build nonzero on pair $4"
    engine "$S3_XQUA" "$3" clippy --workspace --all-targets -j "$JOBS" -- -D warnings \
      || fail_scenario S3 "xqua clippy nonzero on pair $4"
  }
  cargo_cycle() {
    plain_cargo "$S3_CARGO" "$P/s3/cargo-target" check -j "$JOBS" || fail_scenario S3 "cargo check nonzero on pair $1"
    plain_cargo "$S3_CARGO" "$P/s3/cargo-target" build -j "$JOBS" || fail_scenario S3 "cargo build nonzero on pair $1"
    plain_cargo "$S3_CARGO" "$P/s3/cargo-target" clippy --workspace --all-targets -j "$JOBS" -- -D warnings \
      || fail_scenario S3 "cargo clippy nonzero on pair $1"
  }
  for i in $(seq 1 "$RUNS"); do
    quiet_gate
    out_c="$RUN_DIR/s3-pair-${i}-check.json"
    out_b="$RUN_DIR/s3-pair-${i}-build.json"
    out_l="$RUN_DIR/s3-pair-${i}-clippy.json"
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms); xqua_cycle "$out_c" "$out_b" "$out_l" "$i"; x_ms=$(( $(now_ms) - s ))
      s=$(now_ms); cargo_cycle "$i"; c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms); cargo_cycle "$i"; c_ms=$(( $(now_ms) - s ))
      s=$(now_ms); xqua_cycle "$out_c" "$out_b" "$out_l" "$i"; x_ms=$(( $(now_ms) - s ))
    fi
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$out_c" "$out_b" "$out_l" <<'EOF'
import json, sys
dc = json.load(open(sys.argv[1]))["data"]
db = json.load(open(sys.argv[2]))["data"]
dl = json.load(open(sys.argv[3]))["data"]
def g(d):
    io = d.get("io") or {}
    return int(d.get("executed") or 0), int(d.get("shared_hits") or 0), int(io.get("fsyncs") or 0)
ce, cs, cf = g(dc)
be, bs, bf = g(db)
le, ls, lf = g(dl)
ok = (
    ce == 0 and cs == 0 and cf <= 2
    and be == 0 and bs == 0 and bf <= 2
    and le == 0 and lf <= 2
)
print("true" if ok else "false")
print(json.dumps({
    "executed": ce + be + le,
    "shared_hits": cs + bs + ls,
    "io_fsyncs": max(cf, bf, lf),
    "check": {"executed": ce, "shared_hits": cs, "fsyncs": cf},
    "build": {"executed": be, "shared_hits": bs, "fsyncs": bf},
    "clippy": {"executed": le, "shared_hits": ls, "fsyncs": lf},
}, sort_keys=True))
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    record_pair S3 "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail"
  done
}

run_s4a() {
  local i s x_ms c_ms first out sem_out sem_ok sem_detail
  warm_s4
  if [ "$INCREMENTAL_MODE" = "auto" ]; then
    cp "$P/originals/wire.rs" "$S4_XQUA/$WIRE_REL"
    cp "$P/originals/wire.rs" "$S4_CARGO/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A_SEED: u64 = 0;\n' >>"$S4_XQUA/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A_SEED: u64 = 0;\n' >>"$S4_CARGO/$WIRE_REL"
    sleep 1.2
    engine "$S4_XQUA" "$RUN_DIR/s4a-seed-xqua.json" check -j "$JOBS" || die "S4a incremental seed xqua"
    plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || die "S4a incremental seed cargo"
    sleep 1.2
  fi
  log "S4a: incremental leaf edit in $WIRE_REL ($RUNS pairs)"
  for i in $(seq 1 "$RUNS"); do
    cp "$P/originals/wire.rs" "$S4_XQUA/$WIRE_REL"
    cp "$P/originals/wire.rs" "$S4_CARGO/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A: u64 = %d;\n' "$i" >>"$S4_XQUA/$WIRE_REL"
    printf '\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A: u64 = %d;\n' "$i" >>"$S4_CARGO/$WIRE_REL"
    sleep 1.2
    quiet_gate
    out="$RUN_DIR/s4a-pair-$i.json"
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms); engine "$S4_XQUA" "$out" check -j "$JOBS" || fail_scenario S4a "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
      s=$(now_ms); plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || fail_scenario S4a "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms); plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || fail_scenario S4a "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
      s=$(now_ms); engine "$S4_XQUA" "$out" check -j "$JOBS" || fail_scenario S4a "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
    fi
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$out" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["data"]
ex = int(d.get("executed") or 0)
ok = 1 <= ex <= 2
print("true" if ok else "false")
print(json.dumps({"executed": ex, "units": d.get("units")}, sort_keys=True))
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    record_pair S4a "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail"
  done
  restore_fixtures
}

run_s4b() {
  local i s x_ms c_ms first out sem_out sem_ok sem_detail last_xqua_exec=0
  # S4a and S4b share s4/; stage originals/build.rs explicitly when the corpus
  # no longer checks in crates/xqua-eco-rust/build.rs (v0.13.0+).
  restore_fixtures
  cp "$P/originals/build.rs" "$S4_XQUA/$BUILD_RS_REL"
  cp "$P/originals/build.rs" "$S4_CARGO/$BUILD_RS_REL"
  sleep 1.2
  engine "$S4_XQUA" "$RUN_DIR/s4b-warm-xqua.json" check -j "$JOBS" || die "S4b xqua warmup"
  plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || die "S4b cargo warmup"
  sleep 1.2
  log "S4b: build-script output cutoff in $BUILD_RS_REL ($RUNS pairs)"
  for i in $(seq 1 "$RUNS"); do
    cp "$P/originals/build.rs" "$S4_XQUA/$BUILD_RS_REL"
    cp "$P/originals/build.rs" "$S4_CARGO/$BUILD_RS_REL"
    printf '\n// promote-nonce-%d\n' "$i" >>"$S4_XQUA/$BUILD_RS_REL"
    printf '\n// promote-nonce-%d\n' "$i" >>"$S4_CARGO/$BUILD_RS_REL"
    sleep 1.2
    quiet_gate
    out="$RUN_DIR/s4b-pair-$i.json"
    if [ $((i % 2)) -eq 1 ]; then
      first=xqua
      s=$(now_ms); engine "$S4_XQUA" "$out" check -j "$JOBS" || fail_scenario S4b "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
      s=$(now_ms); plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || fail_scenario S4b "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
    else
      first=cargo
      s=$(now_ms); plain_cargo "$S4_CARGO" "$P/s4/cargo-target" check -j "$JOBS" || fail_scenario S4b "cargo nonzero on pair $i"; c_ms=$(( $(now_ms) - s ))
      s=$(now_ms); engine "$S4_XQUA" "$out" check -j "$JOBS" || fail_scenario S4b "xqua nonzero on pair $i"; x_ms=$(( $(now_ms) - s ))
    fi
    sem_out="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$out" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["data"]
ex = int(d.get("executed") or 0)
ok = 2 <= ex <= 3
print("true" if ok else "false")
print(json.dumps({"executed": ex, "units": d.get("units")}, sort_keys=True))
print(ex)
EOF
)"
    sem_ok="$(printf '%s\n' "$sem_out" | sed -n '1p')"
    sem_detail="$(printf '%s\n' "$sem_out" | sed -n '2p')"
    last_xqua_exec="$(printf '%s\n' "$sem_out" | sed -n '3p')"
    record_pair S4b "$i" "$x_ms" "$c_ms" "$first" "$sem_ok" "$sem_detail"
  done

  # Deterministic Cargo unit-count audit pass (timed Cargo runs stay stock).
  cp "$P/originals/build.rs" "$S4_CARGO/$BUILD_RS_REL"
  printf '\n// promote-nonce-audit-%s\n' "$STAMP" >>"$S4_CARGO/$BUILD_RS_REL"
  sleep 1.2
  if plain_cargo_stdout "$S4_CARGO" "$P/s4/cargo-target" "$RUN_DIR/s4b-cargo-audit.ndjson" \
    check -j "$JOBS" --message-format=json; then
    S4B_AUDIT_CARGO="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$RUN_DIR/s4b-cargo-audit.ndjson" <<'EOF'
import json, sys
non_fresh = 0
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        m = json.loads(line)
    except Exception:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("fresh") is False:
        non_fresh += 1
print(non_fresh)
EOF
)"
  fi
  S4B_AUDIT_XQUA="$last_xqua_exec"
  restore_fixtures
}

write_meta_json() {
  local commit dirty diff_sha corpus_commit
  commit="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)"
  dirty=false
  [ -z "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ] || dirty=true
  diff_sha="$(git -C "$ROOT" diff HEAD 2>/dev/null | sha256sum | cut -d' ' -f1)"
  corpus_commit="$(cat "$P/corpus-commit" 2>/dev/null || echo "$commit")"

  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - \
    "$ROOT/scripts/bench" \
    "$RUN_DIR/meta.json" \
    "$H" "$RUN_DIR" "$XQUA_BIN" "$IS_RELEASE_PATH" "$HAS_TEST_HOOKS" \
    "$commit" "$dirty" "$diff_sha" "$corpus_commit" \
    "$RUNS" "$WORKTREES" "$JOBS" "$SMOKE" "$DAEMON_MODE" "$INCREMENTAL_MODE" "$PROFILE" \
    "$STARTED_AT" "$ENDED_AT" "$DISK_GATE_US" \
    "$FSYNC_BEFORE" "$FSYNC_AFTER" \
    "$RUSTUP_TOOLCHAIN" "$S1_DISK_XQUA" "$S1_DISK_CARGO" \
    "$S4B_AUDIT_XQUA" "$S4B_AUDIT_CARGO" \
    "$FAILED_SCENARIO" "$FAILED_MESSAGE" <<'EOF'
import json, os, subprocess, sys

(
    bench_dir,
    meta_path,
    h, run_dir, xqua_bin, is_rel, has_hooks,
    commit, dirty, diff_sha, corpus_commit,
    runs, worktrees, jobs, smoke, daemon_mode, incremental_mode, profile,
    started_at, ended_at, disk_gate_us,
    fsync_before, fsync_after,
    toolchain_channel, s1_xqua, s1_cargo,
    s4b_xqua, s4b_cargo,
    failed_sid, failed_msg,
) = sys.argv[1:]

if bench_dir not in sys.path:
    sys.path.insert(0, bench_dir)
import bench_common as bc

def sh(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True)
        return r.returncode, r.stdout.strip()
    except OSError:
        return 127, ""

def du(path):
    if not os.path.exists(path):
        return 0
    rc, out = sh(["du", "-sb", path])
    return int(out.split()[0]) if rc == 0 and out else 0

host = bc.collect_host_metadata(h)

_, rustc_vv = sh(["rustc", "-vV"])
_, cargo_v = sh(["cargo", "-V"])
_, clippy_v = sh(["clippy-driver", "-V"])
_, xqua_ver = sh([xqua_bin, "version"])
_, xqua_sha_line = sh(["sha256sum", xqua_bin])
xqua_sha = xqua_sha_line.split()[0] if xqua_sha_line else ""

meta = {
    "commit": commit,
    "dirty": dirty == "true",
    "diff_sha256": diff_sha,
    "corpus_commit": corpus_commit,
    "runs": int(runs),
    "worktrees": int(worktrees),
    "jobs": int(jobs),
    "smoke": smoke == "1",
    "daemon_mode": daemon_mode,
    "incremental_mode": incremental_mode,
    "profile": profile,
    "started_at": started_at,
    "ended_at": ended_at,
    "host": host,
    "toolchain": {
        "channel": toolchain_channel,
        "rustc_vv": rustc_vv,
        "cargo_v": cargo_v,
        "clippy_driver_v": clippy_v,
    },
    "xqua": {
        "bin": xqua_bin,
        "version": xqua_ver,
        "sha256": xqua_sha,
        "is_release_path": is_rel == "true",
        "has_test_hooks": has_hooks == "true",
    },
    "disk_gate_us": int(disk_gate_us),
    "fsync_probe": {
        "before": json.loads(fsync_before),
        "after": json.loads(fsync_after),
    },
    "s1_disk_bytes": {
        "xqua_total": int(s1_xqua),
        "cargo_total": int(s1_cargo),
    },
    "store_bytes": du(os.path.join(h, "build", "shared")),
    "pack_bytes": du(os.path.join(h, "cas", "packs")),
    "raw_dir": run_dir,
}
if s4b_xqua != "null" or s4b_cargo != "null":
    meta["s4b_audit_units"] = {
        "xqua_executed": None if s4b_xqua == "null" else int(s4b_xqua),
        "cargo_executed": None if s4b_cargo == "null" else int(s4b_cargo),
    }
if failed_sid:
    actor = "baseline_failed" if "cargo" in failed_msg.lower() else "xqua_failed"
    meta["scenario_failures"] = {
        failed_sid: {
            "actor": actor,
            "phase": "timed_pair",
            "message": failed_msg,
        }
    }

with open(meta_path, "w", encoding="utf-8") as f:
    json.dump(meta, f, sort_keys=True)
EOF
}

# --- main execution. ---------------------------------------------------------
setup
if [ "$SETUP_ONLY" -eq 1 ]; then
  log "setup done in $P"
  exit 0
fi

FSYNC_BEFORE="$(fsync_probe)"
: >"$RUN_DIR/pairs.ndjson"

for sid in "${SCENARIO_LIST[@]}"; do
  case "$sid" in
    S0) run_s0 ;;
    S1) run_s1 ;;
    S2) run_s2 ;;
    S3) run_s3 ;;
    S4a) run_s4a ;;
    S4b) run_s4b ;;
    S5) ;; # derived_proxy computed by promote_report.py
  esac
done

FSYNC_AFTER="$(fsync_probe)"
ENDED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
write_meta_json

OUT="$H/results/promote-$STAMP.json"
[ ! -e "$OUT" ] || die "$OUT already exists"
PROMOTE_REPORT_WRITTEN=1

REPORT_ARGS=(
  --pairs "$RUN_DIR/pairs.ndjson"
  --meta "$RUN_DIR/meta.json"
  --scenarios "$SCENARIO_CSV"
  --out "$OUT"
  --min-quiet "$MIN_QUIET"
  --ci-rate-usd-per-min "$CI_RATE"
)
if [ "$REQUIRE_PUBLISHABLE" -eq 1 ]; then
  REPORT_ARGS+=(--require-publishable)
fi
if [ "$ALLOW_TARGET_LOSS" -eq 1 ]; then
  REPORT_ARGS+=(--allow-target-loss)
fi

PYTHONDONTWRITEBYTECODE=1 python3 -B -I "$ROOT/scripts/bench/promote_report.py" "${REPORT_ARGS[@]}"
