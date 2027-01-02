#!/usr/bin/env bash
# Benchmark harness: warm no-op and cold engine runs against plain
# cargo over the same vendor dir, interleaved and quiet-gated.
#
#   XQUA_HOME=$HOME/.cache/xqua-bench-<run> XQUA_BIN=<release xqua> \
#     scripts/bench/bench.sh [--runs N] [--workload a,b,...] [--corpus-rev REV] \
#       [--toolchain CHANNEL] [--daemon off|auto] [--archive-dir DIR] [--setup-only]
#
# Workloads and bars (medians over quiet pairs only):
#   noop-check, noop-build    corpus warm no-op            engine <= 1.25 x cargo
#   copy2-check, copy2-build  second checkout, same home   engine <= 1.25 x cargo
#   noop-tiny, noop-tiny-check two path crates             engine <= cargo + 40 ms
#   cold-check                check -j 4, empty target and store, warm CAS   <= 1.15 x
#   cold-check-emptycas       the same with the CAS reset to its post-fetch state (reported)
# A cold workload also takes a 5-sample 4 KiB write plus fsync probe before
# and after each pair. The probe never filters a verdict: every
# bar is judged on the quiet pairs. A pair whose pre-pair probe median is
# under 5 ms is "disk gated"; cold pairs repeat until --runs of them are quiet
# and disk gated or 2 x --runs pairs were attempted, and the report carries
# the disk-gated and the ungated medians beside the judged one.
# Setup is idempotent and kept in the home, so workloads can run in separate
# invocations. The corpus `xqua fetch` is the only network step. Each
# invocation writes $XQUA_HOME/results/bench-<utc>.json (never overwritten)
# and exits 0 (every verdict PASS or REPORTED), 1 (any FAIL), 3 (any
# INCONCLUSIVE: fewer than 8 quiet pairs), or 2 (usage or setup error).
set -euo pipefail

RUNS=10
WORKLOADS="noop-tiny,noop-tiny-check,noop-check,noop-build,copy2-check,copy2-build,cold-check,cold-check-emptycas"
CORPUS_REV="HEAD"
TOOLCHAIN=""
DAEMON_MODE="off"
ARCHIVE_DIR=""
SETUP_ONLY=0

die() { echo "bench: $*" >&2; exit 2; }
log() { echo "bench: $*" >&2; }
need_val() { [ "$#" -ge 2 ] || die "$1 requires a value"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --runs) need_val "$@"; RUNS="$2"; shift 2 ;;
    --workload) need_val "$@"; WORKLOADS="$2"; shift 2 ;;
    --corpus-rev) need_val "$@"; CORPUS_REV="$2"; shift 2 ;;
    --toolchain) need_val "$@"; [ -n "$2" ] || die "--toolchain must not be empty"; TOOLCHAIN="$2"; shift 2 ;;
    --daemon) need_val "$@"; DAEMON_MODE="$2"; shift 2 ;;
    --archive-dir) need_val "$@"; [ -n "$2" ] || die "--archive-dir must not be empty"; ARCHIVE_DIR="$2"; shift 2 ;;
    --setup-only) SETUP_ONLY=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

case "$RUNS" in ''|*[!0-9]*) die "--runs must be a number" ;; esac
[ "$RUNS" -ge 10 ] || die "--runs must be at least 10"
case "$DAEMON_MODE" in
  off|auto) ;;
  *) die "--daemon must be off or auto: $DAEMON_MODE" ;;
esac
: "${XQUA_HOME:?bench: XQUA_HOME must be set}"
: "${XQUA_BIN:?bench: XQUA_BIN must name a release xqua}"
case "$XQUA_HOME" in
  /tmp|/tmp/*) die "XQUA_HOME must not be under /tmp" ;;
  "$HOME/.xqua"|"$HOME/.xqua"/*) die "XQUA_HOME must not be under $HOME/.xqua" ;;
  "$HOME"/.cache/xqua-?*|"$HOME"/.xqua-e2e/?*) ;;
  *) die "XQUA_HOME must be under $HOME/.cache/xqua-* or $HOME/.xqua-e2e/" ;;
esac
case "$XQUA_HOME" in *..*) die "XQUA_HOME must not contain .." ;; esac
[ -x "$XQUA_BIN" ] || die "XQUA_BIN is not executable: $XQUA_BIN"
XQUA_BIN="$(readlink -f "$XQUA_BIN")"
case "$XQUA_BIN" in
  */release/*) ;;
  *) die "XQUA_BIN must be a release build (a path through target/release): $XQUA_BIN" ;;
esac
for w in ${WORKLOADS//,/ }; do
  case "$w" in
    noop-check|noop-build|copy2-check|copy2-build|noop-tiny|noop-tiny-check|cold-check|cold-check-emptycas) ;;
    *) die "unknown workload: $w" ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HAS_TEST_HOOKS="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$ROOT/scripts/bench" "$XQUA_BIN" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import bench_common as bc
print("true" if bc.has_test_hooks(sys.argv[2]) else "false")
EOF
)"
[ "$HAS_TEST_HOOKS" = "false" ] || die "XQUA_BIN must not contain XQUA_TEST_ hooks: $XQUA_BIN"

if [ -n "$ARCHIVE_DIR" ]; then
  ARCHIVE_DIR="$(PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$ROOT/scripts/bench" "$ARCHIVE_DIR" "$ROOT" "$XQUA_HOME" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import bench_common as bc
try:
    print(bc.validate_archive_dir(sys.argv[2], sys.argv[3], xqua_home=sys.argv[4]))
except bc.BenchCommonError as exc:
    print(f"bench: {exc}", file=sys.stderr)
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

if [ "$DAEMON_MODE" = "off" ]; then
  export XQUA_NO_DAEMON=1
else
  unset XQUA_NO_DAEMON
fi

cleanup_bench() {
  if [ -n "$ARCHIVE_DIR" ] && [ -d "${RUN_DIR:-}" ]; then
    mkdir -p "$ARCHIVE_DIR/logs"
    for lf in engine.log cargo.log fetch.log pairs.ndjson workloads.json; do
      [ -f "$RUN_DIR/$lf" ] && cp "$RUN_DIR/$lf" "$ARCHIVE_DIR/logs/$lf" 2>/dev/null || true
    done
    cp "$H"/results/bench-*.json "$ARCHIVE_DIR/" 2>/dev/null || true
  fi
  if [ "$DAEMON_MODE" = "auto" ]; then
    "$XQUA_BIN" daemon stop >/dev/null 2>&1 || true
  fi
}
trap 'cleanup_bench' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
H="$XQUA_HOME"
B="${H}-bench-ws"
CORPUS="$B/corpus/ws"
COPY2="$B/corpus/copy2"
PLAIN="$B/plain/ws"
TINY="$B/tiny/ws"
TINY_PLAIN="$B/tiny/plain"
CARGO_HOME_PLAIN="$B/plain/cargo-home"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
STAMP="$(date -u +%Y%m%dT%H%M%S%NZ)"
RUN_DIR="$H/bench/runs/$STAMP"
mkdir -p "$B" "$RUN_DIR" "$H/results"

pin() { printf '[toolchain]\nchannel = "%s"\n' "$RUSTUP_TOOLCHAIN" >"$1/rust-toolchain.toml"; }

engine() { # engine <dir> <out.json> <args...>
  local dir="$1" out="$2"
  shift 2
  (cd "$dir" && "$XQUA_BIN" "$@" --json) >"$out" 2>>"$RUN_DIR/engine.log"
}

vendor_dir() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["receipt"]["vendor_id"])' "$1"
}

plain_cargo() { # plain_cargo <ws> <target> <sub> [args]
  local ws="$1" target="$2"
  shift 2
  (cd "$ws" && CARGO_HOME="$CARGO_HOME_PLAIN" cargo "$@" --locked --offline \
    --config 'source.crates-io.replace-with="xqua-vendor"' \
    --config "source.xqua-vendor.directory=\"$(cat "$B/vendor-dir")\"" --target-dir "$target") >>"$RUN_DIR/cargo.log" 2>&1
}

tiny_cargo() { # tiny_cargo <sub> [args]
  (cd "$TINY_PLAIN" && CARGO_HOME="$CARGO_HOME_PLAIN" cargo "$@" --locked --offline --target-dir "$B/tiny/target") \
    >>"$RUN_DIR/cargo.log" 2>&1
}

# --- setup (idempotent). -----------------------------------------------------
setup() {
  local commit
  commit="$(git -C "$ROOT" rev-parse "$CORPUS_REV^{commit}")" || die "bad --corpus-rev $CORPUS_REV"
  if [ -e "$B/corpus-commit" ] && [ "$(cat "$B/corpus-commit")" != "$commit" ]; then
    die "this home was set up for corpus $(cat "$B/corpus-commit"), not $commit"
  fi
  if [ ! -e "$B/corpus-commit" ]; then
    rm -rf "$B/corpus" "$B/plain" "$B/tiny"
    mkdir -p "$CORPUS" "$COPY2" "$PLAIN" "$CARGO_HOME_PLAIN"
    git -C "$ROOT" archive "$commit" | tar -x -C "$CORPUS"
    git -C "$ROOT" archive "$commit" | tar -x -C "$COPY2"
    git -C "$ROOT" archive "$commit" | tar -x -C "$PLAIN"
    for d in "$CORPUS" "$COPY2" "$PLAIN"; do pin "$d"; done
    mkdir -p "$TINY/a/src" "$TINY/b/src"
    printf '[workspace]\nmembers = ["a", "b"]\nresolver = "2"\n' >"$TINY/Cargo.toml"
    printf '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nb = { path = "../b" }\n' >"$TINY/a/Cargo.toml"
    printf '[package]\nname = "b"\nversion = "0.1.0"\nedition = "2021"\n' >"$TINY/b/Cargo.toml"
    printf 'fn main() { println!("{}", b::b()); }\n' >"$TINY/a/src/main.rs"
    printf 'pub fn b() -> u32 { 7 }\n' >"$TINY/b/src/lib.rs"
    pin "$TINY"
    (cd "$TINY" && CARGO_HOME="$CARGO_HOME_PLAIN" cargo generate-lockfile --offline) >>"$RUN_DIR/cargo.log" 2>&1 \
      || die "tiny generate-lockfile"
    cp -a "$TINY" "$TINY_PLAIN"
    echo "$commit" >"$B/corpus-commit"
  fi
  if [ ! -e "$B/fetched" ]; then
    log "fetching the corpus lock (network)"
    "$XQUA_BIN" fetch --manifest-path "$CORPUS/Cargo.toml" >"$RUN_DIR/fetch.log" 2>&1 || die "xqua fetch (see $RUN_DIR/fetch.log)"
    # The post-fetch CAS state, restored by cold-check-emptycas.
    rm -rf "$B/cas-snapshot"
    mkdir -p "$B/cas-snapshot"
    (cd "$H" && find cas/blobs cas/trees -type f 2>/dev/null | sort) >"$B/cas-snapshot/files"
    [ -d "$H/cas/packs" ] && cp -a "$H/cas/packs" "$B/cas-snapshot/packs"
    touch "$B/fetched"
  fi
  log "warming the corpus, copy 2, and tiny workspaces"
  engine "$CORPUS" "$RUN_DIR/setup.json" check || die "engine corpus check"
  # Stock cargo needs the directory source, which only --via cargo writes.
  engine "$CORPUS" "$RUN_DIR/setup-cargo.json" check --via cargo || die "corpus directory source"
  vendor_dir "$RUN_DIR/setup.json" | sed "s|^|$H/build/vendor/dirs/|" >"$B/vendor-dir"
  engine "$CORPUS" "$RUN_DIR/setup.json" build || die "engine corpus build"
  engine "$COPY2" "$RUN_DIR/setup.json" check || die "engine copy 2 check"
  engine "$COPY2" "$RUN_DIR/setup.json" build || die "engine copy 2 build"
  engine "$TINY" "$RUN_DIR/setup.json" build || die "engine tiny build"
  engine "$TINY" "$RUN_DIR/setup.json" check || die "engine tiny check"
  plain_cargo "$PLAIN" "$B/plain/target" check || die "cargo corpus check"
  plain_cargo "$PLAIN" "$B/plain/target" build || die "cargo corpus build"
  tiny_cargo build || die "cargo tiny build"
  tiny_cargo check || die "cargo tiny check"
}

# --- quiet gate and fsync probe. ---------------------------------------------
QUIET=false
IDLE=0
BO=0
quiet_gate() {
  local i id bo
  for i in $(seq 1 90); do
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
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$B/fsync-probe.bin" <<'EOF'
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

# The per-pair disk probe: the median microseconds of 5 samples of a 4 KiB
# write plus fsync.
DISK_GATE_US=5000
disk_probe() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$B/fsync-probe-pair.bin" <<'EOF'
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

# --- one pair. ---------------------------------------------------------------
now_ms() { echo $(($(date +%s%N) / 1000000)); }

# record <workload> <engine_ms> <cargo_ms> <engine json> <first> [fsync_before_us fsync_after_us]
record() {
  PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$@" "$QUIET" "$IDLE" "$BO" "$DISK_GATE_US" >>"$RUN_DIR/pairs.ndjson" <<'EOF'
import json, sys
probes = sys.argv[6:-4]
w, e_ms, c_ms, out, first = sys.argv[1:6]
quiet, idle, bo, gate_us = sys.argv[-4:]
d = json.load(open(out))["data"]
r = d.get("receipt") or {}
# The whole-process counts from the envelope (`data.io`), which the 2-fsync
# warm no-op budget counts, not the receipt's (taken before the events and
# evidence).
io = d.get("io") or {}
rio = r.get("io") or {}
pair = {"workload": w, "engine_ms": int(e_ms), "cargo_ms": int(c_ms), "first": first,
    "quiet": quiet == "true", "idle": int(idle), "bo": int(bo),
    "receipt_noop_ms": r.get("noop_ms"), "io_fsyncs": io.get("fsyncs"), "io_dirs_read": io.get("dirs_read"),
    "receipt_io_fsyncs": rio.get("fsyncs"),
    "executed": d.get("executed")}
if probes:
    before, after = int(probes[0]), int(probes[1])
    pair.update({"fsync_before_us": before, "fsync_after_us": after,
                 "disk_ok": before < int(gate_us), "disk_after_ok": after < int(gate_us)})
print(json.dumps(pair, sort_keys=True))
EOF
}

reset_engine_cold() {
  local d
  for d in "$CORPUS/target" "$H/build/engine/dirs" "$H/build/shared/u" "$H/build/shared/r" "$H/build/shared/trash" \
    "$H/build/shared/tmp" "$H/state/trash"; do
    if [ -e "$d" ]; then
      chmod -R u+w "$d"
      rm -rf "$d"
    fi
  done
  rm -f "$H"/build/engine/owners/*.json "$H"/build/shared/ledger "$H"/build/shared/gc.pending "$H"/build/shared/gc.last_full
  mkdir -p "$H/build/shared/u" "$H/build/shared/r" "$H/build/shared/trash" "$H/build/shared/tmp"
}

reset_cas_to_fetch() {
  (cd "$H" && find cas/blobs cas/trees -type f 2>/dev/null | sort) >"$RUN_DIR/cas-now"
  comm -23 "$RUN_DIR/cas-now" "$B/cas-snapshot/files" | while IFS= read -r f; do
    chmod u+w "$H/$f" "$(dirname "$H/$f")" 2>/dev/null || true
    rm -f "$H/$f"
  done
  rm -rf "$H/cas/packs"
  if [ -d "$B/cas-snapshot/packs" ]; then cp -a "$B/cas-snapshot/packs" "$H/cas/packs"; else mkdir -p "$H/cas/packs"; fi
}

run_workload() {
  local w="$1" dir sub kind args i s e c first out before after gated attempted
  kind=noop
  args=()
  case "$w" in
    noop-check) dir="$CORPUS"; sub=check ;;
    noop-build) dir="$CORPUS"; sub=build ;;
    copy2-check) dir="$COPY2"; sub=check ;;
    copy2-build) dir="$COPY2"; sub=build ;;
    noop-tiny) dir="$TINY"; sub=build ;;
    noop-tiny-check) dir="$TINY"; sub=check ;;
    cold-check|cold-check-emptycas) dir="$CORPUS"; sub=check; kind=cold; args=(-j 4) ;;
  esac
  out="$RUN_DIR/$w.json"
  cargo_side() {
    case "$w" in
      noop-tiny|noop-tiny-check) tiny_cargo "$sub" ;;
      *) plain_cargo "$PLAIN" "$B/plain/target" "$sub" ;;
    esac
  }
  cold_cargo() { plain_cargo "$PLAIN" "$B/plain/cold-target" check -j 4; }
  log "$w: $RUNS pairs"
  if [ "$kind" = noop ]; then
    engine "$dir" "$out" "$sub" || die "$w warm-up"
    cargo_side || die "$w cargo warm-up"
    sleep 1.2
    engine "$dir" "$out" "$sub" || die "$w settling run"
    for i in $(seq 1 "$RUNS"); do
      quiet_gate
      s=$(now_ms); engine "$dir" "$out" "$sub" || die "$w engine run $i"; e=$(( $(now_ms) - s ))
      s=$(now_ms); cargo_side || die "$w cargo run $i"; c=$(( $(now_ms) - s ))
      record "$w" "$e" "$c" "$out" engine
      PYTHONDONTWRITEBYTECODE=1 python3 -B -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["data"]["executed"] == 0 else 1)' "$out" \
        || die "$w pair $i: the warm no-op executed units"
    done
  else
    gated=0
    attempted=0
    for i in $(seq 1 $((2 * RUNS))); do
      [ "$gated" -lt "$RUNS" ] || break
      attempted=$i
      reset_engine_cold
      [ "$w" = cold-check-emptycas ] && reset_cas_to_fetch
      rm -rf "$B/plain/cold-target"
      sync
      quiet_gate
      before="$(disk_probe)"
      if [ $((i % 2)) -eq 1 ]; then
        first=engine
        s=$(now_ms); engine "$dir" "$out" "$sub" "${args[@]}" || die "$w engine run $i"; e=$(( $(now_ms) - s ))
        s=$(now_ms); cold_cargo || die "$w cargo run $i"; c=$(( $(now_ms) - s ))
      else
        first=cargo
        s=$(now_ms); cold_cargo || die "$w cargo run $i"; c=$(( $(now_ms) - s ))
        s=$(now_ms); engine "$dir" "$out" "$sub" "${args[@]}" || die "$w engine run $i"; e=$(( $(now_ms) - s ))
      fi
      after="$(disk_probe)"
      record "$w" "$e" "$c" "$out" "$first" "$before" "$after"
      if [ "$QUIET" = true ] && [ "$before" -lt "$DISK_GATE_US" ]; then gated=$((gated + 1)); fi
    done
    log "$w: $attempted pairs attempted, $gated quiet and disk gated"
  fi
}

setup
if [ "$SETUP_ONLY" = 1 ]; then
  log "setup done in $B"
  exit 0
fi
FSYNC_BEFORE="$(fsync_probe)"
: >"$RUN_DIR/pairs.ndjson"
for w in ${WORKLOADS//,/ }; do
  run_workload "$w"
done
FSYNC_AFTER="$(fsync_probe)"
ENDED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# --- results JSON. -----------------------------------------------------------
COMMIT="$(git -C "$ROOT" rev-parse HEAD)"
DIRTY=false
[ -z "$(git -C "$ROOT" status --porcelain)" ] || DIRTY=true
DIFF_SHA="$(git -C "$ROOT" diff HEAD | sha256sum | cut -d' ' -f1)"
OUT="$H/results/bench-$STAMP.json"
[ ! -e "$OUT" ] || die "$OUT exists"
PYTHONDONTWRITEBYTECODE=1 python3 -B -I "$ROOT/scripts/bench/report.py" "$RUN_DIR/pairs.ndjson" "$WORKLOADS" >"$RUN_DIR/workloads.json" \
  || die "the report failed"
PYTHONDONTWRITEBYTECODE=1 python3 -B -I - "$RUN_DIR/workloads.json" "$OUT" <<EOF
import json, sys
workloads_path, out_path = sys.argv[1:3]
workloads = json.load(open(workloads_path))
def sh(cmd):
    import subprocess
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()
def du(p):
    s = sh("du -sb '%s' 2>/dev/null | cut -f1" % p)
    return int(s) if s else 0
cpu = sh("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2-").strip()
doc = {"v": 1, "commit": "$COMMIT", "dirty": $( [ "$DIRTY" = true ] && echo True || echo False ),
       "diff_sha256": "$DIFF_SHA", "corpus_commit": "$(cat "$B/corpus-commit")", "runs": $RUNS,
       "daemon_mode": "$DAEMON_MODE",
       "host": {"uname": sh("uname -a"), "cpu_model": cpu, "nproc": int(sh("nproc")),
                "mem_bytes": int(sh("awk '/MemTotal/ {print \$2}' /proc/meminfo")) * 1024,
                "fs_type": sh("stat -f -c %T '$H'"), "wsl": "microsoft" in sh("cat /proc/version").lower()},
       "toolchain": {"channel": "$RUSTUP_TOOLCHAIN", "rustc_vv": sh("rustc -vV"), "cargo_v": sh("cargo -V")},
       "xqua": {"bin": "$XQUA_BIN", "version": sh("'$XQUA_BIN' version"), "sha256": sh("sha256sum '$XQUA_BIN' | cut -d' ' -f1"), "has_test_hooks": False},
       "started_at": "$STARTED_AT", "ended_at": "$ENDED_AT",
       "disk_gate_us": $DISK_GATE_US,
       "fsync_probe": {"before": json.loads('$FSYNC_BEFORE'), "after": json.loads('$FSYNC_AFTER')},
       "workloads": workloads, "store_bytes": du("$H/build/shared"), "pack_bytes": du("$H/cas/packs"),
       "raw_dir": "$RUN_DIR"}
with open(out_path, "x") as f:
    f.write(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n")
code = 0
for w, r in workloads.items():
    print("bench: %s quiet=%d/%d engine=%s cargo=%s ratio=%s bar=[%s] %s" % (
        w, r["quiet_pairs"], r["total_pairs"], r["engine_median"], r["cargo_median"], r["ratio"], r["bar"], r["verdict"]))
    if "disk_gated" in r:
        g, u = r["disk_gated"], r["ungated"]
        print("bench: %s diagnosis only: disk_gated=%d ratio=%s ungated=%d ratio=%s disk_after_slow=%d" % (
            w, g["pairs"], g["ratio"], u["pairs"], u["ratio"], r["disk_after_slow"]))
    if r["verdict"] == "FAIL":
        code = 1
    elif r["verdict"] == "INCONCLUSIVE" and code == 0:
        code = 3
print("bench: results %s" % out_path)
sys.exit(code)
EOF
