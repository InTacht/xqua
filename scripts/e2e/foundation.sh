#!/usr/bin/env bash
# End-to-end checks for the foundation: home, store, sessions, runs, and
# the scheduler, in three cumulative slices a, b, and c.
#
#   XQUA_HOME=$HOME/.xqua-e2e/<run>-a scripts/e2e/foundation.sh --slice a
#   XQUA_HOME=$HOME/.xqua-e2e/<run>-b scripts/e2e/foundation.sh --slice b
#   XQUA_HOME=$HOME/.xqua-e2e/<run>-c scripts/e2e/foundation.sh --slice c
#
# Slices are cumulative: `--slice b` runs the A checks and then the B checks,
# and `--slice c` runs A, B, and C. Use a fresh home for each invocation.
# XQUA_HOME is required and must point at an isolated directory; nothing is
# written to /tmp or to the real ~/.xqua.
set -euo pipefail

SLICE=""
DAEMON="down"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --slice)
      SLICE="${2:-}"
      shift 2
      ;;
    --daemon)
      DAEMON="${2:-}"
      shift 2
      ;;
    *)
      echo "e2e-foundation: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done
case "$SLICE" in
  a|b|c) ;;
  *)
    echo "e2e-foundation: --slice a, b, or c is required" >&2
    exit 2
    ;;
esac
case "$DAEMON" in
  up|down) ;;
  *)
    echo "e2e-foundation: --daemon is up or down" >&2
    exit 2
    ;;
esac

if [ -z "${XQUA_HOME:-}" ]; then
  echo "e2e-foundation: XQUA_HOME must be set to an isolated directory" >&2
  exit 2
fi
case "$XQUA_HOME" in
  /*) ;;
  *)
    echo "e2e-foundation: XQUA_HOME must be absolute" >&2
    exit 2
    ;;
esac
HOME_DIR="$XQUA_HOME"
export XQUA_HOME
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_OPTIONAL_LOCKS=0

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-$REPO/target}"
BIN="${XQUA_BIN:-$TARGET/debug/xqua}"
if [ ! -x "$BIN" ]; then
  echo "e2e-foundation: building $BIN"
  ( cd "$REPO" && cargo build -p xqua-cli --bin xqua )
fi
XQUAD="$(dirname "$BIN")/xquad"
if [ "$DAEMON" = "up" ] && [ ! -x "$XQUAD" ]; then
  echo "e2e-foundation: building $XQUAD"
  ( cd "$REPO" && cargo build -p xqua-daemon --bin xquad )
fi

# Each invocation builds its git fixtures from scratch, so it needs a home
# that no earlier invocation used for the workspace checks.
if [ "$SLICE" != "a" ] && [ -e "$HOME_DIR/fixtures" ]; then
  echo "e2e-foundation: $HOME_DIR already holds fixtures from an earlier run; use a fresh XQUA_HOME for each invocation" >&2
  exit 2
fi

mkdir -p "$HOME_DIR"
cat > "$HOME_DIR/config.toml" <<'EOF'
[jobs]
cpu = 1
mem_bytes = 1073741824
mem_per_job = 536870912

[gc]
budget_bytes = 10737418240
grace_secs = 0

[daemon]
enabled = false
EOF

fail() {
  echo "E2E slice ${SLICE}: FAIL: $*" >&2
  exit 1
}

# Stop the daemon this run started on every exit path, a failed check
# included. `daemon stop` is tried first; the recorded pid is the fallback.
DAEMON_PID=""
stop_daemon() {
  [ -n "$DAEMON_PID" ] || return 0
  "$BIN" daemon stop --json >/dev/null 2>&1 || true
  if kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill "$DAEMON_PID" 2>/dev/null || true
  fi
  DAEMON_PID=""
}
trap stop_daemon EXIT

hash_of() {
  printf '%s' "$1" | sed -n 's/.*"hash":"\([0-9a-f]\{64\}\)".*/\1/p' | head -n 1
}

field32() {
  printf '%s' "$1" | grep -o "\"$2\":\"[0-9a-f]\{32\}\"" | head -n 1 | cut -d'"' -f4
}

string_field() {
  printf '%s' "$1" | grep -o "\"$2\":\"[^\"]*\"" | head -n 1 | cut -d'"' -f4
}

field64() {
  printf '%s' "$1" | grep -o "\"$2\":\"[0-9a-f]\{64\}\"" | head -n 1 | cut -d'"' -f4
}

error_code() {
  printf '%s' "$1" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p' | head -n 1
}

# Snapshot tracked working files so a stray write outside the home is visible.
snapshot() {
  ( cd "$REPO" && find . \( -path ./target -o -path ./.git \) -prune -o -type f -print | sort )
}

tree_hashes() {
  ( cd "$1" && find . -path ./.git/index -prune -o -type f -print | sort | while read -r file; do
      printf '%s ' "$file"
      sha256sum "$file" | cut -d' ' -f1
    done )
}

refs_of() {
  git -C "$1" for-each-ref --format='%(refname) %(objectname)' | sort
}

run_slice_a() {
  echo "== slice A =="
  echo "== doctor =="
  "$BIN" doctor || fail "doctor"

  echo "== home path =="
  PATH_OUT="$("$BIN" home path)" || fail "home path"
  echo "$PATH_OUT"
  case "$PATH_OUT" in
    "$HOME_DIR"*) ;;
    *) fail "home path $PATH_OUT is not under $HOME_DIR" ;;
  esac

  printf 'foundation slice a payload %s\n' "$HOME_DIR" > "$HOME_DIR/payload.txt"
  echo "== store add (retained) =="
  ADD_OUT="$("$BIN" store add "$HOME_DIR/payload.txt" --json)" || fail "store add"
  echo "$ADD_OUT"
  HASH="$(hash_of "$ADD_OUT")"
  [ -n "$HASH" ] || fail "store add returned no hash"

  "$BIN" store get "$HASH" --out "$HOME_DIR/roundtrip.txt" || fail "store get"
  cmp "$HOME_DIR/payload.txt" "$HOME_DIR/roundtrip.txt" || fail "round trip mismatch"
  "$BIN" store verify --all || fail "store verify"

  printf 'unretained payload %s\n' "$HOME_DIR" > "$HOME_DIR/unretained.txt"
  echo "== store add --no-retain =="
  ADD2_OUT="$("$BIN" store add "$HOME_DIR/unretained.txt" --no-retain --json)" || fail "store add no-retain"
  echo "$ADD2_OUT"
  HASH2="$(hash_of "$ADD2_OUT")"
  [ -n "$HASH2" ] || fail "store add --no-retain returned no hash"
  [ "$HASH2" != "$HASH" ] || fail "the unretained blob must have distinct content"

  echo "== store gc --dry-run =="
  DRY_OUT="$("$BIN" store gc --dry-run --json)" || fail "store gc --dry-run"
  echo "$DRY_OUT"
  printf '%s' "$DRY_OUT" | grep -q "blob:$HASH2" || fail "dry run did not name $HASH2"

  echo "== store gc =="
  "$BIN" store gc --json || fail "store gc"
  if "$BIN" store get "$HASH2" >/dev/null 2>&1; then
    fail "gc did not remove the unretained blob"
  fi
  "$BIN" store get "$HASH" >/dev/null || fail "gc removed a retained blob"

  echo "== store release =="
  "$BIN" store release "$HASH" || fail "store release"
  "$BIN" store gc --json >/dev/null || fail "store gc after release"
  if "$BIN" store get "$HASH" >/dev/null 2>&1; then
    fail "released blob survived gc"
  fi

  echo "== negative: temp home is refused =="
  NEG_PATH="${TMPDIR:-/tmp}/xqua-e2e-negative-$$"
  set +e
  env XQUA_HOME="$NEG_PATH" "$BIN" home path >/dev/null 2>&1
  NEG_CODE=$?
  set -e
  [ "$NEG_CODE" -eq 3 ] || fail "temp home should exit 3, got $NEG_CODE"
  [ ! -e "$NEG_PATH" ] || fail "a refused home was created"
}

init_fixture() {
  local path="$1" name="$2"
  mkdir -p "$path"
  git -C "$path" init -b main -q
  printf '%s fixture\n' "$name" > "$path/README.md"
  printf 'line one\n' > "$path/data.txt"
  git -C "$path" add -A
  git -C "$path" -c user.name=E2E -c user.email=e2e@example.com commit -q -m "fixture $name"
}

run_slice_b() {
  echo "== slice B =="
  local fixtures="$HOME_DIR/fixtures"
  mkdir -p "$fixtures"
  local repo_a="$fixtures/repo-a"
  local repo_b="$fixtures/repo-b"
  init_fixture "$repo_a" a
  init_fixture "$repo_b" b

  # Warm the index once, then compare content, refs, and fsck.
  git -C "$repo_a" status --porcelain >/dev/null
  git -C "$repo_b" status --porcelain >/dev/null
  tree_hashes "$repo_a" > "$HOME_DIR/.repo-a.before"
  tree_hashes "$repo_b" > "$HOME_DIR/.repo-b.before"
  refs_of "$repo_a" > "$HOME_DIR/.repo-a.refs.before"
  refs_of "$repo_b" > "$HOME_DIR/.repo-b.refs.before"
  git -C "$repo_a" fsck --full --no-progress > "$HOME_DIR/.repo-a.fsck.before"
  git -C "$repo_b" fsck --full --no-progress > "$HOME_DIR/.repo-b.fsck.before"

  echo "== refusal: session id traversal =="
  TRASH_BEFORE="$(ls -A "$HOME_DIR/state/trash" 2>/dev/null || true)"
  set +e
  TRAV_OUT="$("$BIN" session recover ../../.. --json 2>&1)"
  TRAV_CODE=$?
  set -e
  echo "$TRAV_OUT"
  [ "$TRAV_CODE" -ne 0 ] || fail "a traversal session id was accepted"
  [ "$(error_code "$TRAV_OUT")" = "session.bad_id" ] || fail "expected session.bad_id"
  TRASH_AFTER="$(ls -A "$HOME_DIR/state/trash" 2>/dev/null || true)"
  [ "$TRASH_BEFORE" = "$TRASH_AFTER" ] || fail "a traversal id moved something into state/trash"

  echo "== refusal: ext:: transport =="
  EXT_MARKER="$HOME_DIR/ext-marker"
  set +e
  EXT_OUT="$("$BIN" repo add "ext::sh -c 'touch $EXT_MARKER'" --json 2>&1)"
  EXT_CODE=$?
  set -e
  echo "$EXT_OUT"
  [ "$EXT_CODE" -ne 0 ] || fail "an ext:: source was accepted"
  [ "$(error_code "$EXT_OUT")" = "repo.invalid_source" ] || fail "expected repo.invalid_source"
  [ ! -e "$EXT_MARKER" ] || fail "the ext:: payload executed"

  echo "== repo add =="
  ADD_A="$("$BIN" repo add "$repo_a" --json)" || fail "repo add a"
  echo "$ADD_A"
  ADD_B="$("$BIN" repo add "$repo_b" --json)" || fail "repo add b"
  echo "$ADD_B"
  ID_A="$(field32 "$ADD_A" repo_id)"
  ID_B="$(field32 "$ADD_B" repo_id)"
  [ -n "$ID_A" ] && [ -n "$ID_B" ] || fail "repo ids missing"
  [ "$ID_A" != "$ID_B" ] || fail "two fixtures collapsed to one repo id"

  echo "== workspace init =="
  "$BIN" workspace init "$HOME_DIR/ws1" --name ws1 --json || fail "workspace init ws1"
  "$BIN" workspace init "$HOME_DIR/ws2" --name ws2 --json || fail "workspace init ws2"
  cat > "$HOME_DIR/ws1/xqua.toml" <<'EOF'
[workspace]
schema = 1
name = "ws1"
members = []

[sessions]
landing = "gated"

[gates]
required = ["check"]
[[gates.checks]]
name = "check"
argv = ["true", "check"]
EOF

  echo "== workspace add =="
  ( cd "$HOME_DIR/ws1" && "$BIN" workspace add "$repo_a" --pin main --json ) || fail "ws1 add a"
  ( cd "$HOME_DIR/ws1" && "$BIN" workspace add "$repo_b" --pin main --json ) || fail "ws1 add b"
  ( cd "$HOME_DIR/ws2" && "$BIN" workspace add "$repo_a" --pin main --json ) || fail "ws2 add a"

  BARE_COUNT="$(find "$HOME_DIR/git" -maxdepth 1 -type d -name '*.git' | wc -l)"
  CHECKOUT_COUNT="$(find "$HOME_DIR/checkouts" -maxdepth 1 -type f -name '*.toml' | wc -l)"
  [ "$BARE_COUNT" -eq 2 ] || fail "expected one bare store per repo, found $BARE_COUNT"
  [ "$CHECKOUT_COUNT" -eq 2 ] || fail "expected two checkout records, found $CHECKOUT_COUNT"
  ls -d "$HOME_DIR/git/$ID_A.git" >/dev/null || fail "shared repo has no bare store"
  echo "bare_stores=$BARE_COUNT checkouts=$CHECKOUT_COUNT"

  echo "== session new (shared repo, two workspaces) =="
  S1_OUT="$("$BIN" session new --workspace ws1 --repo repo-a --slug s1 --json)" || fail "session new s1"
  echo "$S1_OUT"
  S2_OUT="$("$BIN" session new --workspace ws2 --repo repo-a --slug s2 --json)" || fail "session new s2"
  echo "$S2_OUT"
  SID1="$(field32 "$S1_OUT" id)"
  SID2="$(field32 "$S2_OUT" id)"
  WT1="$(string_field "$S1_OUT" worktree)"
  WT2="$(string_field "$S2_OUT" worktree)"
  BR1="$(string_field "$S1_OUT" branch)"
  BR2="$(string_field "$S2_OUT" branch)"
  [ -n "$SID1" ] && [ -n "$SID2" ] || fail "session ids missing"
  [ "$SID1" != "$SID2" ] || fail "two sessions share an id"
  [ "$WT1" != "$WT2" ] || fail "two sessions share a worktree"
  [ "$BR1" != "$BR2" ] || fail "two sessions share a branch"
  echo "s1=$SID1 wt=$WT1"
  echo "s2=$SID2 wt=$WT2"

  echo "== commit in each session =="
  ( cd "$WT1" && printf 'session one\n' > session.txt && git add -A && git -c user.name=E2E -c user.email=e2e@example.com commit -q -m "session one" )
  ( cd "$WT2" && printf 'session two\n' > session.txt && git add -A && git -c user.name=E2E -c user.email=e2e@example.com commit -q -m "session two" )
  ( cd "$WT1" && git rev-parse HEAD ) > "$HOME_DIR/.s1.head"
  ( cd "$WT2" && git rev-parse HEAD ) > "$HOME_DIR/.s2.head"
  [ "$(cat "$HOME_DIR/.s1.head")" != "$(cat "$HOME_DIR/.s2.head")" ] || fail "sessions are not isolated"

  echo "== open both sessions =="
  "$BIN" session open "$SID1" --json >/dev/null || fail "session open s1"
  "$BIN" session open "$SID2" --json >/dev/null || fail "session open s2"

  echo "== gated workspace refuses an ungated session =="
  set +e
  GATE1_OUT="$("$BIN" session gate "$SID1" --json)"
  GATE1_CODE=$?
  set -e
  echo "$GATE1_OUT"
  [ "$GATE1_CODE" -ne 0 ] || fail "ws1 gate passed without evidence"
  [ "$(error_code "$GATE1_OUT")" = "record.gate_missing" ] || fail "expected record.gate_missing"
  echo "gate refusal code=$(error_code "$GATE1_OUT") exit=$GATE1_CODE"

  echo "== zero-gate workspace gates and lands =="
  "$BIN" session gate "$SID2" --json || fail "session gate s2"
  "$BIN" session land "$SID2" --json || fail "session land s2"
  STATUS2="$("$BIN" session status "$SID2" --json)"
  LANDED_STATE="$(string_field "$STATUS2" state)"
  echo "s2 state=$LANDED_STATE"
  [ "$LANDED_STATE" = "landed" ] || fail "session s2 did not land"
  BARE_A="$(git --git-dir "$HOME_DIR/git/$ID_A.git" rev-parse refs/heads/main)"
  S2_HEAD="$(cat "$HOME_DIR/.s2.head")"
  [ "$BARE_A" = "$S2_HEAD" ] || fail "landing did not fast-forward main"

  echo "== abandon the other session =="
  "$BIN" session abandon "$SID1" --json || fail "session abandon s1"
  STATUS1="$("$BIN" session status "$SID1" --json)"
  ABANDONED_STATE="$(string_field "$STATUS1" state)"
  echo "s1 state=$ABANDONED_STATE"
  [ "$ABANDONED_STATE" = "abandoned" ] || fail "session s1 did not abandon"
  [ ! -d "$WT1" ] || fail "abandoned worktree still exists"

  echo "== source fixtures unchanged =="
  tree_hashes "$repo_a" > "$HOME_DIR/.repo-a.after"
  tree_hashes "$repo_b" > "$HOME_DIR/.repo-b.after"
  diff -u "$HOME_DIR/.repo-a.before" "$HOME_DIR/.repo-a.after" || fail "repo-a contents changed"
  diff -u "$HOME_DIR/.repo-b.before" "$HOME_DIR/.repo-b.after" || fail "repo-b contents changed"
  refs_of "$repo_a" > "$HOME_DIR/.repo-a.refs.after"
  refs_of "$repo_b" > "$HOME_DIR/.repo-b.refs.after"
  diff -u "$HOME_DIR/.repo-a.refs.before" "$HOME_DIR/.repo-a.refs.after" || fail "repo-a refs changed"
  diff -u "$HOME_DIR/.repo-b.refs.before" "$HOME_DIR/.repo-b.refs.after" || fail "repo-b refs changed"
  git -C "$repo_a" fsck --full --no-progress > "$HOME_DIR/.repo-a.fsck.after"
  git -C "$repo_b" fsck --full --no-progress > "$HOME_DIR/.repo-b.fsck.after"
  diff -u "$HOME_DIR/.repo-a.fsck.before" "$HOME_DIR/.repo-a.fsck.after" || fail "repo-a fsck changed"
  diff -u "$HOME_DIR/.repo-b.fsck.before" "$HOME_DIR/.repo-b.fsck.after" || fail "repo-b fsck changed"
  echo "repo-a and repo-b refs, contents, and fsck are identical"
}

run_slice_c() {
  echo "== slice C =="
  local repo_a="$HOME_DIR/fixtures/repo-a"
  local repo_b="$HOME_DIR/fixtures/repo-b"
  [ -n "${ID_A:-}" ] || fail "slice C needs slice B's repo ids"

  tree_hashes "$repo_a" > "$HOME_DIR/.repo-a.c.before"
  tree_hashes "$repo_b" > "$HOME_DIR/.repo-b.c.before"
  refs_of "$repo_a" > "$HOME_DIR/.repo-a.c.refs.before"
  refs_of "$repo_b" > "$HOME_DIR/.repo-b.c.refs.before"

  local bare_a="$HOME_DIR/git/$ID_A.git"
  local MAIN_TIP
  MAIN_TIP="$(git --git-dir "$bare_a" rev-parse refs/heads/main)"
  echo "main_tip=$MAIN_TIP"

  local S3_OUT S4_OUT SID3 SID4 WT3 WT4
  S3_OUT="$("$BIN" session new --workspace ws1 --repo repo-a --slug s3 --base "commit:$MAIN_TIP" --json)" || fail "session new s3"
  echo "$S3_OUT"
  S4_OUT="$("$BIN" session new --workspace ws2 --repo repo-a --slug s4 --base "commit:$MAIN_TIP" --json)" || fail "session new s4"
  echo "$S4_OUT"
  SID3="$(field32 "$S3_OUT" id)"
  SID4="$(field32 "$S4_OUT" id)"
  WT3="$(string_field "$S3_OUT" worktree)"
  WT4="$(string_field "$S4_OUT" worktree)"
  [ -n "$SID3" ] && [ -n "$SID4" ] || fail "C session ids missing"
  [ "$SID3" != "$SID4" ] || fail "C sessions share an id"
  [ "$WT3" != "$WT4" ] || fail "C sessions share a worktree"
  "$BIN" session open "$SID3" --json >/dev/null || fail "session open s3"
  "$BIN" session open "$SID4" --json >/dev/null || fail "session open s4"

  echo "== same action from both sessions executes once =="
  local counter="$HOME_DIR/c-action-counter"
  : > "$counter"
  local cmd="echo run >> $counter; sleep 1"
  ( cd "$WT3" && "$BIN" run -- sh -c "$cmd" > "$HOME_DIR/.c-run3.out" 2>&1; echo $? > "$HOME_DIR/.c-run3.code" ) &
  local PID3=$!
  ( cd "$WT4" && "$BIN" run -- sh -c "$cmd" > "$HOME_DIR/.c-run4.out" 2>&1; echo $? > "$HOME_DIR/.c-run4.code" ) &
  local PID4=$!
  wait "$PID3"
  wait "$PID4"
  [ "$(cat "$HOME_DIR/.c-run3.code")" = "0" ] || fail "run from s3 failed"
  [ "$(cat "$HOME_DIR/.c-run4.code")" = "0" ] || fail "run from s4 failed"
  local RUNS
  RUNS="$(wc -l < "$counter")"
  echo "action runs=$RUNS"
  [ "$RUNS" -eq 1 ] || fail "the identical action ran $RUNS times, expected 1"

  echo "== commit in session 3 =="
  ( cd "$WT3" && printf 'session three\n' > session.txt && git add -A && git -c user.name=E2E -c user.email=e2e@example.com commit -q -m "session three" )

  echo "== signal death is not success =="
  local SIGNAL_OUT SIGNAL_CODE
  set +e
  SIGNAL_OUT="$( cd "$WT3" && "$BIN" run --json -- sh -c 'kill -9 $$' 2>/dev/null )"
  SIGNAL_CODE=$?
  set -e
  echo "signal exit=$SIGNAL_CODE"
  echo "$SIGNAL_OUT"
  [ "$SIGNAL_CODE" -eq 137 ] || fail "a signal death exited $SIGNAL_CODE, expected 137"
  echo "$SIGNAL_OUT" | grep -q '"state":"signaled"' || fail "a signal death was not reported as signaled"

  echo "== gate argv and input refusals =="
  local WRONG WRONG_CODE INPUT INPUT_CODE
  set +e
  WRONG="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json -- true 2>&1 )"
  WRONG_CODE=$?
  INPUT="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json --input worktree=. -- true check 2>&1 )"
  INPUT_CODE=$?
  set -e
  echo "$WRONG"
  echo "$INPUT"
  [ "$WRONG_CODE" -ne 0 ] || fail "a different gate argv was accepted"
  [ "$(error_code "$WRONG")" = "gate.argv_mismatch" ] || fail "expected gate.argv_mismatch"
  [ "$INPUT_CODE" -ne 0 ] || fail "a gate --input override was accepted"
  [ "$(error_code "$INPUT")" = "gate.input_forbidden" ] || fail "expected gate.input_forbidden"

  echo "== dirty worktree refusal =="
  printf 'dirty\n' >> "$WT3/README.md"
  local DIRTY DIRTY_CODE
  set +e
  DIRTY="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json -- true check 2>&1 )"
  DIRTY_CODE=$?
  set -e
  echo "$DIRTY"
  [ "$DIRTY_CODE" -ne 0 ] || fail "a dirty worktree gate was accepted"
  [ "$(error_code "$DIRTY")" = "gate.dirty_worktree" ] || fail "expected gate.dirty_worktree"
  ( cd "$WT3" && git checkout -- README.md )
  [ -z "$(git -C "$WT3" status --porcelain)" ] || fail "worktree not restored clean"

  echo "== gate override refusals =="
  local OV_CWD OV_ENV OV_OUT OV1 OV2 OV3
  set +e
  OV_CWD="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json --cwd . -- true check 2>&1 )"; OV1=$?
  OV_ENV="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json --env A=B -- true check 2>&1 )"; OV2=$?
  OV_OUT="$( cd "$WT3" && "$BIN" run --gate check --in "$SID3" --json --out o.txt -- true check 2>&1 )"; OV3=$?
  set -e
  echo "$OV_CWD"
  [ "$OV1" -ne 0 ] && [ "$OV2" -ne 0 ] && [ "$OV3" -ne 0 ] || fail "a gate override was accepted"
  [ "$(error_code "$OV_CWD")" = "gate.override_forbidden" ] || fail "expected gate.override_forbidden for --cwd"
  [ "$(error_code "$OV_ENV")" = "gate.override_forbidden" ] || fail "expected gate.override_forbidden for --env"
  [ "$(error_code "$OV_OUT")" = "gate.override_forbidden" ] || fail "expected gate.override_forbidden for --out"

  echo "== run the declared gate =="
  ( cd "$WT3" && "$BIN" run --gate check --in "$SID3" -- true check ) || fail "gate run failed"

  echo "== a signal-killed gate seals no gate evidence =="
  cat >> "$HOME_DIR/ws1/xqua.toml" <<'EOF'

[[gates.checks]]
name = "killer"
argv = ["sh", "-c", "kill -9 $$"]
EOF
  local GATES_BEFORE GATES_AFTER KILL_OUT KILL_CODE
  GATES_BEFORE="$("$BIN" evidence ls --session "$SID3" --kind gate --json)"
  set +e
  KILL_OUT="$( cd "$WT3" && "$BIN" run --gate killer --in "$SID3" --json -- sh -c 'kill -9 $$' 2>&1 )"
  KILL_CODE=$?
  set -e
  echo "$KILL_OUT"
  [ "$KILL_CODE" -eq 137 ] || fail "a signal-killed gate exited $KILL_CODE, expected 137"
  GATES_AFTER="$("$BIN" evidence ls --session "$SID3" --kind gate --json)"
  [ "$GATES_BEFORE" = "$GATES_AFTER" ] || fail "a signal-killed gate sealed gate evidence"

  echo "== self approval refused =="
  local GATE_LS GID SELF SELF_CODE
  GATE_LS="$("$BIN" evidence ls --session "$SID3" --kind gate --json)"
  GID="$(field64 "$GATE_LS" id)"
  [ -n "$GID" ] || fail "no gate evidence for s3"
  set +e
  SELF="$("$BIN" evidence approve "$GID" --session "$SID3" --json 2>&1)"
  SELF_CODE=$?
  set -e
  echo "$SELF"
  [ "$SELF_CODE" -eq 4 ] || fail "self approval should exit 4, got $SELF_CODE"
  [ "$(error_code "$SELF")" = "evidence.self_approval" ] || fail "expected evidence.self_approval"

  echo "== review session approves =="
  local REVIEW_OUT RID S3_HEAD
  S3_HEAD="$(git -C "$WT3" rev-parse HEAD)"
  REVIEW_OUT="$("$BIN" session new --kind review --workspace ws1 --repo repo-a --base "commit:$S3_HEAD" --slug review --json)" || fail "review session new"
  RID="$(field32 "$REVIEW_OUT" id)"
  "$BIN" evidence approve "$GID" --session "$RID" --json || fail "approval failed"
  echo "gate=$GID reviewer=$RID"

  echo "== gate then land =="
  "$BIN" session gate "$SID3" --json >/dev/null || fail "session gate s3"
  "$BIN" session land "$SID3" --json >/dev/null || fail "session land s3"
  local STATE3
  STATE3="$(string_field "$("$BIN" session status "$SID3" --json)" state)"
  [ "$STATE3" = "landed" ] || fail "s3 state $STATE3, expected landed"
  echo "s3 state=$STATE3"

  echo "== abandon session 4 =="
  "$BIN" session abandon "$SID4" --json >/dev/null || fail "session abandon s4"
  [ ! -d "$WT4" ] || fail "abandoned worktree still exists"
  local STATE4
  STATE4="$(string_field "$("$BIN" session status "$SID4" --json)" state)"
  [ "$STATE4" = "abandoned" ] || fail "s4 state $STATE4, expected abandoned"
  echo "s4 state=$STATE4"

  echo "== evidence verify =="
  "$BIN" evidence verify --json || fail "evidence verify"

  echo "== events replay =="
  "$BIN" events --since v1:0 --json > "$HOME_DIR/.events.1"
  "$BIN" events --since v1:0 --json > "$HOME_DIR/.events.2"
  diff -u "$HOME_DIR/.events.1" "$HOME_DIR/.events.2" || fail "events replay is not stable"
  grep -q '"kind":"run.completed"' "$HOME_DIR/.events.1" || fail "events replay misses run.completed"
  local LAST
  LAST="$(sed -n 's/.*"seq":\([0-9]*\).*/\1/p' "$HOME_DIR/.events.1" | tail -n1)"
  echo "events last seq=$LAST"

  echo "== gc an unreachable key =="
  printf 'unreachable C payload %s\n' "$HOME_DIR" > "$HOME_DIR/c-unreachable.txt"
  local C_ADD C_HASH
  C_ADD="$("$BIN" store add "$HOME_DIR/c-unreachable.txt" --no-retain --json)" || fail "store add c"
  C_HASH="$(hash_of "$C_ADD")"
  [ -n "$C_HASH" ] || fail "no hash for the unretained C blob"
  "$BIN" store gc --dry-run --json | grep -q "blob:$C_HASH" || fail "gc dry run did not name $C_HASH"
  "$BIN" store gc --json >/dev/null || fail "gc"
  if "$BIN" store get "$C_HASH" >/dev/null 2>&1; then
    fail "gc left the unretained C blob"
  fi
  "$BIN" store verify --all || fail "store verify after gc"

  echo "== fixtures unchanged after C =="
  tree_hashes "$repo_a" > "$HOME_DIR/.repo-a.c.after"
  tree_hashes "$repo_b" > "$HOME_DIR/.repo-b.c.after"
  diff -u "$HOME_DIR/.repo-a.c.before" "$HOME_DIR/.repo-a.c.after" || fail "repo-a contents changed in C"
  diff -u "$HOME_DIR/.repo-b.c.before" "$HOME_DIR/.repo-b.c.after" || fail "repo-b contents changed in C"
  refs_of "$repo_a" > "$HOME_DIR/.repo-a.c.refs.after"
  refs_of "$repo_b" > "$HOME_DIR/.repo-b.c.refs.after"
  diff -u "$HOME_DIR/.repo-a.c.refs.before" "$HOME_DIR/.repo-a.c.refs.after" || fail "repo-a refs changed in C"
  diff -u "$HOME_DIR/.repo-b.c.refs.before" "$HOME_DIR/.repo-b.c.refs.after" || fail "repo-b refs changed in C"
  ( cd "$repo_a" && git fsck --full --no-progress >/dev/null 2>&1 ) || fail "repo-a fsck failed in C"
  ( cd "$repo_b" && git fsck --full --no-progress >/dev/null 2>&1 ) || fail "repo-b fsck failed in C"
  echo "repo-a and repo-b unchanged"
}

snapshot > "$HOME_DIR/.e2e-before"
if [ "$DAEMON" = "up" ]; then
  echo "== daemon up =="
  DAEMON_UP="$("$BIN" daemon ensure --json)" || fail "daemon ensure"
  echo "$DAEMON_UP"
  DAEMON_PID="$(printf '%s' "$DAEMON_UP" | sed -n 's/.*"pid":\([0-9][0-9]*\).*/\1/p' | head -n 1)"
  [ -n "$DAEMON_PID" ] || fail "daemon ensure reported no pid"
  "$BIN" daemon status --json
fi
run_slice_a
if [ "$SLICE" = "b" ] || [ "$SLICE" = "c" ]; then
  run_slice_b
fi
if [ "$SLICE" = "c" ]; then
  run_slice_c
fi
if [ "$DAEMON" = "up" ]; then
  echo "== daemon stop =="
  "$BIN" daemon stop --json || fail "daemon stop"
  DAEMON_STATUS="$("$BIN" daemon status --json)"
  echo "$DAEMON_STATUS"
  printf '%s' "$DAEMON_STATUS" | grep -q '"running":false' || fail "the daemon is still running"
  DAEMON_PID=""
fi

echo "== no writes outside the home =="
snapshot > "$HOME_DIR/.e2e-after"
if ! diff -u "$HOME_DIR/.e2e-before" "$HOME_DIR/.e2e-after"; then
  fail "the run wrote inside the repository"
fi

echo "E2E slice ${SLICE}: PASS (home $HOME_DIR)"
