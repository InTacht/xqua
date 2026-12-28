//! `xqua events` cursor, follow, JSON streaming, pipe close, and read-only home tests.

use std::{
    io::{BufRead as _, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

use serde_json::Value;

mod common;

use common::{json_out as envelope, xqua};

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

#[test]
fn events_does_not_create_missing_home() {
    let dir = scratch("events-missing-home");
    let home = dir.join("missing-home");
    assert!(!home.exists());

    let out = xqua(&home, &dir, &["events", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let body = envelope(&out);
    assert_eq!(body["ok"], true);
    assert_eq!(
        body["data"]["events"].as_array().map(Vec::len),
        Some(0),
        "{body}"
    );
    assert!(!home.exists(), "xqua events must not create a missing home");
}

#[test]
fn events_cursor_ahead_and_since_end() {
    let dir = scratch("events-cursor-ahead");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");

    // Seed at least one event via `xqua init --json` or `xqua session ls --json`.
    let init = xqua(&home, &ws, &["init", "--json"]);
    assert_eq!(init.status.code(), Some(0), "{init:?}");

    let all = envelope(&xqua(&home, &ws, &["events", "--json"]));
    let count = all["data"]["events"]
        .as_array()
        .expect("events array")
        .len() as u64;

    // Cursor ahead of latest fails with events.cursor_ahead.
    let ahead = xqua(
        &home,
        &ws,
        &["events", "--since", &format!("v1:{}", count + 10), "--json"],
    );
    assert_eq!(ahead.status.code(), Some(1), "{ahead:?}");
    let ahead_body = envelope(&ahead);
    assert_eq!(ahead_body["error"]["code"], "events.cursor_ahead");

    // `--since end` returns zero prior events.
    let at_end = envelope(&xqua(&home, &ws, &["events", "--since", "end", "--json"]));
    assert_eq!(at_end["ok"], true);
    assert_eq!(
        at_end["data"]["events"].as_array().map(Vec::len),
        Some(0),
        "{at_end}"
    );
}

#[test]
fn events_follow_json_emits_pure_ndjson_and_exits_cleanly_on_closed_pipe() {
    let dir = scratch("events-follow-pipe");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).expect("ws");

    let init = xqua(&home, &ws, &["init", "--json"]);
    assert_eq!(init.status.code(), Some(0), "{init:?}");

    // Start `xqua events --follow --since end --json` and stream a new event.
    let mut child = Command::new(env!("CARGO_BIN_EXE_xqua"))
        .current_dir(&ws)
        .env("XQUA_HOME", &home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .args(["events", "--follow", "--since", "end", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn events --follow");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // Give the follower a moment to bind its end cursor, then trigger a new event.
    std::thread::sleep(Duration::from_millis(150));
    let sess = xqua(&home, &ws, &["session", "ls", "--json"]);
    assert_eq!(sess.status.code(), Some(0), "{sess:?}");

    // Also test a clean `xqua` command that emits an event if `session ls` doesn't:
    // `xqua session list` is read-only; `xqua clean --dry-run` or `xqua init` emits events.
    let init2 = xqua(&home, &ws, &["init", "--json"]);
    assert_eq!(init2.status.code(), Some(0), "{init2:?}");

    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read first event line");
    assert!(n > 0, "expected streamed NDJSON line");
    let parsed: Value = serde_json::from_str(line.trim()).expect("stdout line must be pure JSON");
    assert!(parsed.get("seq").is_some(), "{parsed}");
    assert!(parsed.get("kind").is_some(), "{parsed}");

    // Drop the reader to close the pipe; follower should exit 0 promptly.
    drop(reader);
    let mut exited = None;
    for _ in 0..30 {
        if let Some(status) = child.try_wait().expect("try_wait") {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = match exited {
        Some(status) => status,
        None => {
            let _ = child.kill();
            panic!("events --follow did not exit after stdout closed");
        }
    };
    assert_eq!(
        status.code(),
        Some(0),
        "expected clean exit 0 on closed pipe"
    );
}
