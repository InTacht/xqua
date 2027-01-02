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

#[test]
fn json_contract_and_labels_on_session_and_run() {
    let dir = scratch("json-contract-labels");
    let home = dir.join("home");
    let repo = dir.join("repo");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    std::fs::create_dir_all(&repo).expect("repo");
    std::fs::create_dir_all(&ws).expect("ws");
    std::fs::write(repo.join("README.md"), "hello\n").expect("readme");
    common::git(&repo, &["init", "-b", "main"]);
    common::git(&repo, &["add", "-A"]);
    common::git(&repo, &["commit", "-m", "init"]);

    let init = xqua(
        &home,
        &ws,
        &[
            "workspace",
            "init",
            ws.to_str().expect("utf8"),
            "--name",
            "w",
            "--json",
        ],
    );
    assert_eq!(init.status.code(), Some(0), "{init:?}");
    let add = xqua(
        &home,
        &ws,
        &[
            "workspace",
            "add",
            repo.to_str().expect("utf8"),
            "--pin",
            "main",
            "--json",
        ],
    );
    assert_eq!(add.status.code(), Some(0), "{add:?}");

    let session_label = "agent 2 session";
    let created = xqua(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "lbl-s",
            "--label",
            session_label,
            "--json",
        ],
    );
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let created_env = envelope(&created);
    assert_eq!(created_env["v"], 1);
    assert_eq!(created_env["ok"], true);
    assert_eq!(created_env["command"], "session.new");
    let sid = created_env["data"]["id"].as_str().expect("session id");
    assert_eq!(created_env["data"]["slug"], "lbl-s");
    assert_eq!(created_env["data"]["label"], session_label);
    let wt = created_env["data"]["repos"][0]["worktree"]
        .as_str()
        .expect("worktree");
    assert!(!wt.is_empty());

    // `session list --json` alias and `session ls --json` both surface the label.
    for sub in ["list", "ls"] {
        let listed = xqua(&home, &ws, &["session", sub, "--json"]);
        assert_eq!(listed.status.code(), Some(0), "{listed:?}");
        let list_env = envelope(&listed);
        assert_eq!(list_env["v"], 1);
        assert_eq!(list_env["ok"], true);
        assert_eq!(list_env["command"], "session.ls");
        let sessions = list_env["data"]["sessions"].as_array().expect("sessions");
        assert!(
            sessions
                .iter()
                .any(|s| s["id"] == sid && s["label"] == session_label),
            "expected label in session {sub}: {list_env}"
        );
    }

    let status_out = xqua(&home, &ws, &["session", "status", sid, "--json"]);
    assert_eq!(status_out.status.code(), Some(0), "{status_out:?}");
    let status_env = envelope(&status_out);
    assert_eq!(status_env["v"], 1);
    assert_eq!(status_env["ok"], true);
    assert_eq!(status_env["command"], "session.status");
    assert_eq!(status_env["data"]["record"]["label"], session_label);

    let opened = xqua(&home, &ws, &["session", "open", sid, "--json"]);
    assert_eq!(opened.status.code(), Some(0), "{opened:?}");
    let wt = std::path::PathBuf::from(
        status_env["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );

    let run_label = "agent 2 ran these tests";
    let ran = xqua(
        &home,
        &wt,
        &[
            "run",
            "--in",
            sid,
            "--label",
            run_label,
            "--json",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(ran.status.code(), Some(0), "{ran:?}");
    let run_env = envelope(&ran);
    assert_eq!(run_env["v"], 1);
    assert_eq!(run_env["ok"], true);
    assert_eq!(run_env["command"], "run");
    assert_eq!(run_env["data"]["exit"], 0);
    assert_eq!(run_env["data"]["label"], run_label);
    assert!(run_env["data"]["key"].as_str().is_some());

    let ev_out = xqua(&home, &ws, &["events", "--json"]);
    assert_eq!(ev_out.status.code(), Some(0), "{ev_out:?}");
    let ev_env = envelope(&ev_out);
    assert_eq!(ev_env["v"], 1);
    assert_eq!(ev_env["ok"], true);
    assert_eq!(ev_env["command"], "events");
    let events = ev_env["data"]["events"].as_array().expect("events");
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "session.new.completed" && e["data"]["label"] == session_label),
        "expected session.new.completed with label: {ev_env}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "run.completed" && e["data"]["label"] == run_label),
        "expected run.completed with label: {ev_env}"
    );

    // Invalid empty labels fail closed with structured v1 error envelopes.
    let bad_sess = xqua(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--workspace",
            "w",
            "--slug",
            "bad-lbl",
            "--label",
            "",
            "--json",
        ],
    );
    assert_eq!(bad_sess.status.code(), Some(1), "{bad_sess:?}");
    let bad_sess_env = envelope(&bad_sess);
    assert_eq!(bad_sess_env["v"], 1);
    assert_eq!(bad_sess_env["ok"], false);
    assert_eq!(bad_sess_env["error"]["code"], "session.bad_label");

    let bad_run = xqua(
        &home,
        &ws,
        &[
            "run",
            "--in",
            sid,
            "--label",
            "",
            "--json",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(bad_run.status.code(), Some(1), "{bad_run:?}");
    let bad_run_env = envelope(&bad_run);
    assert_eq!(bad_run_env["v"], 1);
    assert_eq!(bad_run_env["ok"], false);
    assert_eq!(bad_run_env["error"]["code"], "run.bad_label");
}
