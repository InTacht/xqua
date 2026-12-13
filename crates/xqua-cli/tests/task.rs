//! End-to-end integration tests for `xqua task ls` and `xqua task run`
//! (F.17 typed tasks, WAIT wave barriers, CAS restore, scope protection, and
//! ephemeral secret isolation).

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, text).expect("write");
}

fn fresh_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("home");
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    home
}

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn ok_json(output: &Output, what: &str) -> Value {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    json_out(output)
}

fn contains_bytes_recursive(root: &Path, needle: &[u8]) -> bool {
    if !root.exists() {
        return false;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = fs::read(&p)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                return true;
            }
        }
    }
    false
}

#[test]
fn task_ls_and_param_validation() {
    let dir = xqua_test_support::scratch("task-ls-params");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Missing xqua.toml -> workspace.no_workspace (exit 1).
    let missing = xqua(&home, &ws, &["task", "ls", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(
        json_out(&missing)["error"]["code"],
        "workspace.no_workspace"
    );

    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "demo"
members = []

[[tasks]]
name = "echo_params"
description = "Echo typed params"
argv = ["sh", "-c", "printf '%s|%s|%s|%s\n' \"$1\" \"$2\" \"$3\" \"$4\"", "--", "{{target}}", "{{count}}", "{{flag}}", "{{payload}}"]
cwd = "{{sub}}"
cache = false

[[tasks.params]]
name = "target"
type = "enum"
values = ["dev", "prod"]
default = "dev"

[[tasks.params]]
name = "count"
type = "int"
required = true

[[tasks.params]]
name = "flag"
type = "bool"
default = false

[[tasks.params]]
name = "payload"
type = "string"
default = "{}"

[[tasks.params]]
name = "sub"
type = "string"
default = "."
"#,
    );

    // task ls JSON + human.
    let ls_json = ok_json(&xqua(&home, &ws, &["task", "ls", "--json"]), "task ls");
    assert_eq!(ls_json["command"], "task.ls");
    assert_eq!(ls_json["data"]["workspace"], "demo");
    assert_eq!(ls_json["data"]["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(ls_json["data"]["tasks"][0]["name"], "echo_params");

    let ls_human = xqua(&home, &ws, &["task", "ls"]);
    assert!(ls_human.status.success());
    assert!(String::from_utf8_lossy(&ls_human.stdout).contains("echo_params"));

    // Param error checks.
    let miss = xqua(&home, &ws, &["task", "run", "echo_params", "--json"]);
    assert_eq!(miss.status.code(), Some(1));
    assert_eq!(json_out(&miss)["error"]["code"], "task.missing_param");

    let bad_int = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=abc",
            "--json",
        ],
    );
    assert_eq!(bad_int.status.code(), Some(1));
    assert_eq!(json_out(&bad_int)["error"]["code"], "task.bad_param");

    let bad_enum = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=3",
            "--param",
            "target=staging",
            "--json",
        ],
    );
    assert_eq!(bad_enum.status.code(), Some(1));
    assert_eq!(json_out(&bad_enum)["error"]["code"], "task.bad_param");

    let bad_bool = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=3",
            "--param",
            "flag=yes",
            "--json",
        ],
    );
    assert_eq!(bad_bool.status.code(), Some(1));
    assert_eq!(json_out(&bad_bool)["error"]["code"], "task.bad_param");

    let unknown = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=3",
            "--param",
            "extra=1",
            "--json",
        ],
    );
    assert_eq!(unknown.status.code(), Some(1));
    assert_eq!(json_out(&unknown)["error"]["code"], "task.unknown_param");

    let dup = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=1",
            "--param",
            "count=2",
            "--json",
        ],
    );
    assert_eq!(dup.status.code(), Some(1));
    assert_eq!(json_out(&dup)["error"]["code"], "task.duplicate_param");

    let bad_jobs = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=1",
            "-j",
            "0",
            "--json",
        ],
    );
    assert_eq!(bad_jobs.status.code(), Some(1));
    assert_eq!(json_out(&bad_jobs)["error"]["code"], "task.bad_jobs");

    let bad_cwd = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=1",
            "--param",
            "sub=../escape",
            "--json",
        ],
    );
    assert_eq!(bad_cwd.status.code(), Some(1));
    assert_eq!(json_out(&bad_cwd)["error"]["code"], "task.bad_param");

    // Literal braces and `{{target}}` inside `--param payload` must NOT double-expand.
    let run_ok = xqua(
        &home,
        &ws,
        &[
            "task",
            "run",
            "echo_params",
            "--param",
            "count=+42",
            "--param",
            "target=prod",
            "--param",
            "payload={\"x\":\"{{target}}\"}",
        ],
    );
    assert!(
        run_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_ok.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_ok.stdout).trim(),
        "prod|42|false|{\"x\":\"{{target}}\"}"
    );
}

#[cfg(unix)]
#[test]
fn wait_barrier_parallel_and_fail_fast_exit_precedence() {
    let dir = xqua_test_support::scratch("task-wait-barrier");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Parallel rendezvous in wave 0: task_a and task_b each touch a ready file
    // and wait up to 5s for the other's ready file. If wave 0 did not run in
    // parallel, both would time out and fail.
    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "wait"
members = []

[[tasks]]
name = "a"
argv = ["sh", "-c", "touch a.ready; i=0; while [ ! -f b.ready ]; do i=$((i+1)); if [ $i -gt 200 ]; then exit 9; fi; sleep 0.02; done; echo A > out_a.txt"]
outputs = ["out_a.txt"]
cache = false

[[tasks]]
name = "b"
argv = ["sh", "-c", "touch b.ready; i=0; while [ ! -f a.ready ]; do i=$((i+1)); if [ $i -gt 200 ]; then exit 9; fi; sleep 0.02; done; echo B > out_b.txt"]
outputs = ["out_b.txt"]
cache = false

[[tasks]]
name = "join"
depends_on = ["a", "b"]
argv = ["sh", "-c", "cat out_a.txt out_b.txt > joined.txt"]
outputs = ["joined.txt"]
cache = false

[[tasks]]
name = "fail_primary"
argv = ["sh", "-c", "sleep 0.08; exit 7"]
cache = false

[[tasks]]
name = "slow_sibling"
argv = ["sh", "-c", "sleep 10"]
cache = false

[[tasks]]
name = "after_fail"
depends_on = ["fail_primary", "slow_sibling"]
argv = ["sh", "-c", "touch should_not_exist"]
cache = false
"#,
    );

    let ok_res = ok_json(
        &xqua(&home, &ws, &["task", "run", "join", "-j", "2", "--json"]),
        "parallel join",
    );
    assert_eq!(ok_res["data"]["exit"], 0);
    assert_eq!(ok_res["data"]["waves"].as_array().unwrap().len(), 2);
    assert_eq!(fs::read_to_string(ws.join("joined.txt")).unwrap(), "A\nB\n");

    // Fail-fast in wave 0: fail_primary exits 7, cancels slow_sibling, skips after_fail.
    let fail_res = xqua(
        &home,
        &ws,
        &["task", "run", "after_fail", "-j", "2", "--json"],
    );
    assert_eq!(
        fail_res.status.code(),
        Some(7),
        "primary exit 7 must beat sibling 130: stdout={}, stderr={}",
        String::from_utf8_lossy(&fail_res.stdout),
        String::from_utf8_lossy(&fail_res.stderr)
    );
    let fail_json = json_out(&fail_res);
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["data"]["exit"], 7);
    assert_eq!(fail_json["data"]["waves"].as_array().unwrap().len(), 1);
    assert!(!ws.join("should_not_exist").exists());
}

#[cfg(unix)]
#[test]
fn cas_cache_restore_modes_symlink_guard_and_invalidation() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = xqua_test_support::scratch("task-cas-restore");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    write(&ws.join("src/input.txt"), "v1");
    write(&ws.join("unrelated.txt"), "ignored");

    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "cache-ws"
members = []

[[tasks]]
name = "gen"
inputs = ["src/**"]
outputs = ["dist/", "bin/tool"]
argv = ["sh", "-c", "mkdir -p dist bin && cat src/input.txt > dist/out.txt && printf '#!/bin/sh\necho hi\n' > bin/tool && chmod 755 bin/tool"]

[[tasks]]
name = "consume"
depends_on = ["gen"]
inputs = ["dist/**"]
outputs = ["final.txt"]
argv = ["sh", "-c", "cp dist/out.txt final.txt"]
"#,
    );

    // Allow freshly created fixture files/dirs to settle outside the 1s racy window
    // so the cold ReadPatch capture can cleanly replay on Run 2.
    std::thread::sleep(std::time::Duration::from_millis(1200));

    // 1. Cold run: executes both gen and consume, seals action evidence + events.
    let first = ok_json(
        &xqua(&home, &ws, &["task", "run", "consume", "--json"]),
        "run 1",
    );
    assert_eq!(first["data"]["waves"][0]["tasks"][0]["replayed"], false);
    assert_eq!(first["data"]["waves"][1]["tasks"][0]["replayed"], false);
    assert!(first["data"]["waves"][0]["tasks"][0]["evidence"].is_string());

    // Verify events logged.
    let events = ok_json(&xqua(&home, &ws, &["events", "--json"]), "events");
    let kinds: Vec<&str> = events["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"task.requested"));
    assert!(kinds.contains(&"task.completed"));

    // Allow Wave 0 `dist/out.txt` produced during cold Run 1 to settle outside the
    // 1s racy window, then warm Wave 1 (`consume`) so its ReadPatch is clean too.
    // Under heavy parallel load `consume` in Run 1 may already have started > 1s
    // after `gen` wrote `dist/out.txt`, so `warmup` wave 1 may replay or upgrade.
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let warmup = ok_json(
        &xqua(&home, &ws, &["task", "run", "consume", "--json"]),
        "warmup consume",
    );
    assert_eq!(warmup["data"]["waves"][0]["tasks"][0]["replayed"], true);
    assert_eq!(warmup["data"]["waves"][1]["tasks"][0]["exit"], 0);

    // 2. Delete outputs, downgrade bin/tool permissions on an existing file -> replay restores exact bytes & 0755 mode.
    fs::remove_dir_all(ws.join("dist")).unwrap();
    fs::remove_file(ws.join("final.txt")).unwrap();
    write(&ws.join("bin/tool"), "stale");
    fs::set_permissions(ws.join("bin/tool"), fs::Permissions::from_mode(0o644)).unwrap();

    // Modifying unrelated.txt (not matching inputs) must NOT invalidate cache.
    write(&ws.join("unrelated.txt"), "changed-unrelated");

    let second = ok_json(
        &xqua(&home, &ws, &["task", "run", "consume", "--json"]),
        "run 2",
    );
    let t0 = &second["data"]["waves"][0]["tasks"][0];
    let t1 = &second["data"]["waves"][1]["tasks"][0];
    assert_eq!(t0["replayed"], true);
    assert_eq!(t0["restored_outputs"], true);
    assert_eq!(t1["replayed"], true);
    assert_eq!(t1["restored_outputs"], true);
    assert_eq!(fs::read_to_string(ws.join("dist/out.txt")).unwrap(), "v1");
    assert_eq!(fs::read_to_string(ws.join("final.txt")).unwrap(), "v1");
    let mode = fs::metadata(ws.join("bin/tool"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);

    // Settle `bin/` after restore_output_tree so `--no-cache` below captures a clean
    // non-racy ReadPatch and Step 4 tests the CAS restore symlink guard.
    std::thread::sleep(std::time::Duration::from_millis(1200));

    // 3. --no-cache forces re-execution.
    let third = ok_json(
        &xqua(&home, &ws, &["task", "run", "gen", "--no-cache", "--json"]),
        "run 3 no-cache",
    );
    assert_eq!(third["data"]["waves"][0]["tasks"][0]["replayed"], false);

    // 4. Symlink at restore target must fail with task.output_symlink_forbidden (4) and NOT overwrite target.
    let outside = dir.join("outside.txt");
    write(&outside, "KEEP_ME");
    fs::remove_file(ws.join("dist/out.txt")).unwrap();
    symlink(&outside, ws.join("dist/out.txt")).unwrap();

    let sym_fail = xqua(&home, &ws, &["task", "run", "gen", "--json"]);
    assert_eq!(sym_fail.status.code(), Some(4));
    assert_eq!(
        json_out(&sym_fail)["error"]["code"],
        "task.output_symlink_forbidden"
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_ME");

    // 5. Upstream input change invalidates gen and downstream consume.
    fs::remove_file(ws.join("dist/out.txt")).unwrap();
    write(&ws.join("src/input.txt"), "v2");
    let fourth = ok_json(
        &xqua(&home, &ws, &["task", "run", "consume", "--json"]),
        "run 4",
    );
    assert_eq!(fourth["data"]["waves"][0]["tasks"][0]["replayed"], false);
    assert_eq!(fourth["data"]["waves"][1]["tasks"][0]["replayed"], false);
    assert_eq!(fs::read_to_string(ws.join("final.txt")).unwrap(), "v2");
}

#[test]
fn protected_scope_and_ephemeral_secret_isolation() {
    let dir = xqua_test_support::scratch("task-secrets-protected");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "sec-ws"
members = []

[scope]
protected = ["Cargo.lock", "out/forbidden.txt"]

[[tasks]]
name = "bad_decl"
argv = ["sh", "-c", "echo ok > Cargo.lock"]
outputs = ["Cargo.lock"]
cache = false

[[tasks]]
name = "bad_dir"
argv = ["sh", "-c", "mkdir -p out && echo x > out/forbidden.txt"]
outputs = ["out/"]
cache = false

[[tasks]]
name = "secret_ok"
secrets = ["API_TOKEN"]
argv = ["sh", "-c", "printf 'token=%s\n' \"$API_TOKEN\" > secret_result.txt && printf 'STDOUT_LEAK=%s\n' \"$API_TOKEN\" && printf 'STDERR_LEAK=%s\n' \"$API_TOKEN\" >&2"]
outputs = ["secret_result.txt"]

[[tasks]]
name = "secret_fail"
secrets = ["API_TOKEN"]
argv = ["sh", "-c", "printf 'FAIL_OUT=%s\n' \"$API_TOKEN\"; printf 'FAIL_ERR=%s\n' \"$API_TOKEN\" >&2; exit 5"]

[[tasks]]
name = "secret_missing_out"
secrets = ["API_TOKEN"]
argv = ["true"]
outputs = ["does_not_exist.txt"]

[[tasks]]
name = "downstream_cached"
depends_on = ["secret_ok"]
argv = ["sh", "-c", "wc -c < secret_result.txt > final.txt"]
outputs = ["final.txt"]
"#,
    );

    // 1. Pre-run protected output check.
    let prot_decl = xqua(&home, &ws, &["task", "run", "bad_decl", "--json"]);
    assert_eq!(prot_decl.status.code(), Some(4));
    assert_eq!(
        json_out(&prot_decl)["error"]["code"],
        "task.protected_output"
    );

    // 2. Materialized dir entry matching protected scope.
    let prot_dir = xqua(&home, &ws, &["task", "run", "bad_dir", "--json"]);
    assert_eq!(prot_dir.status.code(), Some(4));
    assert_eq!(
        json_out(&prot_dir)["error"]["code"],
        "task.protected_output"
    );

    // 3. Missing secret fails both dry-run and run with task.missing_secret (1).
    let dry_miss = command(&home, &ws)
        .env_remove("API_TOKEN")
        .args(["task", "run", "secret_ok", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry_miss.status.code(), Some(1));
    assert_eq!(json_out(&dry_miss)["error"]["code"], "task.missing_secret");

    let run_miss = command(&home, &ws)
        .env_remove("API_TOKEN")
        .args(["task", "run", "secret_ok", "--json"])
        .output()
        .unwrap();
    assert_eq!(run_miss.status.code(), Some(1));
    assert_eq!(json_out(&run_miss)["error"]["code"], "task.missing_secret");

    // 4. Dry-run with secret set writes nothing to events/CAS.
    let secret = "super_secret_token_987654321";
    let dry_ok = command(&home, &ws)
        .env("API_TOKEN", secret)
        .args(["task", "run", "secret_ok", "--dry-run", "--json"])
        .output()
        .unwrap();
    let dry_json = ok_json(&dry_ok, "dry run secret");
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert!(
        !dry_ok
            .stdout
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );

    // 5. Missing declared output on secret task fails run.output_missing (2) without touching CAS.
    let miss_out = command(&home, &ws)
        .env("API_TOKEN", secret)
        .args(["task", "run", "secret_missing_out", "--json"])
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(2));
    assert_eq!(json_out(&miss_out)["error"]["code"], "run.output_missing");

    // 6. Secret failure redacts stdout/stderr excerpts in JSON + stderr.
    let fail_out = command(&home, &ws)
        .env("API_TOKEN", secret)
        .args(["task", "run", "secret_fail", "--json"])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(5));
    let fail_stdout_str = String::from_utf8_lossy(&fail_out.stdout);
    let fail_stderr_str = String::from_utf8_lossy(&fail_out.stderr);
    assert!(!fail_stdout_str.contains(secret), "{fail_stdout_str}");
    assert!(!fail_stderr_str.contains(secret), "{fail_stderr_str}");
    assert!(fail_stdout_str.contains("[REDACTED]"), "{fail_stdout_str}");
    let fail_json = json_out(&fail_out);
    assert_eq!(
        fail_json["data"]["waves"][0]["tasks"][0]["mode"],
        "ephemeral"
    );
    assert_eq!(
        fail_json["data"]["waves"][0]["tasks"][0]["stdout_excerpt"],
        "FAIL_OUT=[REDACTED]\n"
    );
    assert_eq!(
        fail_json["data"]["waves"][0]["tasks"][0]["stderr_excerpt"],
        "FAIL_ERR=[REDACTED]\n"
    );

    // 7. Run secret_ok alone and verify zero secret bytes in CAS/events/evidence/journal.
    let solo = command(&home, &ws)
        .env("API_TOKEN", secret)
        .args(["task", "run", "secret_ok", "--json"])
        .output()
        .unwrap();
    let j_solo = ok_json(&solo, "solo secret_ok");
    assert_eq!(j_solo["data"]["waves"][0]["tasks"][0]["mode"], "ephemeral");
    for sub in ["cas", "events", "evidence", "journal"] {
        assert!(
            !contains_bytes_recursive(&home.join(sub), secret.as_bytes()),
            "secret leaked into home/{sub} after secret_ok"
        );
    }

    // 8. Run downstream_cached -> secret_ok runs ephemeral, downstream_cached runs fresh even on repeat.
    let ok1 = command(&home, &ws)
        .env("API_TOKEN", secret)
        .args(["task", "run", "downstream_cached", "--json"])
        .output()
        .unwrap();
    let j1 = ok_json(&ok1, "downstream secret 1");
    assert_eq!(j1["data"]["waves"][0]["tasks"][0]["mode"], "ephemeral");
    assert_eq!(j1["data"]["waves"][1]["tasks"][0]["mode"], "cached");
    assert_eq!(j1["data"]["waves"][1]["tasks"][0]["replayed"], false);
    assert_eq!(
        fs::read_to_string(ws.join("final.txt")).unwrap().trim(),
        format!("token={secret}\n").len().to_string()
    );
    assert!(
        !ok1.stdout
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
    assert!(
        !ok1.stderr
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );

    // Repeat with a DIFFERENT secret: downstream_cached must NOT replay stale cache!
    let secret2 = "rotated_secret_value_1122334455";
    let ok2 = command(&home, &ws)
        .env("API_TOKEN", secret2)
        .args(["task", "run", "downstream_cached", "--json"])
        .output()
        .unwrap();
    let j2 = ok_json(&ok2, "downstream secret 2");
    assert_eq!(j2["data"]["waves"][1]["tasks"][0]["replayed"], false);
    assert_eq!(
        fs::read_to_string(ws.join("final.txt")).unwrap().trim(),
        format!("token={secret2}\n").len().to_string()
    );

    // Neither secret may appear anywhere inside home CAS/events/evidence/journal.
    for sub in ["cas", "events", "evidence", "journal"] {
        assert!(
            !contains_bytes_recursive(&home.join(sub), secret.as_bytes()),
            "secret leaked into home/{sub}"
        );
        assert!(
            !contains_bytes_recursive(&home.join(sub), secret2.as_bytes()),
            "secret2 leaked into home/{sub}"
        );
    }
}
