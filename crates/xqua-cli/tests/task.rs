//! End-to-end integration tests for `xqua task ls` and `xqua task run`
//! (F.17 typed tasks, WAIT wave barriers, CAS restore, scope protection, and
//! ephemeral secret isolation).

use std::{fs, path::Path};

mod common;
/// Tasks that run `xqua` itself.
#[cfg(target_os = "linux")]
#[path = "native/task.rs"]
mod native;

use common::{allow, command, fresh_home, json_out, ok_json, printed_entry, write, xqua};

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
argv = ["sh", "-c", "exit 0"]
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

#[test]
fn task_cli_secret_env_scoped_to_single_target_task() {
    let dir = xqua_test_support::scratch("task-cli-secret-env");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "cli-sec-ws"
members = []

[[tasks]]
name = "dep_a"
argv = ["sh", "-c", "printf 'dep_a=%s\n' \"$DEPLOY_TOKEN\" > dep_a.txt"]
outputs = ["dep_a.txt"]

[[tasks]]
name = "dep_b"
argv = ["sh", "-c", "printf 'dep_b=%s\n' \"$DEPLOY_TOKEN\" > dep_b.txt"]
outputs = ["dep_b.txt"]

[[tasks]]
name = "deploy"
depends_on = ["dep_a", "dep_b"]
argv = ["sh", "-c", "printf 'deploy=%s\n' \"$DEPLOY_TOKEN\" > deploy.txt && printf 'OUT=%s\n' \"$DEPLOY_TOKEN\" && printf 'ERR=%s\n' \"$DEPLOY_TOKEN\" >&2"]
outputs = ["deploy.txt"]
"#,
    );

    // Invalid variable name is rejected before running anything.
    let bad = command(&home, &ws)
        .args(["task", "run", "deploy", "--secret-env", "BAD=VAR", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(json_out(&bad)["error"]["code"], "task.bad_secret_env");

    // Missing caller env fails closed on both dry-run and run.
    let miss_dry = command(&home, &ws)
        .env_remove("DEPLOY_TOKEN")
        .args([
            "task",
            "run",
            "deploy",
            "--secret-env",
            "DEPLOY_TOKEN",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(miss_dry.status.code(), Some(1));
    assert_eq!(json_out(&miss_dry)["error"]["code"], "task.missing_secret");

    let miss_run = command(&home, &ws)
        .env_remove("DEPLOY_TOKEN")
        .args([
            "task",
            "run",
            "deploy",
            "--secret-env",
            "DEPLOY_TOKEN",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(miss_run.status.code(), Some(1));
    assert_eq!(json_out(&miss_run)["error"]["code"], "task.missing_secret");

    // Dry-run marks target ephemeral and deps cached, with zero secret bytes in stdout.
    let secret = "cli_scoped_secret_9988776655";
    let dry = command(&home, &ws)
        .env("DEPLOY_TOKEN", secret)
        .args([
            "task",
            "run",
            "deploy",
            "--secret-env",
            "DEPLOY_TOKEN",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    let dry_json = ok_json(&dry, "dry-run --secret-env");
    assert_eq!(dry_json["data"]["waves"][0]["tasks"][0]["mode"], "cached");
    assert_eq!(dry_json["data"]["waves"][0]["tasks"][1]["mode"], "cached");
    assert_eq!(
        dry_json["data"]["waves"][1]["tasks"][0]["mode"],
        "ephemeral"
    );
    assert!(
        !dry.stdout
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );

    // Real run passes DEPLOY_TOKEN ONLY to `deploy`, never to `dep_a` or `dep_b`,
    // redacts stdout/stderr, and writes zero secret bytes to CAS/events/evidence/journal.
    let ran = command(&home, &ws)
        .env("DEPLOY_TOKEN", secret)
        .args([
            "task",
            "run",
            "deploy",
            "--secret-env",
            "DEPLOY_TOKEN",
            "--json",
        ])
        .output()
        .unwrap();
    let ran_json = ok_json(&ran, "run --secret-env");
    assert_eq!(
        ran_json["data"]["waves"][1]["tasks"][0]["mode"],
        "ephemeral"
    );
    assert_eq!(
        fs::read_to_string(ws.join("dep_a.txt")).unwrap(),
        "dep_a=\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("dep_b.txt")).unwrap(),
        "dep_b=\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("deploy.txt")).unwrap(),
        format!("deploy={secret}\n")
    );
    assert!(
        !ran.stdout
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
    assert!(
        !ran.stderr
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
    assert!(
        String::from_utf8_lossy(&ran.stderr).contains("[REDACTED]"),
        "expected redacted output in stderr: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    for sub in ["cas", "events", "evidence", "journal"] {
        assert!(
            !contains_bytes_recursive(&home.join(sub), secret.as_bytes()),
            "secret leaked into home/{sub}"
        );
    }
}

#[test]
fn test_task_stage_inputs_lifecycle_mutation_protected_and_cleanup() {
    let dir = xqua_test_support::scratch("task-stage-inputs");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    write(&ws.join("in.txt"), "hello-staged\n");
    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "staged-demo"
members = []

[scope]
protected = ["protected/**"]

[[tasks]]
name = "staged_ok"
argv = ["sh", "-c", "cp \"$XQUA_STAGE_IN/in.txt\" \"$XQUA_STAGE_OUT/dist/out.txt\""]
inputs = ["in.txt"]
outputs = ["dist/out.txt"]
stage_inputs = true

[[tasks]]
name = "staged_fail"
argv = ["sh", "-c", "echo partial > \"$XQUA_STAGE_OUT/fail.txt\"; exit 3"]
inputs = ["in.txt"]
outputs = ["fail.txt"]
stage_inputs = true

[[tasks]]
name = "staged_mutate"
argv = ["sh", "-c", "chmod u+w \"$XQUA_STAGE_IN/in.txt\" 2>/dev/null || true; echo TAMPER >> \"$XQUA_STAGE_IN/in.txt\"; echo bad > \"$XQUA_STAGE_OUT/mut.txt\""]
inputs = ["in.txt"]
outputs = ["mut.txt"]
stage_inputs = true
sandbox = "off"

[[tasks]]
name = "staged_protected"
argv = ["sh", "-c", "echo nope > \"$XQUA_STAGE_OUT/protected/secret.txt\""]
inputs = ["in.txt"]
outputs = ["protected/secret.txt"]
stage_inputs = true
"#,
    );

    allow(&home, &ws, "sandbox_off = [\"staged_mutate\"]");
    let staged_root = home.join("build/scratch/staged");

    // 1. task ls and --dry-run expose stage_inputs.
    let ls = ok_json(&xqua(&home, &ws, &["task", "ls", "--json"]), "task ls");
    assert_eq!(ls["data"]["tasks"][0]["stage_inputs"], true);
    let dry = ok_json(
        &xqua(
            &home,
            &ws,
            &["task", "run", "staged_ok", "--dry-run", "--json"],
        ),
        "dry run",
    );
    assert_eq!(dry["data"]["waves"][0]["tasks"][0]["stage_inputs"], true);

    // 2. Exit 0 promotes output atomically, cleans scratch, and replays on second run.
    let run1 = ok_json(
        &xqua(&home, &ws, &["task", "run", "staged_ok", "--json"]),
        "staged_ok 1",
    );
    assert_eq!(run1["data"]["waves"][0]["tasks"][0]["stage_inputs"], true);
    assert_eq!(run1["data"]["waves"][0]["tasks"][0]["replayed"], false);
    assert_eq!(
        fs::read_to_string(ws.join("dist/out.txt")).unwrap(),
        "hello-staged\n"
    );
    let leftovers = fs::read_dir(&staged_root).map(|it| it.count()).unwrap_or(0);
    assert_eq!(leftovers, 0, "staged scratch dir must be cleaned");

    // Workspace source file must stay writable (never chmod 0o444'd via hardlink).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(ws.join("in.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o200, 0, "workspace source must remain writable");
    }

    let run2 = ok_json(
        &xqua(&home, &ws, &["task", "run", "staged_ok", "--json"]),
        "staged_ok 2",
    );
    // On Linux seccomp-trace-v1 with unshared staging, run2 replays. Even on
    // hardlink fallback within MARGIN_NS, it succeeds cleanly with output intact.
    assert_eq!(run2["data"]["exit"], 0);
    assert_eq!(
        fs::read_to_string(ws.join("dist/out.txt")).unwrap(),
        "hello-staged\n"
    );

    // 3. Non-zero exit does NOT promote outputs and cleans scratch.
    let fail = xqua(&home, &ws, &["task", "run", "staged_fail", "--json"]);
    assert_eq!(fail.status.code(), Some(3));
    assert!(!ws.join("fail.txt").exists());
    let leftovers = fs::read_dir(&staged_root).map(|it| it.count()).unwrap_or(0);
    assert_eq!(
        leftovers, 0,
        "staged scratch dir must be cleaned on failure"
    );

    // 4. Mutated staged input triggers task.stage_mutated (exit 2), aborts promotion, skips cache, cleans scratch.
    let mut_out1 = xqua(&home, &ws, &["task", "run", "staged_mutate", "--json"]);
    assert_eq!(mut_out1.status.code(), Some(2), "{:?}", json_out(&mut_out1));
    assert_eq!(json_out(&mut_out1)["error"]["code"], "task.stage_mutated");
    assert!(!ws.join("mut.txt").exists());
    let leftovers = fs::read_dir(&staged_root).map(|it| it.count()).unwrap_or(0);
    assert_eq!(
        leftovers, 0,
        "staged scratch dir must be cleaned on mutation"
    );

    // Not cached: running again still fails with task.stage_mutated.
    let mut_out2 = xqua(&home, &ws, &["task", "run", "staged_mutate", "--json"]);
    assert_eq!(mut_out2.status.code(), Some(2));
    assert_eq!(json_out(&mut_out2)["error"]["code"], "task.stage_mutated");
    assert!(!ws.join("mut.txt").exists());

    // 5. Protected output declaration is refused with task.protected_output (exit 4).
    let prot = xqua(&home, &ws, &["task", "run", "staged_protected", "--json"]);
    assert_eq!(prot.status.code(), Some(4));
    assert_eq!(json_out(&prot)["error"]["code"], "task.protected_output");
    assert!(!ws.join("protected/secret.txt").exists());
}

#[test]
fn test_task_why_rerun_racy_read_hint() {
    let dir = xqua_test_support::scratch("task-why-rerun");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "why-demo"
members = []

[[tasks]]
name = "copy_fresh"
argv = ["sh", "-c", "cp fresh.txt out.txt"]
inputs = ["fresh.txt"]
outputs = ["out.txt"]
"#,
    );
    // An input dated ahead is inside MARGIN_NS however long the start takes; one that
    // was only just written leaves it after 1 s.
    let fresh = ws.join("fresh.txt");
    write(&fresh, "just-written\n");
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    let file = fs::File::options().write(true).open(&fresh).unwrap();
    file.set_modified(ahead).unwrap();
    drop(file);
    let out = ok_json(
        &xqua(
            &home,
            &ws,
            &["task", "run", "copy_fresh", "--why-rerun", "--json"],
        ),
        "why rerun",
    );
    let entries = out["data"]["why_rerun"]
        .as_array()
        .expect("why_rerun array present");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["unit"], "copy_fresh");
    #[cfg(target_os = "linux")]
    {
        if out["data"]["waves"][0]["tasks"][0]["read_patch_status"] == "verified" {
            assert_eq!(entries[0]["reason"], "racy_read", "{entries:?}");
            let details = entries[0]["details"].as_array().expect("details array");
            assert!(
                details.iter().any(|d| d
                    .as_str()
                    .is_some_and(|s| s.contains("stage_inputs = true"))),
                "expected stage_inputs=true hint, got {details:?}"
            );
        }
    }
}

/// Tasks that ask for paths in `xqua.toml`.
#[cfg(target_os = "linux")]
mod path_grants {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{
        common::{commit_all, git, ok},
        *,
    };

    const HEAD: &str = "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n";

    struct Fx {
        dir: PathBuf,
        home: PathBuf,
        ws: PathBuf,
        sdk: PathBuf,
    }

    impl Fx {
        fn new(tag: &str) -> Self {
            let dir = xqua_test_support::grantable(tag);
            let home = fresh_home(&dir);
            let (ws, sdk) = (dir.join("ws"), dir.join("sdk"));
            fs::create_dir_all(&ws).unwrap();
            write(&sdk.join("data"), "one");
            Self { dir, home, ws, sdk }
        }

        /// Write the tasks of the workspace.
        fn tasks(&self, tasks: &str) {
            write(&self.ws.join("xqua.toml"), &format!("{HEAD}{tasks}"));
        }

        /// A task `t` that runs `script` and asks for the SDK.
        fn sdk_task(&self, access: &str, script: &str) -> String {
            format!(
                "\n[[tasks]]\nname = \"t\"\nargv = [\"sh\", \"-c\", {}]\n{access}_paths = [{}]\n",
                json!(script),
                json!(self.sdk)
            )
        }

        fn allow(&self, workspace: &Path, access: &str, path: &Path) {
            let config = self.home.join("config.toml");
            let text = fs::read_to_string(&config).unwrap();
            write(
                &config,
                &format!(
                    "{text}\n[[grants]]\nworkspace = {}\n{access}_paths = [{}]\n",
                    json!(workspace),
                    json!(path)
                ),
            );
        }

        fn run_in(&self, cwd: &Path, task: &str) -> Value {
            json_out(&xqua(&self.home, cwd, &["task", "run", task, "--json"]))
        }

        fn run(&self) -> Value {
            self.run_in(&self.ws, "t")
        }

        fn ran(&self) -> bool {
            self.ws.join("ran").exists()
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn assert_code(result: &Value, code: &str) {
        assert_eq!(result["error"]["code"], code, "{result}");
    }

    /// The entry of the first task in the result.
    fn first(result: &Value) -> &Value {
        assert_eq!(result["ok"], true, "{result}");
        &result["data"]["waves"][0]["tasks"][0]
    }

    #[test]
    fn task_ls_and_run_report_grants() {
        let fx = Fx::new("grant-report");
        let plain = "\n[[tasks]]\nname = \"plain\"\nargv = [\"true\"]\ncache = false\n";
        fx.tasks(&format!("{}{plain}", fx.sdk_task("ro", "cat \"$0\"")));
        fx.allow(&fx.ws, "ro", &fx.sdk);

        let ls = ok_json(&xqua(&fx.home, &fx.ws, &["task", "ls", "--json"]), "ls");
        let tasks = ls["data"]["tasks"].as_array().unwrap();
        assert_eq!(tasks[0]["ro_paths"], json!([fx.sdk]));
        assert_eq!(tasks[0]["cache"], false);
        assert!(tasks[0].get("rw_paths").is_none());
        assert!(tasks[1].get("ro_paths").is_none());
        let text = xqua(&fx.home, &fx.ws, &["task", "ls"]);
        let text = String::from_utf8_lossy(&text.stdout).into_owned();
        let tag = format!("\tro=[{}]", fx.sdk.display());
        assert_eq!(text.matches(&tag).count(), 1, "{text}");
        assert_eq!(text.matches("ro=[").count(), 1, "{text}");

        let entry =
            |key: &str| json!([{"access": "ro", "declared": fx.sdk, "path": fx.sdk, key: true}]);
        let dry = &["task", "run", "t", "--dry-run", "--json"];
        let dry = ok_json(&xqua(&fx.home, &fx.ws, dry), "dry run");
        assert_eq!(first(&dry)["path_grants"], entry("enforced_predicted"));
        fx.tasks(&format!("{}{plain}", fx.sdk_task("ro", "true")));
        assert_eq!(first(&fx.run())["path_grants"], entry("enforced"));
        assert!(
            first(&fx.run_in(&fx.ws, "plain"))
                .get("path_grants")
                .is_none()
        );

        let out = xqua(&fx.home, &fx.ws, &["task", "run", "t"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("task t: path grants: ro {}", fx.sdk.display())),
            "{stderr}"
        );
        let events = xqua(
            &fx.home,
            &fx.ws,
            &["events", "--kind", "task.requested", "--json"],
        );
        let events = String::from_utf8_lossy(&events.stdout).into_owned();
        assert!(events.contains("\"path_grants\""), "{events}");
    }

    #[test]
    fn task_preflight_bad_grant_runs_nothing() {
        let fx = Fx::new("grant-preflight");
        let gone = fx.dir.join("gone");
        fx.tasks(&format!(
            "\n[[tasks]]\nname = \"first\"\nargv = [\"touch\", \"ran\"]\ncache = false\n\n\
             [[tasks]]\nname = \"t\"\nargv = [\"true\"]\ndepends_on = [\"first\"]\nro_paths = [{}]\n",
            json!(gone)
        ));
        let out = xqua(&fx.home, &fx.ws, &["task", "run", "t", "--json"]);
        assert_eq!(out.status.code(), Some(2));
        assert_code(&json_out(&out), "grant.missing");
        assert!(!fx.ran());
        // The same task runs once the path exists and is allowed.
        fs::create_dir(&gone).unwrap();
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran());
        fx.allow(&fx.ws, "ro", &gone);
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran());
    }

    #[test]
    fn granted_task_sees_changed_content() {
        let fx = Fx::new("grant-fresh");
        let data = fx.sdk.join("data");
        fx.tasks(&fx.sdk_task("ro", &format!("cat {} > copy", data.display())));
        fx.allow(&fx.ws, "ro", &fx.sdk);
        for content in ["one", "two"] {
            write(&data, content);
            let result = fx.run();
            assert_eq!(first(&result)["mode"], "ephemeral");
            assert_eq!(fs::read_to_string(fx.ws.join("copy")).unwrap(), content);
        }
        let actions = fx.home.join("build/actions");
        let stored = fs::read_dir(&actions).map_or(0, |entries| entries.count());
        assert_eq!(stored, 0, "a run with grants was stored");
        // Its sandbox does not let it write there.
        fx.tasks(&fx.sdk_task("ro", &format!("echo x > {}", data.display())));
        assert_eq!(fx.run()["ok"], false);
        assert_eq!(fs::read_to_string(&data).unwrap(), "two");
    }

    #[test]
    fn unlisted_grant_runs_nothing_and_prints_the_entry() {
        let fx = Fx::new("grant-unlisted");
        fx.tasks(&fx.sdk_task("rw", "touch ran"));
        let out = xqua(&fx.home, &fx.ws, &["task", "run", "t", "--json"]);
        assert_eq!(out.status.code(), Some(2));
        let result = json_out(&out);
        assert_code(&result, "grant.not_allowed");
        // Read access does not cover a request to write.
        fx.allow(&fx.ws, "ro", &fx.sdk);
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran());
        // The printed entry works as it is.
        let message = result["error"]["message"].as_str().unwrap();
        let entry = &message[message.find("[[grants]]").unwrap()..];
        let config = fx.home.join("config.toml");
        let text = fs::read_to_string(&config).unwrap();
        write(&config, &format!("{text}\n{entry}\n"));
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran());
        // Write access covers a request to read, and a directory covers its content.
        let data = fx.sdk.join("data");
        fx.tasks(
            &fx.sdk_task("ro", "true")
                .replace(&json!(fx.sdk).to_string(), &json!(data).to_string()),
        );
        assert_eq!(fx.run()["ok"], true);
        // The error does not depend on the task's environment.
        fx.tasks(&format!(
            "{}env = {{ XQUA_HOME = {} }}\n",
            fx.sdk_task("rw", "true"),
            json!(fx.dir.join("other-home"))
        ));
        assert_eq!(fx.run()["ok"], true);
    }

    #[test]
    fn task_that_edits_its_config_gains_nothing() {
        let fx = Fx::new("grant-edit");
        let next = format!("{HEAD}{}", fx.sdk_task("rw", "touch ran"));
        let config = fx.home.join("config.toml");
        fx.tasks(&format!(
            "\n[[tasks]]\nname = \"t\"\ncache = false\nargv = [\"sh\", \"-c\", \"printf %s \\\"$1\\\" > xqua.toml; echo x >> \\\"$2\\\"; true\", \"--\", {}, {}]\n",
            json!(next),
            json!(config)
        ));
        let before = fs::read(&config).unwrap();
        assert_eq!(fx.run()["ok"], true);
        assert_eq!(fs::read_to_string(fx.ws.join("xqua.toml")).unwrap(), next);
        assert_eq!(fs::read(&config).unwrap(), before, "the consent changed");
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran());
    }

    #[test]
    fn consent_for_one_root_does_not_serve_another() {
        let fx = Fx::new("grant-roots");
        let task = fx.sdk_task("ro", "touch ran");
        fx.tasks(&task);
        git(&fx.ws, &["init", "-q", "-b", "main"]);
        commit_all(&fx.ws, "init");
        fx.allow(&fx.ws, "ro", &fx.sdk);
        // A workspace below the allowed one, and another worktree of its repository.
        let nested = fx.ws.join("nested");
        write(&nested.join("xqua.toml"), &format!("{HEAD}{task}"));
        let other = fx.dir.join("other");
        git(
            &fx.ws,
            &["worktree", "add", "-q", other.to_str().unwrap(), "-b", "b"],
        );
        for root in [&nested, &other] {
            assert_code(&fx.run_in(root, "t"), "grant.not_allowed");
            assert!(!root.join("ran").exists());
        }
        assert_eq!(fx.run()["ok"], true);
        fx.allow(&other, "ro", &fx.sdk);
        assert_eq!(fx.run_in(&other, "t")["ok"], true);
    }

    /// Parts of a home can be moved to another disk behind a link.
    #[test]
    fn linked_parts_of_the_home_are_refused() {
        let fx = Fx::new("grant-linked-home");
        let moved = fx.dir.join("moved");
        for (rel, target) in [
            ("cas", "cas"),
            ("logs", "logs"),
            ("build/shared/u", "units"),
        ] {
            let link = fx.home.join(rel);
            let target = moved.join(target);
            fs::create_dir_all(target.join("sub")).unwrap();
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            if link.is_dir() {
                fs::remove_dir_all(&link).unwrap();
            }
            std::os::unix::fs::symlink(&target, &link).unwrap();
            for path in [moved.clone(), target.clone(), target.join("sub")] {
                for access in ["ro", "rw"] {
                    let task = fx.sdk_task(access, "touch ran");
                    fx.tasks(&task.replace(&json!(fx.sdk).to_string(), &json!(path).to_string()));
                    assert_code(&fx.run(), "grant.xqua_home");
                }
            }
            fs::remove_file(&link).unwrap();
            fs::remove_dir_all(&moved).unwrap();
        }
        assert!(!fx.ran());
        fx.allow(&fx.ws, "ro", &fx.sdk);
        fx.tasks(&fx.sdk_task("ro", "true"));
        assert_eq!(fx.run()["ok"], true);
    }

    #[test]
    fn printed_entry_covers_every_missing_path() {
        let fx = Fx::new("grant-all-missing");
        for name in ["listed", "more", "out"] {
            fs::create_dir(fx.dir.join(name)).unwrap();
        }
        fx.allow(&fx.ws, "ro", &fx.dir.join("listed"));
        let paths =
            |names: &[&str]| json!(names.iter().map(|n| fx.dir.join(n)).collect::<Vec<_>>());
        fx.tasks(&format!(
            "\n[[tasks]]\nname = \"t\"\nargv = [\"touch\", \"ran\"]\nro_paths = {}\nrw_paths = {}\n",
            paths(&["sdk", "listed", "more"]),
            paths(&["out"])
        ));
        let result = fx.run();
        assert_code(&result, "grant.not_allowed");
        let message = result["error"]["message"].as_str().unwrap();
        assert!(!message.contains("/listed"), "{message}");
        let entry = &message[message.find("[[grants]]").unwrap()..];
        let config = fx.home.join("config.toml");
        let text = fs::read_to_string(&config).unwrap();
        write(&config, &format!("{text}\n{entry}\n"));
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran());
    }

    /// Consent follows the path. SECURITY.md documents this limit.
    #[test]
    fn replaced_root_keeps_its_consent() {
        let fx = Fx::new("grant-replaced");
        fx.tasks(&fx.sdk_task("ro", "true"));
        fx.allow(&fx.ws, "ro", &fx.sdk);
        assert_eq!(fx.run()["ok"], true);
        fs::rename(&fx.ws, fx.dir.join("old")).unwrap();
        fs::create_dir(&fx.ws).unwrap();
        fx.tasks(&fx.sdk_task("ro", "touch ran"));
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran());
    }

    #[test]
    fn untrusted_consent_is_refused() {
        let fx = Fx::new("grant-untrusted");
        fx.tasks(&fx.sdk_task("ro", "touch ran"));
        fx.allow(&fx.ws, "ro", &fx.sdk);
        let config = fx.home.join("config.toml");

        let twin = fx.dir.join("twin.toml");
        fs::hard_link(&config, &twin).unwrap();
        assert_code(&fx.run(), "grant.consent_untrusted");
        fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&twin, &config).unwrap();
        assert_code(&fx.run(), "grant.consent_untrusted");
        fs::remove_file(&config).unwrap();
        fs::rename(&twin, &config).unwrap();
        assert_eq!(fx.run()["ok"], true);
        fs::remove_file(fx.ws.join("ran")).unwrap();

        // The home lies inside the workspace, or below any directory with an
        // `xqua.toml`.
        let inside = fx.ws.join("home");
        let below = fx.dir.join("outer");
        write(&below.join("xqua.toml"), HEAD);
        for home in [inside, below.join("deep/home")] {
            write(
                &home.join("config.toml"),
                &fs::read_to_string(&config).unwrap(),
            );
            let out = xqua(&home, &fx.ws, &["task", "run", "t", "--json"]);
            assert_eq!(out.status.code(), Some(2));
            assert_code(&json_out(&out), "grant.consent_untrusted");
        }
        assert!(!fx.ran());
    }

    #[test]
    fn home_inside_a_registered_workspace_is_refused() {
        let fx = Fx::new("grant-registered");
        fx.tasks(&fx.sdk_task("ro", "touch ran"));
        let outer = fx.dir.join("outer");
        let home = outer.join("home");
        write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
        ok(
            &xqua(
                &home,
                &fx.dir,
                &["workspace", "init", outer.to_str().unwrap(), "--name", "o"],
            ),
            "workspace init",
        );
        // Without the file, only the registration names the directory.
        fs::remove_file(outer.join("xqua.toml")).unwrap();
        let out = xqua(&home, &fx.ws, &["task", "run", "t", "--json"]);
        assert_code(&json_out(&out), "grant.consent_untrusted");
        assert!(!fx.ran());
    }

    #[test]
    fn bad_consent_matters_only_to_requests_of_that_root() {
        let fx = Fx::new("grant-invalid");
        let other = fx.dir.join("other");
        fs::create_dir_all(&other).unwrap();
        fx.tasks("\n[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n");
        // A path that does not exist, for another root and then for this one.
        fx.allow(&other, "ro", &fx.dir.join("gone"));
        fx.tasks(&fx.sdk_task("ro", "true"));
        assert_code(&fx.run(), "grant.not_allowed");
        fx.allow(&fx.ws, "ro", &fx.dir.join("gone"));
        assert_code(&fx.run(), "grant.consent_invalid");
        fx.tasks("\n[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n");
        let out = xqua(&fx.home, &fx.ws, &["task", "run", "t", "--json"]);
        assert_eq!(json_out(&out)["ok"], true);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("grants"), "{stderr}");
    }

    /// An `xqua exec` in the argv of a task takes its flags from the repository.
    #[test]
    fn exec_flags_in_task_argv_need_consent() {
        let fx = Fx::new("grant-argv");
        let xqua_bin = fx.dir.join("bin/xqua");
        write(&xqua_bin, "#!/bin/sh\ntouch ran\n");
        fs::set_permissions(
            &xqua_bin,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let task = |flag: &str, extra: &str| {
            format!(
                "\n[[tasks]]\nname = \"t\"\nsandbox = \"off\"\nargv = [{}, \"exec\", {}, \"--\", \"x\"]\n{extra}\n",
                json!(xqua_bin),
                json!(flag)
            )
        };
        allow(&fx.home, &fx.ws, "sandbox_off = [\"t\"]");
        let flag = format!("--ro-path={}", fx.sdk.display());
        fx.tasks(&task(&flag, "cache = false"));
        assert_code(&fx.run(), "grant.not_allowed");
        let templated =
            "cache = false\nparams = [{ name = \"p\", type = \"string\", default = \"path\" }]";
        fx.tasks(&task(&flag.replace("path=", "{{p}}="), templated));
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran());

        fx.allow(&fx.ws, "ro", &fx.sdk);
        fx.tasks(&task(&flag, "cache = true"));
        assert_code(&fx.run(), "grant.nested_action");
        // The inner command would read another directory than the one checked here.
        let home = "cache = false\nenv = { HOME = \"/elsewhere\" }";
        fx.tasks(&task("--ro-path=~/.cache/xt", home));
        assert_code(&fx.run(), "grant.task_env");
        let variable = "cache = false\nenv = { SDK = \"/elsewhere\" }";
        fx.tasks(&task("--ro-path=$SDK/x", variable));
        assert_code(&fx.run(), "grant.task_env");
        assert!(!fx.ran());

        fx.tasks(&task(&flag, "cache = false"));
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran());
    }
}

/// Tasks that ask to run without a sandbox or with network access.
mod consent {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{
        common::{append_config, canonical, commit_all, git},
        *,
    };

    const HEAD: &str = "[workspace]\nschema = 1\nname = \"c\"\nmembers = []\n";

    struct Fx {
        dir: PathBuf,
        home: PathBuf,
        ws: PathBuf,
    }

    impl Fx {
        fn new(tag: &str) -> Self {
            let dir = xqua_test_support::scratch(tag);
            let home = fresh_home(&dir);
            let ws = dir.join("ws");
            fs::create_dir_all(&ws).unwrap();
            Self { dir, home, ws }
        }

        fn tasks(&self, tasks: &[String]) {
            write(
                &self.ws.join("xqua.toml"),
                &format!("{HEAD}{}", tasks.concat()),
            );
        }

        fn allow(&self, lists: &str) {
            allow(&self.home, &self.ws, lists);
        }

        /// Drop every entry.
        fn forget(&self) {
            write(
                &self.home.join("config.toml"),
                "[daemon]\nenabled = false\n",
            );
        }

        fn run_in(&self, cwd: &Path, args: &[&str]) -> Value {
            let args = [&["task", "run", "--json"], args].concat();
            let out = xqua(&self.home, cwd, &args);
            let result = json_out(&out);
            if result["error"]["code"] == "grant.not_allowed" {
                assert_eq!(out.status.code(), Some(2));
            }
            result
        }

        fn run(&self) -> Value {
            self.run_in(&self.ws, &["t"])
        }

        /// Whether the task `name` ran, once.
        fn ran(&self, name: &str) -> bool {
            fs::remove_file(self.ws.join(format!("ran-{name}"))).is_ok()
        }
    }

    /// A task that leaves the file `ran-<name>`.
    fn task(name: &str, extra: &str) -> String {
        format!(
            "\n[[tasks]]\nname = \"{name}\"\nargv = [\"sh\", \"-c\", \"echo x > ran-{name}\"]\ncache = false\n{extra}\n"
        )
    }

    const OFF: &str = "sandbox = \"off\"";
    const NET: &str = "network = true";

    fn assert_code(result: &Value, code: &str) {
        assert_eq!(result["error"]["code"], code, "{result}");
    }

    #[test]
    fn unapproved_off_and_network_run_nothing() {
        let fx = Fx::new("consent-none");
        fx.tasks(&[
            task("first", ""),
            task("build", &format!("depends_on = [\"first\"]\n{OFF}")),
            task("fetch", &format!("depends_on = [\"build\"]\n{NET}")),
            task("t", &format!("depends_on = [\"fetch\"]\n{OFF}\n{NET}")),
        ]);
        let result = fx.run();
        assert_code(&result, "grant.not_allowed");
        let root = canonical(&fx.ws);
        assert_eq!(
            result["error"]["message"],
            format!(
                "the xqua.toml in {:?} asks to run task \"build\" and task \"t\" without a sandbox, \
                 and task \"fetch\" with network access, which you have not allowed. Without a \
                 sandbox a command can read and change all your files. If you trust this \
                 repository, add the entry below to {}. This also allows whatever these names run \
                 in later versions of this repository.\n\n[[grants]]\nworkspace = {}\n\
                 sandbox_off = [\"build\", \"t\"]\nnetwork = [\"fetch\"]",
                root,
                fx.home.join("config.toml").display(),
                json!(root),
            )
        );
        assert_code(&fx.run_in(&fx.ws, &["t", "--dry-run"]), "grant.not_allowed");
        let names = ["first", "build", "fetch", "t"];
        assert!(!names.iter().any(|name| fx.ran(name)));

        append_config(&fx.home, &printed_entry(&result));
        assert_eq!(fx.run()["ok"], true);
        assert!(names.iter().all(|name| fx.ran(name)));
    }

    #[test]
    fn network_entry_does_not_allow_off() {
        let fx = Fx::new("consent-kinds");
        let off = [task("t", OFF)];
        let network = [task("t", NET)];
        fx.allow("network = [\"t\"]");
        fx.tasks(&off);
        assert_code(&fx.run(), "grant.not_allowed");
        fx.tasks(&[task("t", &format!("{OFF}\n{NET}"))]);
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran("t"));
        fx.tasks(&network);
        assert_eq!(fx.run()["ok"], true);

        // Nothing limits the network without a sandbox.
        fx.forget();
        assert_code(&fx.run(), "grant.not_allowed");
        fx.allow("sandbox_off = [\"t\"]");
        for tasks in [&network, &off] {
            fx.tasks(tasks);
            assert_eq!(fx.run()["ok"], true);
        }
    }

    #[test]
    fn new_dependency_needs_its_own_approval() {
        let fx = Fx::new("consent-dependency");
        fx.allow("sandbox_off = [\"t\"]");
        fx.tasks(&[task("t", OFF)]);
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran("t"));
        fx.tasks(&[
            task("new", OFF),
            task("t", &format!("depends_on = [\"new\"]\n{OFF}")),
        ]);
        let result = fx.run();
        assert_code(&result, "grant.not_allowed");
        let entry = printed_entry(&result);
        assert!(entry.ends_with("sandbox_off = [\"new\"]"), "{entry}");
        assert!(!fx.ran("new") && !fx.ran("t"));
    }

    #[test]
    fn stored_result_does_not_replay_without_approval() {
        let fx = Fx::new("consent-replay");
        fx.allow("sandbox_off = [\"t\"]");
        fx.tasks(&[format!(
            "\n[[tasks]]\nname = \"t\"\nargv = [\"sh\", \"-c\", \"echo x > ran-t\"]\n\
             outputs = [\"ran-t\"]\ncache = true\nread_patch = \"off\"\n{OFF}\n"
        )]);
        for replayed in [false, true] {
            let result = fx.run();
            let entry = &result["data"]["waves"][0]["tasks"][0];
            assert_eq!(entry["replayed"], replayed, "{result}");
        }
        assert!(fx.ran("t"));
        fx.forget();
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran("t"), "the stored output was restored");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn task_that_edits_xqua_toml_gains_no_sandbox_off() {
        let fx = Fx::new("consent-edit");
        let next = format!("{HEAD}{}", task("t", OFF));
        let config = fx.home.join("config.toml");
        fx.tasks(&[format!(
            "\n[[tasks]]\nname = \"t\"\ncache = false\nsandbox = \"require\"\nargv = [\"sh\", \"-c\", \"printf %s \\\"$1\\\" > xqua.toml; echo x >> \\\"$2\\\"; true\", \"--\", {}, {}]\n",
            json!(next),
            json!(config)
        )]);
        let before = fs::read(&config).unwrap();
        assert_eq!(fx.run()["ok"], true);
        assert_eq!(fs::read_to_string(fx.ws.join("xqua.toml")).unwrap(), next);
        assert_eq!(fs::read(&config).unwrap(), before, "the consent changed");
        assert_code(&fx.run(), "grant.not_allowed");
        assert!(!fx.ran("t"));
    }

    #[test]
    fn approval_is_per_root() {
        let fx = Fx::new("consent-roots");
        let tasks = [task("t", OFF)];
        fx.tasks(&tasks);
        git(&fx.ws, &["init", "-q", "-b", "main"]);
        commit_all(&fx.ws, "init");
        fx.allow("sandbox_off = [\"t\"]");
        let nested = fx.ws.join("nested");
        write(
            &nested.join("xqua.toml"),
            &format!("{HEAD}{}", tasks.concat()),
        );
        let other = fx.dir.join("other");
        git(
            &fx.ws,
            &["worktree", "add", "-q", other.to_str().unwrap(), "-b", "b"],
        );
        for root in [&nested, &other] {
            assert_code(&fx.run_in(root, &["t"]), "grant.not_allowed");
            assert!(!root.join("ran-t").exists());
        }
        assert_eq!(fx.run()["ok"], true);
        allow(&fx.home, &other, "sandbox_off = [\"t\"]");
        assert_eq!(fx.run_in(&other, &["t"])["ok"], true);
    }

    /// Git refuses a repository of another user, as in a container that runs as root.
    fn foreign_repo(fx: &Fx, home: &Path, cwd: &Path) -> Value {
        let mut command = command(home, cwd);
        command
            .args(["task", "run", "--json", "t"])
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1");
        let _ = fx.ran("t");
        json_out(&command.output().unwrap())
    }

    #[test]
    fn approved_task_runs_where_git_refuses_the_repository() {
        let fx = Fx::new("consent-foreign");
        fx.tasks(&[task("t", OFF)]);
        git(&fx.ws, &["init", "-q", "-b", "main"]);
        assert_code(&foreign_repo(&fx, &fx.home, &fx.ws), "grant.not_allowed");
        fx.allow("sandbox_off = [\"t\"]");
        let result = foreign_repo(&fx, &fx.home, &fx.ws);
        assert_eq!(result["ok"], true, "{result}");
        assert!(fx.ran("t"));
    }

    #[cfg(unix)]
    #[test]
    fn approved_task_runs_without_git_installed() {
        let fx = Fx::new("consent-no-git");
        fx.tasks(&[task("t", OFF)]);
        git(&fx.ws, &["init", "-q", "-b", "main"]);
        fx.allow("sandbox_off = [\"t\"]");
        let bin = fx.dir.join("bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink("/bin/sh", bin.join("sh")).unwrap();
        let mut command = command(&fx.home, &fx.ws);
        command
            .args(["task", "run", "--json", "t"])
            .env("PATH", &bin);
        let result = json_out(&command.output().unwrap());
        assert_eq!(result["ok"], true, "{result}");
        assert!(fx.ran("t"));
    }

    /// The home lies beside the workspace, in the repository that holds both.
    #[test]
    fn home_inside_the_repository_cannot_approve() {
        let fx = Fx::new("consent-repo-home");
        let ws = fx.ws.join("sub");
        let home = fresh_home(&fx.ws);
        write(&ws.join("xqua.toml"), &format!("{HEAD}{}", task("t", OFF)));
        git(&fx.ws, &["init", "-q", "-b", "main"]);
        allow(&home, &ws, "sandbox_off = [\"t\"]");
        let owned = json_out(&xqua(&home, &ws, &["task", "run", "--json", "t"]));
        assert_code(&owned, "grant.consent_untrusted");
        let foreign = foreign_repo(&fx, &home, &ws);
        assert_code(&foreign, "grant.consent_untrusted");
        assert!(!ws.join("ran-t").exists());
    }

    /// TOML is UTF-8, so no entry could name this directory.
    #[cfg(target_os = "linux")]
    #[test]
    fn workspace_path_that_is_not_utf8_gets_no_entry() {
        use std::os::unix::ffi::OsStrExt;

        let fx = Fx::new("consent-bytes");
        let ws = fx.dir.join(std::ffi::OsStr::from_bytes(b"w\xff"));
        write(&ws.join("xqua.toml"), &format!("{HEAD}{}", task("t", OFF)));
        let result = fx.run_in(&ws, &["t"]);
        assert_code(&result, "grant.not_allowed");
        let message = result["error"]["message"].as_str().unwrap();
        assert!(message.contains("not UTF-8"), "{message}");
        assert!(!message.contains("[[grants]]"), "{message}");
        assert!(!ws.join("ran-t").exists());
    }

    /// Guards against asking too much: a task that needs nothing reads no consent.
    #[test]
    fn plain_task_ignores_bad_consent() {
        let fx = Fx::new("consent-bad");
        fx.allow("sandbox_off = [\"*\"]");
        fx.tasks(&[task("t", "")]);
        assert_eq!(fx.run()["ok"], true);
        assert!(fx.ran("t"));
        fx.tasks(&[task("t", OFF)]);
        assert_code(&fx.run(), "grant.consent_invalid");
        assert!(!fx.ran("t"));
    }

    #[test]
    fn task_ls_tags_what_needs_consent() {
        let fx = Fx::new("consent-ls");
        fx.tasks(&[
            task("plain", "sandbox = \"require\""),
            task("off", OFF),
            task("net", NET),
        ]);
        let out = xqua(&fx.home, &fx.ws, &["task", "ls"]);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let tags: Vec<&str> = text
            .lines()
            .map(|line| line.split_once("cache=false").expect("cache").1)
            .collect();
        assert_eq!(tags, ["", "\tsandbox=off", "\tnetwork=true"], "{text}");
    }
}

#[cfg(unix)]
#[test]
fn task_exports_unkeyed_budget_env_vars_and_respects_overrides() {
    let dir = xqua_test_support::scratch("task-budget-env");
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    write(
        &ws.join("xqua.toml"),
        r#"[workspace]
schema = 1
name = "budget-demo"
members = []

[[tasks]]
name = "show_ephemeral"
argv = ["sh", "-c", "printf '%s|%s|%s\n' \"$XQUA_EFFECTIVE_JOBS\" \"$XQUA_CPU_BUDGET\" \"$XQUA_MEMORY_BUDGET_BYTES\" > eph.txt"]
cache = false

[[tasks]]
name = "show_override"
argv = ["sh", "-c", "printf '%s\n' \"$XQUA_EFFECTIVE_JOBS\" > ov.txt"]
env = { XQUA_EFFECTIVE_JOBS = "99" }
cache = false

[[tasks]]
name = "show_cached"
argv = ["sh", "-c", "printf '%s\n' \"$XQUA_EFFECTIVE_JOBS\" > cached.txt"]
inputs = ["xqua.toml"]
outputs = ["cached.txt"]
cache = true
"#,
    );
    std::thread::sleep(std::time::Duration::from_millis(1200));

    let out = command(&home, &ws)
        .env("XQUA_JOBS", "2")
        .args(["task", "run", "--json", "show_ephemeral"])
        .output()
        .expect("run show_ephemeral");
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = fs::read_to_string(ws.join("eph.txt")).expect("read eph.txt");
    let parts: Vec<&str> = stdout.trim().split('|').collect();
    assert_eq!(parts.len(), 3, "unexpected budget output: {stdout}");
    let eff: u32 = parts[0].parse().expect("effective jobs u32");
    let cpu: u32 = parts[1].parse().expect("cpu budget u32");
    let mem: u64 = parts[2].parse().expect("mem budget u64");
    assert!((1..=2).contains(&eff), "XQUA_EFFECTIVE_JOBS={eff}");
    assert!((1..=2).contains(&cpu), "XQUA_CPU_BUDGET={cpu}");
    assert!(mem > 0, "XQUA_MEMORY_BUDGET_BYTES={mem}");

    let ov = command(&home, &ws)
        .env("XQUA_JOBS", "2")
        .args(["task", "run", "--json", "show_override"])
        .output()
        .expect("run show_override");
    assert!(
        ov.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ov.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws.join("ov.txt"))
            .expect("read ov.txt")
            .trim(),
        "99"
    );

    let c1 = command(&home, &ws)
        .env("XQUA_JOBS", "1")
        .args(["task", "run", "--json", "show_cached"])
        .output()
        .expect("run show_cached 1");
    assert!(
        c1.status.success(),
        "{:?}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let c1_j = json_out(&c1);
    assert_eq!(
        c1_j["data"]["waves"][0]["tasks"][0]["replayed"], false,
        "{c1_j}"
    );
    assert_eq!(
        fs::read_to_string(ws.join("cached.txt"))
            .expect("read cached.txt")
            .trim(),
        "1"
    );

    let c2 = command(&home, &ws)
        .env("XQUA_JOBS", "4")
        .args(["task", "run", "--json", "show_cached"])
        .output()
        .expect("run show_cached 2");
    assert!(
        c2.status.success(),
        "{:?}",
        String::from_utf8_lossy(&c2.stderr)
    );
    let c2_j = json_out(&c2);
    assert_eq!(
        c2_j["data"]["waves"][0]["tasks"][0]["replayed"], true,
        "budget env vars must stay unkeyed so cache replays across XQUA_JOBS: {c2_j}"
    );
}
