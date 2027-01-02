//! End-to-end CLI behavior: envelope, exit codes, store round trip, doctor,
//! release, GC, and events on every mutation.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
};

use serde_json::Value;

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn home(tag: &str) -> PathBuf {
    scratch(tag).join(".xqua")
}

fn prepare_home(home: &Path, grace_secs: u64) {
    fs::create_dir_all(home).expect("home dir");
    fs::write(
        home.join("config.toml"),
        format!("[gc]\nbudget_bytes = 10737418240\ngrace_secs = {grace_secs}\n"),
    )
    .expect("config");
}

fn run(home: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_xqua"))
        .env("XQUA_HOME", home)
        .env_remove("XQUA_IN_SUITE")
        .args(args)
        .output()
        .expect("run xqua")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {} / stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn test_cli_json_envelope() {
    let home = home("envelope");
    let output = run(&home, &["doctor", "--json"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = json(&output);
    assert_eq!(value["v"], 1);
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], "doctor");
    assert!(value["data"].is_object());

    let refused = std::env::temp_dir().join(format!("xqua-refused-{}", std::process::id()));
    let output = run(&refused, &["home", "path", "--json"]);
    assert_eq!(output.status.code(), Some(3));
    let value = json(&output);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "home.in_tmp");
    assert!(!refused.exists(), "a refused home must not be created");
}

#[test]
fn test_cli_exit_codes() {
    let home = home("exit-codes");
    assert_eq!(run(&home, &["home", "path"]).status.code(), Some(0));

    let bogus = "0".repeat(64);
    let missing = run(&home, &["store", "get", &bogus]);
    assert_eq!(missing.status.code(), Some(2));

    let usage = run(&home, &["--definitely-not-a-flag"]);
    assert_eq!(usage.status.code(), Some(1));

    let refused = std::env::temp_dir().join(format!("xqua-exit-{}", std::process::id()));
    assert_eq!(run(&refused, &["home", "path"]).status.code(), Some(3));
}

#[test]
fn test_cli_store_round_trip() {
    let dir = scratch("round-trip");
    let home = dir.join(".xqua");
    let input = dir.join("input.bin");
    let output_path = dir.join("output.bin");
    let payload = b"the quick brown fox jumps over the lazy dog".repeat(100);
    fs::write(&input, &payload).expect("input");

    let added = run(&home, &["store", "add", input.to_str().unwrap(), "--json"]);
    assert_eq!(
        added.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let added = json(&added);
    assert_eq!(added["data"]["retained"], true);
    let hash = added["data"]["hash"].as_str().expect("hash").to_string();

    let got = run(
        &home,
        &[
            "store",
            "get",
            &hash,
            "--out",
            output_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        got.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(fs::read(&output_path).expect("output"), payload);

    let verified = run(&home, &["store", "verify", "--all", "--json"]);
    assert_eq!(verified.status.code(), Some(0));
    assert_eq!(json(&verified)["data"]["ok"], true);

    let listed = run(&home, &["store", "ls", "--json"]);
    let listed = json(&listed);
    let hashes: Vec<&str> = listed["data"]["blobs"]
        .as_array()
        .expect("blobs")
        .iter()
        .filter_map(|blob| blob["hash"].as_str())
        .collect();
    assert!(hashes.contains(&hash.as_str()));

    let released = run(&home, &["store", "release", &hash, "--json"]);
    assert_eq!(
        released.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&released.stderr)
    );
    assert_eq!(json(&released)["data"]["released"], true);
}

#[test]
fn test_cli_store_gc() {
    let dir = scratch("gc");
    let home = dir.join(".xqua");
    prepare_home(&home, 0);
    let input = dir.join("payload.txt");
    fs::write(&input, b"collect me").expect("input");

    let added = run(
        &home,
        &[
            "store",
            "add",
            input.to_str().unwrap(),
            "--no-retain",
            "--json",
        ],
    );
    assert_eq!(
        added.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let hash = json(&added)["data"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    let dry = run(&home, &["store", "gc", "--dry-run", "--json"]);
    assert_eq!(dry.status.code(), Some(0));
    let dry = json(&dry);
    let candidates = dry["data"]["candidates"].as_array().expect("candidates");
    assert!(
        candidates
            .iter()
            .any(|value| value.as_str() == Some(format!("blob:{hash}").as_str())),
        "dry run must name the unretained blob: {dry}"
    );
    assert_eq!(dry["data"]["removed"].as_array().expect("removed").len(), 0);

    let swept = run(&home, &["store", "gc", "--json"]);
    assert_eq!(swept.status.code(), Some(0));
    let swept = json(&swept);
    assert!(
        swept["data"]["removed"]
            .as_array()
            .expect("removed")
            .iter()
            .any(|value| value.as_str() == Some(format!("blob:{hash}").as_str())),
        "gc must remove the unretained blob: {swept}"
    );

    let missing = run(&home, &["store", "get", &hash]);
    assert_eq!(missing.status.code(), Some(2));
}

#[test]
fn test_cli_retained_root_blocks_gc() {
    let dir = scratch("retained-gc");
    let home = dir.join(".xqua");
    prepare_home(&home, 0);
    let input = dir.join("payload.txt");
    fs::write(&input, b"keep me").expect("input");
    let added = run(&home, &["store", "add", input.to_str().unwrap(), "--json"]);
    assert_eq!(added.status.code(), Some(0));
    let hash = json(&added)["data"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    let swept = run(&home, &["store", "gc", "--json"]);
    assert_eq!(swept.status.code(), Some(0));
    assert!(
        !json(&swept)["data"]["removed"]
            .as_array()
            .expect("removed")
            .iter()
            .any(|value| value.as_str() == Some(format!("blob:{hash}").as_str())),
        "a retained key must survive gc"
    );
    assert_eq!(run(&home, &["store", "get", &hash]).status.code(), Some(0));

    assert_eq!(
        run(&home, &["store", "release", &hash]).status.code(),
        Some(0)
    );
    let swept = run(&home, &["store", "gc", "--json"]);
    assert!(
        json(&swept)["data"]["removed"]
            .as_array()
            .expect("removed")
            .iter()
            .any(|value| value.as_str() == Some(format!("blob:{hash}").as_str())),
        "release then gc must sweep"
    );
}

/// `doctor` shows the effective gc limit and where it came from.
#[test]
fn test_cli_doctor_reports_gc_budget_source() {
    let home = home("doctor-gc-budget");
    std::fs::create_dir_all(&home).expect("create home");
    for (bytes, limit, source) in [
        (10_737_418_240_u64, None, "old generated default"),
        (10_000_000_000, Some("10000000000 bytes"), "config.toml"),
    ] {
        let text = format!("[gc]\nbudget_bytes = {bytes}\n");
        std::fs::write(home.join("config.toml"), text).expect("write config");
        let value = json(&run(&home, &["doctor", "--json"]));
        let checks = value["data"]["checks"].as_array().expect("checks");
        let detail = checks
            .iter()
            .find(|check| check["name"] == "gc_budget")
            .and_then(|check| check["detail"].as_str())
            .expect("gc_budget check");
        assert!(detail.contains(source), "{detail}");
        match limit {
            Some(limit) => assert!(detail.starts_with(limit), "{detail}"),
            None => assert!(!detail.starts_with("10737418240 "), "{detail}"),
        }
    }
}

/// `doctor` shows how many jobs run at once and where the number came from.
#[test]
fn test_cli_doctor_reports_jobs_and_their_source() {
    let home = home("doctor-jobs");
    std::fs::create_dir_all(&home).expect("create home");
    let pair = "mem_bytes = 8589934592\nmem_per_job = 2147483648\n";
    let by_memory = xqua_home::default_job_memory(xqua_os::usable_memory()) >> 31;
    let ignored = "generated by an earlier version, ignored";
    for (keys, jobs, source) in [
        (
            "cpu = 64\n",
            by_memory.min(64),
            "(default, one job per 2 GiB",
        ),
        (&format!("cpu = 64\n{pair}"), by_memory.min(64), ignored),
        (&format!("cpu = 3\n{pair}"), 3, "cpu = 3)"),
        (
            "cpu = 64\nmem_bytes = 6442450944\n",
            3,
            "(config.toml; cpu = 64)",
        ),
    ] {
        std::fs::write(home.join("config.toml"), format!("[jobs]\n{keys}")).expect("config");
        let value = json(&run(&home, &["doctor", "--json"]));
        let checks = value["data"]["checks"].as_array().expect("checks");
        let detail = checks
            .iter()
            .find(|check| check["name"] == "jobs")
            .and_then(|check| check["detail"].as_str())
            .expect("jobs check");
        assert!(detail.starts_with(&format!("{jobs} at once")), "{detail}");
        assert!(detail.contains(source), "{detail}");
    }
}

#[test]
fn test_cli_doctor_reports_the_test_sandbox() {
    let home = home("doctor-test-sandbox");
    std::fs::create_dir_all(&home).expect("create home");
    let generated = "sandbox = \"trace\"\nnetwork = false\ncache = \"off\"\n\
         env_isolation = \"strict\"\nenv_allowlist = []\nstrict_ro_workspace = false\n\
         filter_prune = true\nflake_detect = \"off\"\nquarantine_threshold = 3\n\
         quarantine_ttl_secs = 1\nquarantine_mode = \"strict\"\n";
    let off = "tests run without a sandbox; turn it on with xqua test --sandbox auto";
    let on = "tests get a private terminal";
    for (table, want, more) in [
        ("", "auto (default), network open (default)", on),
        (generated, "auto (default), network open (default)", on),
        (
            "network = false\n",
            "auto (default), network denied (config.toml)",
            on,
        ),
        ("sandbox = \"trace\"\n", "trace (config.toml), ", off),
        (
            "sandbox = \"auto\"\n",
            "auto (config.toml), network open (default)",
            on,
        ),
        (
            "sandbox = \"auto\"\nnetwork = false\n",
            "auto (config.toml), network denied (config.toml)",
            on,
        ),
    ] {
        std::fs::write(home.join("config.toml"), format!("[test]\n{table}")).expect("config");
        let value = json(&run(&home, &["doctor", "--json"]));
        let checks = value["data"]["checks"].as_array().expect("checks");
        let check = checks
            .iter()
            .find(|check| check["name"] == "test_sandbox")
            .expect("test_sandbox check");
        let detail = check["detail"].as_str().expect("detail");
        assert!(detail.starts_with(want), "{table}: {detail}");
        assert!(detail.contains(more), "{table}: {detail}");
    }
}

#[test]
fn test_cli_doctor_honesty() {
    let home = home("doctor");
    let output = run(&home, &["doctor", "--json"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = json(&output);
    let checks = value["data"]["checks"].as_array().expect("checks");
    let names: Vec<&str> = checks
        .iter()
        .filter_map(|check| check["name"].as_str())
        .collect();
    for required in [
        "home",
        "permissions",
        "version",
        "fs_kind",
        "sharing",
        "dir_link",
        "case",
        "dir_fsync",
        "lock",
        "git",
        "cas",
    ] {
        assert!(
            names.contains(&required),
            "doctor missing {required}: {names:?}"
        );
    }
    let fs_kind = checks
        .iter()
        .find(|check| check["name"] == "fs_kind")
        .expect("fs_kind");
    assert_eq!(fs_kind["detail"], "Local");
    assert_eq!(value["data"]["ok"], true, "{value}");
}

#[test]
fn test_cli_doctor_verify_cas_opt_in() {
    let dir = scratch("doctor-verify-cas");
    let home = dir.join(".xqua");
    prepare_home(&home, 0);
    let input = dir.join("payload.txt");
    fs::write(&input, b"verify-cas-payload").expect("input");
    let added = run(&home, &["store", "add", input.to_str().unwrap(), "--json"]);
    assert_eq!(added.status.code(), Some(0));
    let hash = json(&added)["data"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();

    let blob_path = home
        .join("cas/blobs")
        .join(&hash[0..2])
        .join(&hash[2..4])
        .join(&hash);
    assert!(blob_path.exists(), "missing blob {}", blob_path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&blob_path).expect("meta").permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&blob_path, perms).expect("chmod");
    }
    fs::write(&blob_path, b"corrupted").expect("corrupt blob");

    // Default doctor stays fast and skips CAS rehashing.
    let fast = json(&run(&home, &["doctor", "--json"]));
    assert_eq!(fast["data"]["ok"], true, "{fast}");
    let fast_cas = fast["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["name"] == "cas")
        .expect("cas");
    assert_eq!(fast_cas["ok"], true, "{fast_cas}");
    assert!(
        fast_cas["detail"]
            .as_str()
            .unwrap_or("")
            .contains("--verify-cas"),
        "{fast_cas}"
    );

    // Explicit --verify-cas catches the corrupt blob.
    let deep = json(&run(&home, &["doctor", "--verify-cas", "--json"]));
    assert_eq!(deep["data"]["ok"], false, "{deep}");
    let deep_cas = deep["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["name"] == "cas")
        .expect("cas");
    assert_eq!(deep_cas["ok"], false, "{deep_cas}");
    assert!(
        deep_cas["detail"]
            .as_str()
            .unwrap_or("")
            .contains("corrupt=1"),
        "{deep_cas}"
    );

    // Alias --deep works identically.
    let input2 = dir.join("payload2.txt");
    fs::write(&input2, b"verify-cas-payload-2").expect("input2");
    let added2 = run(&home, &["store", "add", input2.to_str().unwrap(), "--json"]);
    let hash2 = json(&added2)["data"]["hash"]
        .as_str()
        .expect("hash2")
        .to_string();
    let blob_path2 = home
        .join("cas/blobs")
        .join(&hash2[0..2])
        .join(&hash2[2..4])
        .join(&hash2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&blob_path2).expect("meta2").permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&blob_path2, perms).expect("chmod2");
    }
    fs::write(&blob_path2, b"corrupted-2").expect("corrupt blob 2");
    let alias = json(&run(&home, &["doctor", "--deep", "--json"]));
    assert_eq!(alias["data"]["ok"], false, "{alias}");
}

#[test]
fn test_cli_events_every_mutation() {
    let dir = scratch("events");
    let home = dir.join(".xqua");
    prepare_home(&home, 0);
    let input = dir.join("payload.txt");
    fs::write(&input, b"event me").expect("input");
    let added = run(&home, &["store", "add", input.to_str().unwrap(), "--json"]);
    let hash = json(&added)["data"]["hash"]
        .as_str()
        .expect("hash")
        .to_string();
    assert_eq!(
        run(&home, &["store", "release", &hash]).status.code(),
        Some(0)
    );
    assert_eq!(run(&home, &["store", "gc"]).status.code(), Some(0));

    let events = run(&home, &["events", "--json"]);
    assert_eq!(events.status.code(), Some(0));
    let kinds: Vec<String> = json(&events)["data"]["events"]
        .as_array()
        .expect("events array")
        .iter()
        .filter_map(|value| value["kind"].as_str().map(str::to_string))
        .collect();
    for op in ["store.add", "store.release", "store.gc"] {
        assert!(
            kinds.iter().any(|kind| kind == &format!("{op}.requested")),
            "{op}.requested missing from {kinds:?}"
        );
        assert!(
            kinds.iter().any(|kind| kind == &format!("{op}.completed")),
            "{op}.completed missing from {kinds:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_cli_unreadable_notice_warns() {
    // One unreadable notice file warns exactly as an unreadable
    // notices dir does, never fails the command, and stays.
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("notice-warn");
    let home = dir.join(".xqua");
    prepare_home(&home, 0);
    let input = dir.join("payload.txt");
    fs::write(&input, b"notice me").expect("input");
    assert_eq!(run(&home, &["doctor"]).status.code(), Some(0));
    let notices = home.join("cas/notices");
    fs::create_dir_all(&notices).expect("notices dir");
    let notice = notices.join("pack-cut-p0-84.json");
    fs::write(
        &notice,
        br#"{"dropped_bytes":1,"kind":"cas.pack_cut","offset":84,"pack":"p0"}"#,
    )
    .expect("notice");
    for (target, mode) in [(&notice, 0o000), (&notices, 0o000)] {
        fs::set_permissions(target, fs::Permissions::from_mode(mode)).expect("chmod");
        if fs::read(&notice).is_ok() {
            eprintln!("skipping: running with permission override (root)");
            fs::set_permissions(target, fs::Permissions::from_mode(0o700)).expect("chmod");
            return;
        }
        let added = run(&home, &["store", "add", input.to_str().unwrap()]);
        fs::set_permissions(target, fs::Permissions::from_mode(0o700)).expect("chmod");
        let stderr = String::from_utf8_lossy(&added.stderr);
        assert_eq!(added.status.code(), Some(0), "{stderr}");
        assert!(
            stderr.contains("warning[events.notice_drain]"),
            "no drain warning for {}: {stderr}",
            target.display()
        );
        assert!(notice.exists(), "the notice stays");
    }
    fs::set_permissions(&notice, fs::Permissions::from_mode(0o600)).expect("chmod");
    let added = run(&home, &["store", "add", input.to_str().unwrap()]);
    assert_eq!(added.status.code(), Some(0));
    assert!(!notice.exists(), "a readable notice is drained");
}

#[test]
fn test_cli_lock_timeout() {
    use xqua_os::{Clock, LockMode, RealClock, lock};

    let home = home("lock-timeout");
    fs::create_dir_all(&home).expect("home dir");
    let clock = RealClock;
    let held = lock(
        &home.join(".migrate.lock"),
        LockMode::Exclusive,
        Some(clock.mono_ns().saturating_add(60_000_000_000)),
        &clock,
    )
    .expect("hold migration lock");

    let blocked = run(&home, &["--lock-timeout", "1", "store", "ls", "--json"]);
    assert_eq!(
        blocked.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    let blocked = json(&blocked);
    assert_eq!(blocked["ok"], false);
    assert_eq!(blocked["error"]["code"], "lock.timeout");

    drop(held);
    let free = run(&home, &["--lock-timeout", "1", "store", "ls", "--json"]);
    assert_eq!(
        free.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&free.stderr)
    );
}

#[test]
fn test_cli_ci_help_and_arg_validation() {
    let home = home("ci-help");
    let help = run(&home, &["ci", "--help"]);
    assert_eq!(
        help.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let stdout = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "--no-lock",
        "--no-fmt",
        "--no-clippy",
        "--no-test",
        "--no-laws",
        "--laws",
        "--locked",
        "--workspace",
        "--affected",
        "--base",
        "--toolchain",
        "--read-patch",
        "--sandbox",
        "--json",
    ] {
        assert!(stdout.contains(flag), "ci --help missing {flag}: {stdout}");
    }

    let conflict = run(&home, &["ci", "--laws", "--no-laws"]);
    assert_eq!(conflict.status.code(), Some(1));

    let bad_sandbox = run(
        &home,
        &[
            "ci",
            "--no-lock",
            "--no-fmt",
            "--no-clippy",
            "--no-test",
            "--no-laws",
            "--sandbox",
            "bogus",
            "--json",
        ],
    );
    assert_eq!(bad_sandbox.status.code(), Some(1));
    let bad_sandbox_json = json(&bad_sandbox);
    assert_eq!(bad_sandbox_json["ok"], false);
    assert_eq!(bad_sandbox_json["error"]["code"], "ci.bad_sandbox");

    let bad_rp = run(
        &home,
        &[
            "ci",
            "--no-lock",
            "--no-fmt",
            "--no-clippy",
            "--no-test",
            "--no-laws",
            "--read-patch",
            "bogus",
            "--json",
        ],
    );
    assert_eq!(bad_rp.status.code(), Some(1));
    let bad_rp_json = json(&bad_rp);
    assert_eq!(bad_rp_json["ok"], false);
    assert_eq!(bad_rp_json["error"]["code"], "ci.bad_read_patch");
}

#[test]
fn test_cli_ci_json_envelope_and_skip_laws() {
    let dir = scratch("ci-smoke");
    let home = dir.join(".xqua-home");
    let work = dir.join("empty-ws");
    fs::create_dir_all(&work).expect("work dir");

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_xqua"))
        .current_dir(&work)
        .env("XQUA_HOME", &home)
        .env_remove("XQUA_IN_SUITE")
        .args([
            "ci",
            "--no-lock",
            "--no-fmt",
            "--no-clippy",
            "--no-test",
            "--json",
        ])
        .output()
        .expect("run xqua ci");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value = json(&out);
    assert_eq!(value["v"], 1);
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], "ci");
    assert_eq!(value["data"]["passed"], 0);
    assert_eq!(value["data"]["failed"], 0);
    assert_eq!(value["data"]["skipped"], 5);
    assert!(value["data"]["total_ms"].is_u64());
    let steps = value["data"]["steps"].as_array().expect("steps array");
    assert_eq!(steps.len(), 5);
    let names: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["name"].as_str())
        .collect();
    assert_eq!(names, vec!["lock", "fmt", "clippy", "test", "laws"]);
    for step in steps {
        assert_eq!(step["status"], "skipped");
        assert_eq!(step["ok"], true);
        assert_eq!(step["exit"], 0);
        assert_eq!(step["duration_ms"], 0);
    }

    // Running lock step in an empty directory reports failure in the unified envelope.
    let fail = std::process::Command::new(env!("CARGO_BIN_EXE_xqua"))
        .current_dir(&work)
        .env("XQUA_HOME", &home)
        .env_remove("XQUA_IN_SUITE")
        .args([
            "ci",
            "--no-fmt",
            "--no-clippy",
            "--no-test",
            "--no-laws",
            "--json",
        ])
        .output()
        .expect("run xqua ci fail");
    assert_ne!(fail.status.code(), Some(0));
    let fail_json = json(&fail);
    assert_eq!(fail_json["v"], 1);
    assert_eq!(fail_json["ok"], false);
    assert_eq!(fail_json["command"], "ci");
    assert_eq!(fail_json["data"]["passed"], 0);
    assert_eq!(fail_json["data"]["failed"], 1);
    let fail_steps = fail_json["data"]["steps"].as_array().expect("steps");
    assert_eq!(fail_steps[0]["name"], "lock");
    assert_eq!(fail_steps[0]["status"], "failed");
    assert_eq!(fail_steps[0]["ok"], false);
    assert_ne!(fail_steps[0]["exit"], 0);
}
