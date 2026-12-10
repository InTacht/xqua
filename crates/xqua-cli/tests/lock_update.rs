//! Offline deterministic integration tests for `xqua lock --update`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn init_home(dir: &Path) -> PathBuf {
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    home
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("CARGO")
        .env_remove("CARGO_HOME")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTFLAGS");
    cmd
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn events(home: &Path) -> Vec<Value> {
    if !home.exists() {
        return Vec::new();
    }
    let output = command(home, home)
        .args(["events", "--json"])
        .output()
        .expect("xqua events");
    assert!(
        output.status.success(),
        "xqua events failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    json_stdout(&output)["data"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn event_kinds(home: &Path) -> Vec<String> {
    events(home)
        .iter()
        .filter_map(|ev| ev.get("kind").and_then(Value::as_str).map(str::to_string))
        .collect()
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    write_file(path, body);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[cfg(unix)]
fn fake_rustc_script() -> String {
    format!(
        "#!/bin/sh\n\
         echo 'rustc 1.97.1 (000000000 2026-01-01)'\n\
         echo 'binary: rustc'\n\
         echo 'commit-hash: 000000000'\n\
         echo 'commit-date: 2026-01-01'\n\
         echo 'host: {}'\n\
         echo 'release: 1.97.1'\n",
        xqua_eco_rust::HOST_TRIPLE
    )
}

fn discover_real_sysroot() -> Option<PathBuf> {
    if let Ok(output) = Command::new("rustup").args(["which", "rustc"]).output()
        && output.status.success()
    {
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !raw.is_empty()
            && let Some(root) = Path::new(&raw).parent().and_then(Path::parent)
            && root.join("bin/cargo").is_file()
        {
            return Some(root.to_path_buf());
        }
    }
    if let Ok(output) = Command::new("rustup").args(["toolchain", "list"]).output()
        && output.status.success()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some(name) = line.split_whitespace().next() else {
                continue;
            };
            let Ok(which) = Command::new("rustup")
                .args(["which", "--toolchain", name, "rustc"])
                .output()
            else {
                continue;
            };
            if which.status.success() {
                let raw = String::from_utf8_lossy(&which.stdout).trim().to_string();
                if let Some(root) = Path::new(&raw).parent().and_then(Path::parent)
                    && root.join("bin/cargo").is_file()
                {
                    return Some(root.to_path_buf());
                }
            }
        }
    }
    None
}

fn write_path_toolchain(ws: &Path, sysroot: &Path) {
    write_file(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", sysroot.to_string_lossy()),
    );
}

#[test]
fn test_lock_update_usage_errors_emit_zero_events() {
    let dir = unique("lock-update-usage");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"usage\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");

    let cases: &[(&[&str], &str)] = &[
        (
            &["lock", "--update", "--precise", "1.0.0", "--json"],
            "lock.bad_precise",
        ),
        (
            &[
                "lock",
                "--update",
                "-p",
                "a",
                "-p",
                "b",
                "--precise",
                "1.0.0",
                "--json",
            ],
            "lock.bad_precise",
        ),
        (
            &["lock", "--check", "--update", "--json"],
            "lock.conflicting_flags",
        ),
        (&["lock", "--offline", "--json"], "lock.update_required"),
        (&["lock", "-p", "a", "--json"], "lock.update_required"),
        (
            &["lock", "--sandbox", "off", "--json"],
            "lock.update_required",
        ),
        (
            &["lock", "--update", "--sandbox", "bogus", "--json"],
            "lock.bad_sandbox",
        ),
        (
            &["lock", "--update", "-p", "-bad", "--json"],
            "lock.bad_arg",
        ),
        (&["lock", "--update", "-p", "", "--json"], "lock.bad_arg"),
        (
            &[
                "lock",
                "--update",
                "-p",
                "ok",
                "--precise",
                "-1.0.0",
                "--json",
            ],
            "lock.bad_arg",
        ),
        (
            &["lock", "--update", "-p", "ok", "--precise", "", "--json"],
            "lock.bad_arg",
        ),
    ];

    for (args, expected_code) in cases {
        let out = command(&home, &ws).args(*args).output().expect("run xqua");
        assert_eq!(
            out.status.code(),
            Some(1),
            "args={args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let body = json_stdout(&out);
        assert_eq!(body["v"], 1, "args={args:?}");
        assert_eq!(body["ok"], false, "args={args:?}");
        assert_eq!(body["command"], "lock", "args={args:?}");
        assert_eq!(body["error"]["code"], *expected_code, "args={args:?}");
    }

    assert!(
        events(&home).is_empty(),
        "usage errors must emit zero events, got {:?}",
        event_kinds(&home)
    );
}

#[cfg(unix)]
#[test]
fn test_lock_update_cargoless_refusal_and_missing_lock_with_package() {
    let dir = unique("lock-update-cargoless");
    let home = init_home(&dir);
    let tc_dir = dir.join("cargoless-tc");
    write_exec(&tc_dir.join("bin/rustc"), &fake_rustc_script());

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"nolock\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
    write_path_toolchain(&ws, &tc_dir);

    let initial_lock = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"nolock\"\n\
        version = \"0.1.0\"\n";
    write_file(&ws.join("Cargo.lock"), initial_lock);

    let out = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("run cargoless lock --update");
    assert_eq!(out.status.code(), Some(2));
    let body = json_stdout(&out);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "toolchain.component_missing");
    assert_eq!(
        fs::read_to_string(ws.join("Cargo.lock")).expect("read Cargo.lock"),
        initial_lock
    );
    assert!(events(&home).is_empty(), "refusal must emit zero events");

    // Add a fake cargo binary and remove Cargo.lock: `-p` must fail with `lock.missing` (exit 2, 0 events).
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\necho 'cargo 1.97.1 (000000000 2026-01-01)'\n",
    );
    fs::remove_file(ws.join("Cargo.lock")).expect("remove Cargo.lock");

    let missing = command(&home, &ws)
        .args(["lock", "--update", "-p", "nolock", "--offline", "--json"])
        .output()
        .expect("run lock --update -p without lock");
    assert_eq!(missing.status.code(), Some(2));
    let body = json_stdout(&missing);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "lock.missing");
    assert!(!ws.join("Cargo.lock").exists());
    assert!(
        events(&home).is_empty(),
        "lock.missing must emit zero events"
    );

    // Stale xqua.lock pin must fail with `toolchain.pin_stale` before spawning.
    write_file(
        &ws.join("xqua.lock"),
        &format!(
            "version = 1\n\n[[toolchain.rust]]\nhost = \"{}\"\nchannel = \"path\"\nrelease = \"1.99.0\"\ncommit_hash = \"deadbeef\"\ncargo_version = \"cargo 1.99.0\"\nsource = \"path\"\n",
            xqua_eco_rust::HOST_TRIPLE
        ),
    );
    let stale = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("run stale pin");
    assert_eq!(stale.status.code(), Some(2));
    assert_eq!(json_stdout(&stale)["error"]["code"], "toolchain.pin_stale");
    assert!(events(&home).is_empty(), "stale pin must emit zero events");
}

#[test]
fn test_lock_update_path_workspace_lifecycle_offline() {
    let Some(sysroot) = discover_real_sysroot() else {
        return;
    };
    let dir = unique("lock-update-lifecycle");
    let home = init_home(&dir);
    let ws = dir.join("ws");

    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"dep_a\", \"extra\"]\n",
    );
    write_file(
        &ws.join("dep_a/Cargo.toml"),
        "[package]\nname = \"dep_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("dep_a/src/lib.rs"), "pub fn a() -> i32 { 1 }\n");
    write_file(
        &ws.join("extra/Cargo.toml"),
        "[package]\nname = \"extra\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("extra/src/lib.rs"), "pub fn e() -> i32 { 2 }\n");
    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndep_a = { path = \"../dep_a\" }\n",
    );
    write_file(
        &ws.join("app/src/lib.rs"),
        "pub fn run() -> i32 { dep_a::a() }\n",
    );
    write_path_toolchain(&ws, &sysroot);

    // 1. Missing Cargo.lock is generated via `cargo generate-lockfile`, canonicalized, and passes `--check`.
    assert!(!ws.join("Cargo.lock").exists());
    let generated = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("generate lock");
    assert!(
        generated.status.success(),
        "generate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&generated.stdout),
        String::from_utf8_lossy(&generated.stderr)
    );
    let gen_json = json_stdout(&generated);
    assert_eq!(gen_json["v"], 1);
    assert_eq!(gen_json["ok"], true);
    assert_eq!(gen_json["command"], "lock");
    assert!(gen_json.get("error").is_none());
    assert_eq!(gen_json["data"]["exit"], 0);
    assert_eq!(gen_json["data"]["changed"], true);
    assert_eq!(gen_json["data"]["offline"], true);
    assert_eq!(gen_json["data"]["toolchain"], "path");
    assert!(gen_json["data"]["version"].as_i64().is_some());
    assert_eq!(gen_json["data"]["packages"], 3);
    assert!(gen_json["data"]["sandbox"].is_string());
    assert!(gen_json["data"]["duration_ms"].is_u64());
    assert!(gen_json["data"]["stderr"].is_string());
    assert_eq!(gen_json["data"]["stderr_truncated"], false);
    assert!(
        !ws.join("xqua.lock").exists(),
        "must never create xqua.lock"
    );

    let check = command(&home, &ws)
        .args(["lock", "--check", "--json"])
        .output()
        .expect("check lock");
    assert!(
        check.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert_eq!(json_stdout(&check)["data"]["identical"], true);

    // Ephemeral scratch cleaned up before exit.
    let eph = home.join("build/scratch/ephemeral");
    if eph.exists() {
        assert_eq!(
            fs::read_dir(&eph).expect("read_dir").count(),
            0,
            "TempDirGuard must clean up ephemeral scratch"
        );
    }

    // 2. Bump dep_a 0.1.0 -> 0.2.0 -> updates Cargo.lock (`changed: true`).
    write_file(
        &ws.join("dep_a/Cargo.toml"),
        "[package]\nname = \"dep_a\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
    );
    let bump = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("bump dep_a");
    assert!(bump.status.success());
    let bump_json = json_stdout(&bump);
    assert_eq!(bump_json["ok"], true);
    assert_eq!(bump_json["data"]["changed"], true);
    let lock_text = fs::read_to_string(ws.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(lock_text.contains("name = \"dep_a\"\nversion = \"0.2.0\""));

    // 3. Add path dep `extra` to `app` -> appears in app's dependencies in Cargo.lock.
    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndep_a = { path = \"../dep_a\" }\nextra = { path = \"../extra\" }\n",
    );
    let add = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("add extra");
    assert!(add.status.success());
    assert_eq!(json_stdout(&add)["data"]["changed"], true);
    let lock_text = fs::read_to_string(ws.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(lock_text.contains("\"extra\""));

    // 4. Remove `extra` from workspace members and app -> disappears from Cargo.lock.
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"dep_a\"]\n",
    );
    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndep_a = { path = \"../dep_a\" }\n",
    );
    let remove = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("remove extra");
    assert!(remove.status.success());
    assert_eq!(json_stdout(&remove)["data"]["changed"], true);
    assert_eq!(json_stdout(&remove)["data"]["packages"], 2);
    let lock_text = fs::read_to_string(ws.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(!lock_text.contains("name = \"extra\""));

    // 5. Re-run unchanged -> `changed: false`.
    let noop = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("noop update");
    assert!(noop.status.success());
    assert_eq!(json_stdout(&noop)["data"]["changed"], false);
    assert!(
        !ws.join("xqua.lock").exists(),
        "xqua.lock must remain absent"
    );

    // 6. Verify `lock.requested` and `lock.completed` events recorded.
    let kinds = event_kinds(&home);
    assert!(kinds.contains(&"lock.requested".to_string()), "{kinds:?}");
    assert!(kinds.contains(&"lock.completed".to_string()), "{kinds:?}");
}

#[test]
fn test_lock_update_offline_unresolvable_registry_dep_leaves_lock_intact() {
    let Some(sysroot) = discover_real_sysroot() else {
        return;
    };
    let dir = unique("lock-update-offline-fail");
    let home = init_home(&dir);
    let ws = dir.join("ws");

    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
    write_path_toolchain(&ws, &sysroot);

    // Generate valid initial Cargo.lock.
    let generated = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("initial generate");
    assert!(generated.status.success());
    let before = fs::read(ws.join("Cargo.lock")).expect("read initial Cargo.lock");

    // Add unresolvable registry dep and run offline.
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nnonexistent-dep-xqua-31 = \"99.0.0\"\n",
    );
    let fail = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("offline unresolvable");
    assert_eq!(fail.status.code(), Some(101));
    let body = json_stdout(&fail);
    assert_eq!(body["v"], 1);
    assert_eq!(body["ok"], false);
    assert_eq!(body["command"], "lock");
    assert!(
        body.get("error").is_none(),
        "cargo process exit must use data envelope without error key: {body}"
    );
    assert_eq!(body["data"]["exit"], 101);
    assert!(body["data"]["version"].is_null());
    assert!(body["data"]["packages"].is_null());
    assert_eq!(body["data"]["changed"], false);
    assert!(!body["data"]["stderr"].as_str().unwrap_or("").is_empty());
    assert_eq!(
        fs::read(ws.join("Cargo.lock")).expect("read after fail"),
        before
    );
    let kinds = event_kinds(&home);
    assert!(kinds.contains(&"lock.failed".to_string()), "{kinds:?}");
}

#[cfg(unix)]
#[test]
fn test_lock_update_rollback_on_corrupt_write_and_dirty_nonzero_exit() {
    let dir = unique("lock-update-rollback");
    let home = init_home(&dir);
    let tc_dir = dir.join("fake-tc");
    write_exec(&tc_dir.join("bin/rustc"), &fake_rustc_script());
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\n\
         if [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\n\
         printf 'NOT VALID TOML [[[[' > Cargo.lock\n\
         exit 0\n",
    );

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"rb\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
    write_path_toolchain(&ws, &tc_dir);

    let original = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"rb\"\n\
        version = \"0.1.0\"\n";
    write_file(&ws.join("Cargo.lock"), original);

    // 1. Cargo exits 0 after writing corrupt Cargo.lock -> fails exit 2 and restores original bytes.
    let corrupt = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("corrupt lock");
    assert_eq!(corrupt.status.code(), Some(2));
    let body = json_stdout(&corrupt);
    assert_eq!(body["ok"], false);
    assert!(
        body["error"]["code"]
            .as_str()
            .unwrap_or("")
            .starts_with("lock."),
        "{body}"
    );
    assert_eq!(
        fs::read_to_string(ws.join("Cargo.lock")).expect("restored"),
        original
    );
    assert!(event_kinds(&home).contains(&"lock.failed".to_string()));

    // 2. Cargo exits 101 after mutating Cargo.lock -> exits 101 and restores original bytes.
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\n\
         if [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\n\
         printf 'CORRUPTED BY FAILING CARGO' > Cargo.lock\n\
         echo 'simulated failure' >&2\n\
         exit 101\n",
    );
    let dirty_fail = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("dirty nonzero exit");
    assert_eq!(dirty_fail.status.code(), Some(101));
    let body = json_stdout(&dirty_fail);
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["exit"], 101);
    assert_eq!(
        fs::read_to_string(ws.join("Cargo.lock")).expect("restored after dirty exit"),
        original
    );

    // 3. When Cargo.lock was absent and Cargo writes an invalid lockfile and exits 0, rollback removes it.
    fs::remove_file(ws.join("Cargo.lock")).expect("remove lock");
    write_exec(
        &tc_dir.join("bin/cargo"),
        "#!/bin/sh\n\
         if [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\n\
         printf 'NOT VALID TOML' > Cargo.lock\n\
         exit 0\n",
    );
    let created_bad = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("created bad lock");
    assert_eq!(created_bad.status.code(), Some(2));
    assert!(
        !ws.join("Cargo.lock").exists(),
        "invalid newly created Cargo.lock must be removed on rollback"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_lock_update_landlock_require_fs_and_network() {
    use std::{net::TcpListener, os::unix::fs::symlink};

    if !xqua_os::require_satisfiable(false) {
        return;
    }

    let dir = unique("lock-update-landlock");
    let home = init_home(&dir);
    let outside = dir.join("outside");
    fs::create_dir_all(&outside).expect("outside");
    let escape_file = outside.join("escaped.txt");

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"ll\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");

    let valid_lock = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"ll\"\n\
        version = \"0.1.0\"\n";

    // 1. Write outside workspace_root must fail under Landlock `require`.
    let tc_fs = dir.join("tc-fs");
    write_exec(&tc_fs.join("bin/rustc"), &fake_rustc_script());
    write_exec(
        &tc_fs.join("bin/cargo"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\n\
             echo nope > {:?}\n",
            escape_file
        ),
    );
    write_path_toolchain(&ws, &tc_fs);

    let out_fs = command(&home, &ws)
        .args([
            "lock",
            "--update",
            "--offline",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("landlock fs test");
    assert!(
        !out_fs.status.success(),
        "write outside workspace must fail under Landlock require"
    );
    assert!(
        !escape_file.exists(),
        "Landlock must block writes outside workspace_root"
    );

    // 2. TCP connect to loopback fails under `--offline --sandbox require` and succeeds without `--offline`.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let tc_net = dir.join("tc-net");
    write_exec(&tc_net.join("bin/rustc"), &fake_rustc_script());
    write_exec(
        &tc_net.join("bin/cargo"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"-V\" ]; then echo 'cargo 1.97.1 (000000000 2026-01-01)'; exit 0; fi\n\
             python3 -c \"import socket; s = socket.create_connection(('127.0.0.1', {port})); s.close()\" || exit 42\n\
             cat <<'EOF' > Cargo.lock\n\
             {valid_lock}EOF\n"
        ),
    );
    write_path_toolchain(&ws, &tc_net);

    let offline_net = command(&home, &ws)
        .args([
            "lock",
            "--update",
            "--offline",
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("landlock offline net");
    assert_eq!(
        offline_net.status.code(),
        Some(42),
        "TCP connect must fail with --offline --sandbox require: stdout={} stderr={}",
        String::from_utf8_lossy(&offline_net.stdout),
        String::from_utf8_lossy(&offline_net.stderr)
    );
    let body = json_stdout(&offline_net);
    assert_eq!(body["ok"], false);
    assert!(
        body["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{body}"
    );

    // Also test via symlinked workspace path to verify canonicalized workspace_root + manifest_path.
    let ws_link = dir.join("ws-symlink");
    symlink(&ws, &ws_link).expect("symlink ws");
    let online_net = command(&home, &dir)
        .args([
            "lock",
            "--update",
            "--manifest-path",
            &ws_link.join("Cargo.toml").to_string_lossy(),
            "--sandbox",
            "require",
            "--json",
        ])
        .output()
        .expect("landlock online net");
    assert!(
        online_net.status.success(),
        "TCP connect without --offline must succeed under Landlock require: stdout={} stderr={}",
        String::from_utf8_lossy(&online_net.stdout),
        String::from_utf8_lossy(&online_net.stderr)
    );
    let body = json_stdout(&online_net);
    assert_eq!(body["ok"], true);
    assert!(
        body["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{body}"
    );
    drop(listener);
}
