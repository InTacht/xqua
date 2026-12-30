//! Offline deterministic integration tests for `xqua lock --update`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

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
        // Fixture toolchains sit in the scratch directory beside the home.
        .env("XQUA_TRUSTED_TOOLCHAINS", home.parent().expect("scratch"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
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
            && root
                .join("bin")
                .join(format!("cargo{}", std::env::consts::EXE_SUFFIX))
                .is_file()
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
                    && root
                        .join("bin")
                        .join(format!("cargo{}", std::env::consts::EXE_SUFFIX))
                        .is_file()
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
        (
            &["lock", "--check", "--generate", "--json"],
            "lock.conflicting_flags",
        ),
        (
            &["lock", "--generate", "--update", "--json"],
            "lock.conflicting_flags",
        ),
        (
            &["lock", "--update", "--offline", "--refresh", "--json"],
            "lock.conflicting_flags",
        ),
        (
            &["lock", "--generate", "--offline", "--refresh", "--json"],
            "lock.conflicting_flags",
        ),
        (&["lock", "--offline", "--json"], "lock.update_required"),
        (&["lock", "--refresh", "--json"], "lock.update_required"),
        (
            &["lock", "--registry", "http://127.0.0.1:8080/", "--json"],
            "lock.update_required",
        ),
        (
            &["lock", "--via", "cargo", "--json"],
            "lock.update_required",
        ),
        (&["lock", "-p", "a", "--json"], "lock.update_required"),
        (
            &["lock", "--generate", "-p", "a", "--json"],
            "lock.update_required",
        ),
        (
            &["lock", "--generate", "--precise", "1.0.0", "--json"],
            "lock.update_required",
        ),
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

    // Native `xqua lock --update` and `--generate` succeed on a Cargo-less toolchain.
    let native_ok = command(&home, &ws)
        .args(["lock", "--update", "--offline", "--json"])
        .output()
        .expect("run native cargoless lock --update");
    assert_eq!(native_ok.status.code(), Some(0));
    let native_body = json_stdout(&native_ok);
    assert_eq!(native_body["ok"], true);
    assert_eq!(native_body["data"]["engine"], "native");
    assert_eq!(native_body["data"]["sandbox"], "in-process");

    // `--via cargo` refuses a Cargo-less toolchain with `toolchain.component_missing` and zero events.
    let events_before_refusal = events(&home).len();
    write_file(&ws.join("Cargo.lock"), initial_lock);
    let out = command(&home, &ws)
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
        .output()
        .expect("run cargoless lock --update --via cargo");
    assert_eq!(out.status.code(), Some(2));
    let body = json_stdout(&out);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "toolchain.component_missing");
    assert_eq!(
        fs::read_to_string(ws.join("Cargo.lock")).expect("read Cargo.lock"),
        initial_lock
    );
    assert_eq!(
        events(&home).len(),
        events_before_refusal,
        "via cargo refusal must emit zero new events"
    );

    // Add a fake cargo binary and remove Cargo.lock: `-p` must fail with `lock.missing` (exit 2, 0 new events).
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

    // Stale xqua.lock pin must fail with `toolchain.pin_stale` under `--via cargo` before spawning.
    write_file(
        &ws.join("xqua.lock"),
        &format!(
            "version = 1\n\n[[toolchain.rust]]\nhost = \"{}\"\nchannel = \"path\"\nrelease = \"1.99.0\"\ncommit_hash = \"deadbeef\"\ncargo_version = \"cargo 1.99.0\"\nsource = \"path\"\n",
            xqua_eco_rust::HOST_TRIPLE
        ),
    );
    let stale = command(&home, &ws)
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
        .output()
        .expect("run stale pin");
    assert_eq!(stale.status.code(), Some(2));
    assert_eq!(json_stdout(&stale)["error"]["code"], "toolchain.pin_stale");

    // Unsupported `--via <other>` exits 2 with `conformance.unsupported`.
    let bad_via = command(&home, &ws)
        .args(["lock", "--update", "--via", "bogus", "--json"])
        .output()
        .expect("run bad via");
    assert_eq!(bad_via.status.code(), Some(2));
    assert_eq!(
        json_stdout(&bad_via)["error"]["code"],
        "conformance.unsupported"
    );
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
    assert_eq!(gen_json["data"]["engine"], "native");
    assert_eq!(gen_json["data"]["resolver"], "2");
    assert!(gen_json["data"]["version"].as_i64().is_some());
    assert_eq!(gen_json["data"]["packages"], 3);
    assert_eq!(gen_json["data"]["sandbox"], "in-process");
    assert!(gen_json["data"]["duration_ms"].is_u64());
    assert_eq!(gen_json["data"]["stderr"], "");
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

    // Add unresolvable registry dep and run offline via `--via cargo`.
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nnonexistent-dep-xqua-31 = \"99.0.0\"\n",
    );
    let fail = command(&home, &ws)
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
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
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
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
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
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
        .args(["lock", "--update", "--via", "cargo", "--offline", "--json"])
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
            "--via",
            "cargo",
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
            "--via",
            "cargo",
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
            "--via",
            "cargo",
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

fn sparse_line(name: &str, vers: &str, deps: &[(&str, &str)], cksum: &str, yanked: bool) -> String {
    let dep_json: Vec<Value> = deps
        .iter()
        .map(|(d_name, d_req)| {
            json!({
                "name": d_name,
                "req": d_req,
                "features": [],
                "optional": false,
                "default_features": true,
                "target": null,
                "kind": "normal",
                "package": null
            })
        })
        .collect();
    serde_json::to_string(&json!({
        "name": name,
        "vers": vers,
        "deps": dep_json,
        "cksum": cksum,
        "features": {},
        "yanked": yanked,
        "links": null,
        "v": 2
    }))
    .expect("encode sparse line")
}

fn sparse_index_path(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.len() {
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => format!("3/{}/{lower}", &lower[..1]),
        _ => format!("{}/{}/{lower}", &lower[..2], &lower[2..4]),
    }
}

fn start_test_registry(crates: &[(&str, Vec<String>)]) -> RegistryServer {
    let mut entries = vec![RegistryEntry::new(
        "/config.json",
        br#"{"dl":"http://127.0.0.1/dl"}"#.to_vec(),
    )];
    for (name, lines) in crates {
        let path = format!("/{}", sparse_index_path(name));
        let body = format!("{}\n", lines.join("\n"));
        let mut entry = RegistryEntry::new(path, body.into_bytes());
        entry.etag = Some(format!("\"{name}-v1\""));
        entries.push(entry);
    }
    RegistryServer::start(entries).expect("start registry")
}

#[cfg(unix)]
#[test]
fn test_native_lock_generate_update_refresh_offline_on_cargoless_toolchain() {
    let dir = unique("native-lock-cargoless");
    let home = init_home(&dir);
    let tc_dir = dir.join("cargoless-tc");
    write_exec(&tc_dir.join("bin/rustc"), &fake_rustc_script());

    let cksum_a1 = "1".repeat(64);
    let cksum_a2 = "2".repeat(64);
    let cksum_b1 = "3".repeat(64);
    let cksum_b2 = "4".repeat(64);
    let cksum_c1 = "5".repeat(64);
    let server = start_test_registry(&[
        (
            "alpha",
            vec![
                sparse_line("alpha", "1.0.0", &[], &cksum_a1, false),
                sparse_line("alpha", "1.1.0", &[], &cksum_a2, false),
            ],
        ),
        (
            "beta",
            vec![
                sparse_line("beta", "1.0.0", &[("gamma", "^1.0")], &cksum_b1, false),
                sparse_line("beta", "1.1.0", &[("gamma", "^1.0")], &cksum_b2, false),
            ],
        ),
        (
            "gamma",
            vec![sparse_line("gamma", "1.0.0", &[], &cksum_c1, false)],
        ),
    ]);

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nalpha = \"^1.0\"\nbeta = \"^1.0\"\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
    write_path_toolchain(&ws, &tc_dir);

    // 1. Fresh native `--generate` succeeds with zero bin/cargo and passes `--check`.
    // Initially serve only beta 1.0.0 so we can test `--refresh` picking up beta 1.1.0 later.
    server.set_entry({
        let mut e = RegistryEntry::new(
            format!("/{}", sparse_index_path("beta")),
            format!(
                "{}\n",
                sparse_line("beta", "1.0.0", &[("gamma", "^1.0")], &cksum_b1, false)
            )
            .into_bytes(),
        );
        e.etag = Some("\"beta-v1\"".to_string());
        e
    });

    let gen_out = command(&home, &ws)
        .args(["lock", "--generate", "--registry", &server.url(), "--json"])
        .output()
        .expect("native generate");
    assert_eq!(
        gen_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&gen_out.stdout),
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let gen_json = json_stdout(&gen_out);
    assert_eq!(gen_json["ok"], true);
    assert_eq!(gen_json["data"]["engine"], "native");
    assert_eq!(gen_json["data"]["sandbox"], "in-process");
    assert_eq!(gen_json["data"]["resolver"], "2");
    assert_eq!(gen_json["data"]["version"], 4);
    assert_eq!(gen_json["data"]["packages"], 4);
    assert_eq!(gen_json["data"]["changed"], true);

    let check = command(&home, &ws)
        .args(["lock", "--check", "--json"])
        .output()
        .expect("lock check");
    assert_eq!(check.status.code(), Some(0));
    assert_eq!(json_stdout(&check)["data"]["identical"], true);

    // 2. `--offline` cache hit makes zero HTTP requests.
    let reqs_before = server.requests().len();
    let offline_ok = command(&home, &ws)
        .args([
            "lock",
            "--generate",
            "--offline",
            "--registry",
            &server.url(),
            "--json",
        ])
        .output()
        .expect("offline hit");
    assert_eq!(offline_ok.status.code(), Some(0));
    assert_eq!(json_stdout(&offline_ok)["data"]["changed"], false);
    assert_eq!(server.requests().len(), reqs_before);

    // 3. Publish beta 1.1.0, pin alpha at 1.0.0 via `--update -p alpha --precise 1.0.0`,
    //    then `--update -p beta --refresh` picks up beta 1.1.0 while keeping alpha at 1.0.0.
    let prec_out = command(&home, &ws)
        .args([
            "lock",
            "--update",
            "-p",
            "alpha",
            "--precise",
            "1.0.0",
            "--registry",
            &server.url(),
            "--json",
        ])
        .output()
        .expect("precise alpha");
    assert_eq!(prec_out.status.code(), Some(0));
    let lock_text = fs::read_to_string(ws.join("Cargo.lock")).expect("read lock");
    assert!(lock_text.contains("name = \"alpha\"\nversion = \"1.0.0\""));

    server.set_entry({
        let mut e = RegistryEntry::new(
            format!("/{}", sparse_index_path("beta")),
            format!(
                "{}\n{}\n",
                sparse_line("beta", "1.0.0", &[("gamma", "^1.0")], &cksum_b1, false),
                sparse_line("beta", "1.1.0", &[("gamma", "^1.0")], &cksum_b2, false)
            )
            .into_bytes(),
        );
        e.etag = Some("\"beta-v2\"".to_string());
        e
    });
    let upd_beta = command(&home, &ws)
        .args([
            "lock",
            "--update",
            "-p",
            "beta",
            "--refresh",
            "--registry",
            &server.url(),
            "--json",
        ])
        .output()
        .expect("refresh beta");
    assert_eq!(upd_beta.status.code(), Some(0));
    let lock_text = fs::read_to_string(ws.join("Cargo.lock")).expect("read lock");
    assert!(lock_text.contains("name = \"beta\"\nversion = \"1.1.0\""));
    assert!(
        lock_text.contains("name = \"alpha\"\nversion = \"1.0.0\""),
        "alpha must stay locked when updating -p beta"
    );

    let check_after = command(&home, &ws)
        .args(["lock", "--check", "--json"])
        .output()
        .expect("check after update");
    assert_eq!(check_after.status.code(), Some(0));
    assert_eq!(json_stdout(&check_after)["data"]["identical"], true);

    // 4. Uncached crate with `--offline` fails with `registry.offline_miss` and restores Cargo.lock.
    let saved_lock = fs::read(ws.join("Cargo.lock")).expect("saved lock");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nuncached-crate-z = \"^1.0\"\n",
    );
    let offline_miss = command(&home, &ws)
        .args([
            "lock",
            "--update",
            "--offline",
            "--registry",
            &server.url(),
            "--json",
        ])
        .output()
        .expect("offline miss");
    assert_eq!(offline_miss.status.code(), Some(2));
    assert_eq!(
        json_stdout(&offline_miss)["error"]["code"],
        "registry.offline_miss"
    );
    assert_eq!(
        fs::read(ws.join("Cargo.lock")).expect("restored lock"),
        saved_lock
    );
    assert!(event_kinds(&home).contains(&"lock.failed".to_string()));

    // 5. Unsatisfiable constraint fails with `lock.unresolvable` and preserves Cargo.lock.
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nalpha = \"^99.0\"\n",
    );
    let unresolvable = command(&home, &ws)
        .args(["lock", "--update", "--registry", &server.url(), "--json"])
        .output()
        .expect("unresolvable");
    assert_eq!(unresolvable.status.code(), Some(2));
    assert_eq!(
        json_stdout(&unresolvable)["error"]["code"],
        "lock.unresolvable"
    );
    assert_eq!(
        fs::read(ws.join("Cargo.lock")).expect("restored lock"),
        saved_lock
    );
}

#[test]
fn test_native_lock_conformance_refusals_emit_via_cargo_guidance() {
    let dir = unique("native-lock-conformance");
    let home = init_home(&dir);

    let initial_lock = "# This file is automatically @generated by Cargo.\n\
        # It is not intended for manual editing.\n\
        version = 4\n\n\
        [[package]]\n\
        name = \"c\"\n\
        version = \"0.1.0\"\n";

    let cases: &[(&str, &str, &str)] = &[
        (
            "patch",
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [patch.crates-io]\nserde = { git = \"https://example.com/serde.git\" }\n",
            "manifest.patch_git_unsupported",
        ),
        (
            "replace",
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [replace]\n\"serde:1.0.0\" = { path = \"../serde\" }\n",
            "manifest.replace_unsupported",
        ),
        (
            "git",
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nfoo = { git = \"https://example.com/foo.git\" }\n",
            "conformance.git_unsupported",
        ),
        (
            "altreg",
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nfoo = { version = \"1.0\", registry = \"corp\" }\n",
            "conformance.registry_unsupported",
        ),
    ];

    for (tag, manifest_body, expected_code) in cases {
        let ws = dir.join(tag);
        write_file(&ws.join("Cargo.toml"), manifest_body);
        write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
        write_file(&ws.join("Cargo.lock"), initial_lock);

        let out = command(&home, &ws)
            .args(["lock", "--update", "--offline", "--json"])
            .output()
            .expect("run conformance");
        assert_eq!(out.status.code(), Some(2), "{tag}");
        let body = json_stdout(&out);
        assert_eq!(body["error"]["code"], *expected_code, "{tag}: {body}");
        assert_eq!(
            fs::read_to_string(ws.join("Cargo.lock")).expect("read lock"),
            initial_lock
        );
    }

    // Transitive external path dependency with git dep must refuse.
    let ext = dir.join("ext_pkg");
    write_file(
        &ext.join("Cargo.toml"),
        "[package]\nname = \"ext_pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ng = { git = \"https://example.com/g.git\" }\n",
    );
    write_file(&ext.join("src/lib.rs"), "pub fn g() {}\n");
    let ws_trans = dir.join("trans_git");
    write_file(
        &ws_trans.join("Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\next_pkg = { path = \"../ext_pkg\" }\n",
    );
    write_file(&ws_trans.join("src/lib.rs"), "pub fn f() {}\n");
    let trans_out = command(&home, &ws_trans)
        .args(["lock", "--generate", "--offline", "--json"])
        .output()
        .expect("transitive git");
    assert_eq!(trans_out.status.code(), Some(2));
    let trans_body = json_stdout(&trans_out);
    assert_eq!(trans_body["error"]["code"], "conformance.git_unsupported");
    assert!(
        trans_body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("--via cargo")
    );

    // `.cargo/config.toml` [source] override and `CARGO_SOURCE_*` env override must refuse.
    let ws_cfg = dir.join("cfg_override");
    write_file(
        &ws_cfg.join("Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws_cfg.join("src/lib.rs"), "pub fn f() {}\n");
    write_file(
        &ws_cfg.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"mirror\"\n",
    );
    let cfg_out = command(&home, &ws_cfg)
        .args(["lock", "--generate", "--offline", "--json"])
        .output()
        .expect("cfg override");
    assert_eq!(cfg_out.status.code(), Some(2));
    assert_eq!(
        json_stdout(&cfg_out)["error"]["code"],
        "conformance.config_override_unsupported"
    );

    let ws_env = dir.join("env_override");
    write_file(
        &ws_env.join("Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws_env.join("src/lib.rs"), "pub fn f() {}\n");
    let env_out = command(&home, &ws_env)
        .env("CARGO_SOURCE_CRATES_IO_REPLACE_WITH", "mirror")
        .args(["lock", "--generate", "--offline", "--json"])
        .output()
        .expect("env override");
    assert_eq!(env_out.status.code(), Some(2));
    assert_eq!(
        json_stdout(&env_out)["error"]["code"],
        "conformance.config_override_unsupported"
    );
}

#[test]
fn test_native_lock_cargo_oracle_parity() {
    let Some(sysroot) = discover_real_sysroot() else {
        return;
    };
    let dir = unique("native-lock-oracle");
    let home = init_home(&dir);
    let cargo_bin = sysroot
        .join("bin")
        .join(if cfg!(windows) { "cargo.exe" } else { "cargo" });
    let rustc_bin = sysroot
        .join("bin")
        .join(if cfg!(windows) { "rustc.exe" } else { "rustc" });

    // 1. Path workspace parity: native `xqua lock --generate` vs `cargo generate-lockfile`.
    let ws_native = dir.join("ws-path-native");
    let ws_cargo = dir.join("ws-path-cargo");
    for ws in [&ws_native, &ws_cargo] {
        write_file(
            &ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"dep_a\", \"dep_b\"]\n",
        );
        write_file(
            &ws.join("dep_a/Cargo.toml"),
            "[package]\nname = \"dep_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(&ws.join("dep_a/src/lib.rs"), "pub fn a() {}\n");
        write_file(
            &ws.join("dep_b/Cargo.toml"),
            "[package]\nname = \"dep_b\"\nversion = \"0.2.0\"\nedition = \"2021\"\n",
        );
        write_file(&ws.join("dep_b/src/lib.rs"), "pub fn b() {}\n");
        write_file(
            &ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\ndep_a = { path = \"../dep_a\" }\n\n\
             [dev-dependencies]\ndep_b = { path = \"../dep_b\" }\n",
        );
        write_file(&ws.join("app/src/lib.rs"), "pub fn f() {}\n");
    }

    let path_native = command(&home, &ws_native)
        .args(["lock", "--generate", "--offline", "--json"])
        .output()
        .expect("native path generate");
    assert!(path_native.status.success());

    let oracle_cargo_home = dir.join("oracle-cargo-home");
    fs::create_dir_all(&oracle_cargo_home).expect("oracle cargo home");
    let path_oracle = Command::new(&cargo_bin)
        .current_dir(&ws_cargo)
        .env("CARGO_HOME", &oracle_cargo_home)
        .env("RUSTC", &rustc_bin)
        .env("XQUA_SHIM_BYPASS", "1")
        .args(["generate-lockfile", "--offline"])
        .output()
        .expect("cargo generate-lockfile");
    assert!(
        path_oracle.status.success(),
        "cargo generate-lockfile failed: {}",
        String::from_utf8_lossy(&path_oracle.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws_native.join("Cargo.lock")).expect("read native lock"),
        fs::read_to_string(ws_cargo.join("Cargo.lock")).expect("read oracle lock"),
        "native xqua lock --generate and cargo generate-lockfile must match byte for byte"
    );

    // 2. Sparse registry parity: `--generate` and `--update -p alpha --precise 1.0.0`.
    let cksum_a1 = "1".repeat(64);
    let cksum_a2 = "2".repeat(64);
    let cksum_b1 = "3".repeat(64);
    let server = start_test_registry(&[
        (
            "alpha",
            vec![
                sparse_line("alpha", "1.0.0", &[], &cksum_a1, false),
                sparse_line("alpha", "1.1.0", &[], &cksum_a2, false),
            ],
        ),
        (
            "beta",
            vec![sparse_line(
                "beta",
                "1.0.0",
                &[("alpha", "^1.0")],
                &cksum_b1,
                false,
            )],
        ),
    ]);
    let sparse_cargo_home = dir.join("sparse-cargo-home");
    write_file(
        &sparse_cargo_home.join("config.toml"),
        &format!(
            "[source.crates-io]\nreplace-with = \"mock\"\n\n\
             [source.mock]\nregistry = \"sparse+{}\"\n",
            server.url()
        ),
    );

    let reg_native = dir.join("ws-reg-native");
    let reg_cargo = dir.join("ws-reg-cargo");
    for ws in [&reg_native, &reg_cargo] {
        write_file(
            &ws.join("Cargo.toml"),
            "[package]\nname = \"regapp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nbeta = \"^1.0\"\n",
        );
        write_file(&ws.join("src/lib.rs"), "pub fn f() {}\n");
    }

    let nat_gen = command(&home, &reg_native)
        .args(["lock", "--generate", "--registry", &server.url(), "--json"])
        .output()
        .expect("native sparse generate");
    assert!(
        nat_gen.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&nat_gen.stdout),
        String::from_utf8_lossy(&nat_gen.stderr)
    );
    let ora_gen = Command::new(&cargo_bin)
        .current_dir(&reg_cargo)
        .env("CARGO_HOME", &sparse_cargo_home)
        .env("RUSTC", &rustc_bin)
        .env("XQUA_SHIM_BYPASS", "1")
        .args(["generate-lockfile"])
        .output()
        .expect("cargo sparse generate");
    assert!(
        ora_gen.status.success(),
        "cargo sparse generate failed: {}",
        String::from_utf8_lossy(&ora_gen.stderr)
    );
    let sparse_source = format!("sparse+{}", server.url());
    let crates_io_source = "registry+https://github.com/rust-lang/crates.io-index";
    assert_eq!(
        fs::read_to_string(reg_native.join("Cargo.lock")).expect("read native sparse lock"),
        fs::read_to_string(reg_cargo.join("Cargo.lock"))
            .expect("read oracle sparse lock")
            .replace(crates_io_source, &sparse_source),
        "native and cargo sparse generate-lockfile must match"
    );

    // Paired `--update -p alpha --precise 1.0.0`.
    let nat_prec = command(&home, &reg_native)
        .args([
            "lock",
            "--update",
            "-p",
            "alpha",
            "--precise",
            "1.0.0",
            "--registry",
            &server.url(),
            "--json",
        ])
        .output()
        .expect("native precise");
    assert!(nat_prec.status.success());
    let ora_prec = Command::new(&cargo_bin)
        .current_dir(&reg_cargo)
        .env("CARGO_HOME", &sparse_cargo_home)
        .env("RUSTC", &rustc_bin)
        .env("XQUA_SHIM_BYPASS", "1")
        .args(["update", "-p", "alpha", "--precise", "1.0.0"])
        .output()
        .expect("cargo precise");
    assert!(ora_prec.status.success());
    assert_eq!(
        fs::read_to_string(reg_native.join("Cargo.lock")).expect("read native precise lock"),
        fs::read_to_string(reg_cargo.join("Cargo.lock"))
            .expect("read oracle precise lock")
            .replace(crates_io_source, &sparse_source),
        "native and cargo sparse precise update must match"
    );
}

#[test]
fn test_lock_update_workspace_offline_bumps_members_without_index() {
    let dir = unique("lock-update-workspace-offline");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("crates/app/src")).expect("app src");
    fs::create_dir_all(ws.join("crates/core/src")).expect("core src");

    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/app\", \"crates/core\"]\n\n\
         [workspace.package]\nversion = \"0.2.0\"\nedition = \"2024\"\n",
    )
    .expect("root manifest");
    fs::write(
        ws.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion.workspace = true\nedition.workspace = true\n\n\
         [dependencies]\ncore = { path = \"../core\", version = \"0.2.0\" }\n\
         fake-ext = \"1.2.3\"\n",
    )
    .expect("app manifest");
    fs::write(ws.join("crates/app/src/lib.rs"), "pub fn run() {}\n").expect("app lib");
    fs::write(
        ws.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion.workspace = true\nedition.workspace = true\n",
    )
    .expect("core manifest");
    fs::write(ws.join("crates/core/src/lib.rs"), "pub fn ok() {}\n").expect("core lib");

    // Seed Cargo.lock at 0.1.0 with a registry package that does NOT exist in any index cache.
    fs::write(
        ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"core\",\n \"fake-ext\",\n]\n\n\
         [[package]]\nname = \"core\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"fake-ext\"\nversion = \"1.2.3\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
    )
    .expect("seed lock");

    let first = command(&home, &ws)
        .args(["lock", "--update", "--workspace", "--offline", "--json"])
        .output()
        .expect("workspace update 1");
    assert!(
        first.status.success(),
        "first workspace update failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json = json_stdout(&first);
    assert_eq!(first_json["ok"], true);
    assert_eq!(first_json["data"]["exit"], 0);
    assert_eq!(first_json["data"]["changed"], true);
    assert_eq!(first_json["data"]["workspace"], true);
    assert_eq!(first_json["data"]["offline"], true);
    assert_eq!(first_json["data"]["engine"], "native");
    assert_eq!(first_json["data"]["resolver"], "workspace");

    let updated_lock = fs::read_to_string(ws.join("Cargo.lock")).expect("read lock");
    assert!(updated_lock.contains("name = \"app\"\nversion = \"0.2.0\""));
    assert!(updated_lock.contains("name = \"core\"\nversion = \"0.2.0\""));
    assert!(updated_lock.contains("name = \"fake-ext\"\nversion = \"1.2.3\""));

    let check = command(&home, &ws)
        .args(["lock", "--check", "--json"])
        .output()
        .expect("lock check");
    assert!(
        check.status.success(),
        "lock --check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    let sysroot = discover_real_sysroot().expect("host rustup sysroot");
    write_path_toolchain(&ws, &sysroot);

    let meta = command(&home, &ws)
        .args([
            "metadata",
            "--no-deps",
            "--locked",
            "--offline",
            "--format-version",
            "1",
        ])
        .output()
        .expect("metadata");
    assert!(
        meta.status.success(),
        "metadata --no-deps --locked --offline failed: {}",
        String::from_utf8_lossy(&meta.stderr)
    );

    let second = command(&home, &ws)
        .args(["lock", "--update", "-w", "--offline", "--json"])
        .output()
        .expect("workspace update 2");
    assert!(second.status.success());
    let second_json = json_stdout(&second);
    assert_eq!(second_json["data"]["changed"], false);
}

/// `--check` reports a lock that misses a member or a dependency, as 0.10.3 wrote
/// it for a root package that `members` does not list, and names the fix. A lock
/// with sources that only cargo supports still passes.
#[test]
fn test_lock_check_reports_missing_members_and_dependencies() {
    let dir = unique("lock-check-members");
    let home = init_home(&dir);
    let ws = dir.join("ws");
    let package = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    };
    write_file(
        &ws.join("Cargo.toml"),
        &format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\"m\"]\n\n{}",
            package("r")
        ),
    );
    write_file(&ws.join("src/lib.rs"), "");
    write_file(&ws.join("m/Cargo.toml"), &package("m"));
    write_file(&ws.join("m/src/lib.rs"), "");
    let entry = |name: &str| format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n");
    let header = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n";
    write_file(&ws.join("Cargo.lock"), &format!("{header}{}", entry("m")));
    let run = |args: &[&str]| command(&home, &ws).args(args).output().expect("run xqua");

    let stale = |what: &str| {
        let out = run(&["lock", "--check", "--json"]);
        assert_eq!(out.status.code(), Some(2), "{what}");
        let error = json_stdout(&out)["error"].clone();
        assert_eq!(error["code"], "lock.stale", "{error}");
        let message = error["message"].as_str().expect("message");
        assert!(message.contains(what), "{message}");
        assert!(message.contains("run `xqua lock --update`"), "{message}");
    };
    stale("the member r 0.1.0");
    let update = run(&["lock", "--update", "--offline"]);
    assert!(update.status.success(), "{update:?}");
    let check = run(&["lock", "--check"]);
    assert!(check.status.success(), "{check:?}");

    write_file(
        &ws.join("m/Cargo.toml"),
        &format!(
            "{}\n[dependencies]\ng = {{ git = \"https://example.invalid/g\" }}\n",
            package("m")
        ),
    );
    stale("package g, a dependency of m");
    let rev = "0123456789abcdef0123456789abcdef01234567";
    write_file(
        &ws.join("Cargo.lock"),
        &format!(
            "{header}{}source = \"git+https://example.invalid/g#{rev}\"\n{}dependencies = [\n \"g\",\n]\n{}",
            entry("g"),
            entry("m"),
            entry("r")
        ),
    );
    let check = run(&["lock", "--check"]);
    assert!(check.status.success(), "{check:?}");
}
