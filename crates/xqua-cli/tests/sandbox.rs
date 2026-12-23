//! Live OS sandbox checks for `xqua run`, `xqua build`, and `xqua evidence`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}

fn output(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    let output = output(home, cwd, args);
    assert!(
        output.status.success(),
        "xqua {:?} failed: {}{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn json_stdout(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "json: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?}");
}

struct Fixture {
    home: PathBuf,
    worktree: PathBuf,
    session: String,
}

fn fixture(tag: &str) -> Fixture {
    let dir = unique(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    let repo = dir.join("repo-a");
    fs::create_dir_all(&repo).expect("repo");
    git(&repo, &["init", "-b", "main", "-q"]);
    fs::write(repo.join("README.md"), "fixture\n").expect("readme");
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    let added = json_stdout(&xqua(
        &home,
        &dir,
        &["repo", "add", "--json", repo.to_str().unwrap()],
    ));
    let repo_id = added["data"]["repo_id"].as_str().expect("repo id");
    let ws = dir.join("ws");
    xqua(
        &home,
        &dir,
        &["workspace", "init", ws.to_str().unwrap(), "--name", "ws"],
    );
    fs::write(
        ws.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = [\"check\"]\n\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\nnetwork = false\nsandbox = \"require\"\n"
        ),
    )
    .expect("toml");
    let created = json_stdout(&xqua(
        &home,
        &ws,
        &[
            "session",
            "new",
            "--json",
            "--workspace",
            "ws",
            "--repo",
            "repo-a",
            "--slug",
            "s1",
        ],
    ));
    let session = created["data"]["id"].as_str().expect("session").to_string();
    let worktree: PathBuf = created["data"]["repos"][0]["worktree"]
        .as_str()
        .expect("worktree")
        .into();
    xqua(&home, &worktree, &["session", "open", &session]);
    Fixture {
        home,
        worktree,
        session,
    }
}

fn run_json(fx: &Fixture, extra: &[&str]) -> (std::process::Output, Value) {
    let mut args = vec!["run", "--json", "--in", fx.session.as_str()];
    args.extend_from_slice(extra);
    let output = output(&fx.home, &fx.worktree, &args);
    let value = if output.stdout.is_empty() {
        Value::Null
    } else {
        json_stdout(&output)
    };
    (output, value)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_enforced_sandbox(label: &str, ctx: &Value) {
    assert!(
        xqua_os::is_enforced_sandbox_label(label),
        "expected enforced sandbox label, got {label:?}: {ctx}"
    );
    if cfg!(target_os = "macos") {
        assert_eq!(label, "seatbelt-v1", "{ctx}");
    } else {
        assert!(label.starts_with("landlock-v"), "{ctx}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_write_containment() {
    let fx = fixture("write");
    let outside = fx.worktree.join("../outside-write");
    let outside = outside.to_str().unwrap().to_string();
    let script = format!("printf in > inside && printf out > {outside:?}");
    let (output, value) = run_json(&fx, &["--sandbox", "require", "--", "sh", "-c", &script]);
    assert!(!output.status.success(), "outside write must fail: {value}");
    assert!(fx.worktree.join("inside").is_file(), "inside write");
    assert!(!Path::new(&outside).exists(), "outside file");
    let data = &value["data"];
    assert_enforced_sandbox(data["sandbox"].as_str().unwrap_or(""), data);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_tcp_policy() {
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let fx = fixture("tcp");
    let script = format!(
        "import socket; socket.create_connection(('127.0.0.1', {port}), timeout=2).close()"
    );
    let (allowed, allowed_json) = run_json(
        &fx,
        &[
            "--sandbox",
            "require",
            "--network",
            "--",
            "python3",
            "-c",
            &script,
        ],
    );
    assert!(
        allowed.status.success(),
        "network=true must allow loopback: {}{}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(allowed_json["data"]["network"], true);
    assert_eq!(allowed_json["data"]["replayed"], false);
    let (denied, denied_json) = run_json(
        &fx,
        &["--sandbox", "require", "--", "python3", "-c", &script],
    );
    assert!(
        !denied.status.success(),
        "network=false must deny loopback: {denied_json}"
    );
    assert_eq!(denied_json["data"]["replayed"], false);
    assert_eq!(denied_json["data"]["network"], false);
    assert_enforced_sandbox(
        denied_json["data"]["sandbox"].as_str().unwrap_or(""),
        &denied_json,
    );
    drop(listener);
}

#[test]
fn test_gate_refuses_sandbox_override() {
    let fx = fixture("gate-flag");
    let output = output(
        &fx.home,
        &fx.worktree,
        &[
            "run",
            "--json",
            "--in",
            &fx.session,
            "--gate",
            "check",
            "--sandbox",
            "off",
            "--",
            "true",
        ],
    );
    assert!(!output.status.success());
    let body = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(body.contains("gate.override_forbidden"), "{body}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_replay_refuses_off_and_open_network() {
    let fx = fixture("replay");
    let (off, off_json) = run_json(&fx, &["--sandbox", "off", "--", "true"]);
    assert!(off.status.success(), "{off_json}");
    assert_eq!(off_json["data"]["sandbox"], "off");
    assert_eq!(off_json["data"]["replayed"], false);

    let (again, again_json) = run_json(&fx, &["--sandbox", "require", "--", "true"]);
    assert!(again.status.success(), "{again_json}");
    assert_eq!(again_json["data"]["replayed"], false);
    assert_enforced_sandbox(
        again_json["data"]["sandbox"].as_str().unwrap_or(""),
        &again_json,
    );

    let (open, open_json) = run_json(
        &fx,
        &["--network", "--sandbox", "require", "--", "true", "net"],
    );
    assert!(open.status.success(), "{open_json}");
    assert_eq!(open_json["data"]["replayed"], false);
    assert_eq!(open_json["data"]["network"], true);
    let (closed, closed_json) = run_json(&fx, &["--sandbox", "require", "--", "true", "net"]);
    assert!(closed.status.success(), "{closed_json}");
    assert_eq!(closed_json["data"]["replayed"], false);
    assert_eq!(closed_json["data"]["network"], false);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
enum HostToolchain {
    Channel(String),
    Path(PathBuf),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rustup_has_rustc(toolchain: &str) -> bool {
    let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, "rustc"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !resolved.is_empty() && Path::new(&resolved).is_file()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discover_host_toolchain() -> HostToolchain {
    for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && rustup_has_rustc(trimmed) {
                return HostToolchain::Channel(trimmed.to_string());
            }
        }
    }

    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        && out.status.success()
    {
        let mut entries: Vec<(String, bool)> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(name) = trimmed.split_whitespace().next() else {
                continue;
            };
            let is_default = trimmed.contains("(default)");
            if !entries.iter().any(|(seen, _)| seen == name) {
                entries.push((name.to_string(), is_default));
            }
        }
        let picked = entries
            .iter()
            .find(|(name, _)| name.starts_with("1.97.1") && rustup_has_rustc(name))
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, is_default)| *is_default && rustup_has_rustc(name))
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|(name, _)| name.starts_with("stable") && rustup_has_rustc(name))
            })
            .or_else(|| entries.iter().find(|(name, _)| rustup_has_rustc(name)));
        if let Some((name, _)) = picked {
            return HostToolchain::Channel(name.clone());
        }
    }

    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "rustc"])
        .output()
        && out.status.success()
    {
        let rustc = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if let Some(sysroot) = rustc.parent().and_then(Path::parent)
            && sysroot.is_dir()
        {
            return HostToolchain::Path(sysroot.to_path_buf());
        }
    }

    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if sysroot.is_dir() {
            return HostToolchain::Path(sysroot);
        }
    }

    panic!("could not discover an installed host Rust toolchain via RUST_ENGINE, rustup, or PATH");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn adopt_toolchain(home: &Path, ws: &Path) {
    match discover_host_toolchain() {
        HostToolchain::Channel(channel) => {
            xqua(
                home,
                ws,
                &["toolchain", "resolve", "--channel", &channel, "--json"],
            );
        }
        HostToolchain::Path(sysroot) => {
            let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref())
                .expect("escape sysroot path");
            fs::write(
                ws.join("rust-toolchain.toml"),
                format!("[toolchain]\npath = {escaped}\n"),
            )
            .expect("rust-toolchain.toml");
            xqua(home, ws, &["toolchain", "resolve", "--json"]);
        }
    }
    assert!(ws.join("xqua.lock").is_file(), "xqua.lock must be created");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_build_script_cannot_write_outside_out_dir() {
    let dir = unique("build-script");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\
         [build]\nsandbox = \"require\"\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    let leak = dir.join("leak");
    fs::create_dir_all(ws.join("src")).expect("src");
    let leak_lit = leak.display().to_string();
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"leak\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(ws.join("src/lib.rs"), "pub fn leak() {}\n").expect("lib");
    fs::write(
        ws.join("build.rs"),
        format!(
            "fn main() {{\n    \
             let err = std::fs::write({leak_lit:?}, b\"no\");\n    \
             assert!(err.is_err(), \"outside write must fail: {{err:?}}\");\n    \
             let out = std::env::var(\"OUT_DIR\").unwrap();\n    \
             std::fs::write(std::path::Path::new(&out).join(\"ok\"), b\"ok\").unwrap();\n\
             }}\n"
        ),
    )
    .expect("build.rs");
    fs::write(ws.join(".gitignore"), "/target\n").expect("gitignore");
    fs::write(
        ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 4\n\n\
         [[package]]\nname = \"leak\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    adopt_toolchain(&home, &ws);
    git(&ws, &["init", "-b", "main", "-q"]);
    git(&ws, &["add", "-A"]);
    git(
        &ws,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
    let built = output(&home, &ws, &["build", "--json"]);
    assert!(
        built.status.success(),
        "build script containment: {}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let built_json = json_stdout(&built);
    assert_enforced_sandbox(
        built_json["data"]["receipt"]["sandbox"]
            .as_str()
            .unwrap_or(""),
        &built_json,
    );
    assert!(!leak.exists(), "leak file");
}

/// A single package whose build script is `build_rs`, under
/// `sandbox = "require"`, with an adopted toolchain.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn script_package(dir: &Path, build_rs: &str) -> (PathBuf, PathBuf) {
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("home");
    fs::write(
        home.join("config.toml"),
        "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
         [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n[daemon]\nenabled = false\n\
         [build]\nsandbox = \"require\"\n",
    )
    .expect("config");
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).expect("src");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"scripted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(ws.join("src/lib.rs"), "pub fn scripted() {}\n").expect("lib");
    fs::write(ws.join("build.rs"), build_rs).expect("build.rs");
    fs::write(
        ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"scripted\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    adopt_toolchain(&home, &ws);
    (home, ws)
}

/// A build script formats code the way `bindgen` does: `RUSTFMT` first, then
/// `rustfmt` on `PATH`. The rustup proxy on `PATH` lives in the cargo home,
/// which stays closed, so `RUSTFMT` has to name the toolchain's own binary.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_build_script_runs_toolchain_rustfmt_while_cargo_home_and_ssh_stay_denied() {
    let dir = unique("script-rustfmt");
    let _ = fs::remove_dir_all(&dir);
    let user_home = dir.join("user-home");
    let secrets = [
        user_home.join(".ssh/id_ed25519"),
        user_home.join(".cargo/credentials.toml"),
    ];
    for secret in &secrets {
        fs::create_dir_all(secret.parent().unwrap()).expect("secret dir");
        fs::write(secret, "secret\n").expect("secret");
    }
    let proxy = user_home.join(".cargo/bin/rustfmt");
    fs::create_dir_all(proxy.parent().unwrap()).expect("proxy dir");
    fs::copy("/bin/sh", &proxy).expect("proxy");
    let build_rs = format!(
        r##"use std::io::Write;
use std::process::{{Command, Stdio}};
fn main() {{
    let proxy = Command::new({proxy:?}).args(["-c", "exit 0"]).status();
    assert!(proxy.is_err(), "the cargo home proxy must stay denied: {{proxy:?}}");
    for secret in {secrets:?} {{
        let read = std::fs::read(secret);
        assert!(read.is_err(), "{{secret}} must stay unreadable");
    }}
    let rustfmt = std::env::var("RUSTFMT").unwrap_or_else(|_| {proxy:?}.to_string());
    let mut child = Command::new(&rustfmt)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {{rustfmt}}: {{e}}"));
    child.stdin.take().unwrap().write_all(b"# [ link_name = \"x\" ] fn  f( ) {{ }}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{{rustfmt}}: {{out:?}}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("#[link_name = \"x\"]\nfn f() {{}}"), "{{text}}");
}}
"##,
        proxy = proxy.to_str().unwrap(),
        secrets = secrets.each_ref().map(|p| p.to_str().unwrap()),
    );
    let (home, ws) = script_package(&dir, &build_rs);
    // rustfmt searches upward for its config and must stop inside the package.
    fs::write(ws.join("rustfmt.toml"), "").expect("rustfmt.toml");
    // The rustup home must stay reachable once `HOME` moves.
    let rustup_home = std::env::var("RUSTUP_HOME")
        .unwrap_or_else(|_| format!("{}/.rustup", std::env::var("HOME").expect("HOME")));
    let built = command(&home, &ws)
        .args(["build", "--json"])
        .env("HOME", &user_home)
        .env("RUSTUP_HOME", rustup_home)
        .env("CARGO_HOME", user_home.join(".cargo"))
        .env("RUSTFMT", &proxy)
        .output()
        .expect("run xqua");
    assert!(
        built.status.success(),
        "{}{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );
    let body = json_stdout(&built);
    assert_enforced_sandbox(
        body["data"]["receipt"]["sandbox"].as_str().unwrap_or(""),
        &body,
    );
}

/// An SDK below `$HOME/.*` stays closed to the build script, and the build
/// says so: with the variable and the path, only when the script fails, and in
/// the receipt either way.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_dropped_sdk_root_is_reported_and_stays_denied() {
    let dir = unique("dropped-sdk");
    let _ = fs::remove_dir_all(&dir);
    let user_home = dir.join("user-home");
    let clang = user_home.join(".sdk/ndk/bin/clang");
    fs::create_dir_all(clang.parent().unwrap()).expect("sdk");
    fs::copy("/bin/sh", &clang).expect("clang");
    let build_rs = r#"fn main() {
    println!("cargo:rerun-if-changed=mode");
    let cc = std::env::var("CC").unwrap();
    let run = std::process::Command::new(&cc).args(["-c", "exit 0"]).status();
    assert!(run.is_err(), "the hidden SDK must stay denied: {run:?}");
    if std::fs::read_to_string("mode").unwrap() == "fail" {
        panic!("{cc}: {run:?}");
    }
}
"#;
    let (home, ws) = script_package(&dir, build_rs);
    let rustup_home = std::env::var("RUSTUP_HOME")
        .unwrap_or_else(|_| format!("{}/.rustup", std::env::var("HOME").expect("HOME")));
    let build = |mode: &str| {
        fs::write(ws.join("mode"), mode).expect("mode");
        let out = command(&home, &ws)
            .args(["build", "--json"])
            .env("HOME", &user_home)
            .env("RUSTUP_HOME", &rustup_home)
            .env("CC", &clang)
            .output()
            .expect("run xqua");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), json_stdout(&out), stderr)
    };
    let root = fs::canonicalize(user_home.join(".sdk/ndk")).expect("canonical root");
    let expected = serde_json::json!([
        {"variable": "CC", "path": root.to_str().unwrap(), "reason": "hidden_home"}
    ]);
    let dropped = |body: &Value| {
        body["data"]["receipt"]["units"]
            .as_array()
            .unwrap_or_else(|| panic!("units: {body}"))
            .iter()
            .find(|unit| unit["kind"] == "run")
            .unwrap_or_else(|| panic!("run unit: {body}"))["sandbox_dropped_roots"]
            .clone()
    };

    let (ok, body, stderr) = build("fail");
    assert!(!ok, "{body}");
    assert_eq!(dropped(&body), expected, "{body}");
    let note = format!("the sandbox denies {} (from CC)", root.display());
    assert!(stderr.contains(&note), "{stderr}");

    let (ok, body, stderr) = build("pass");
    assert!(ok, "{body}{stderr}");
    assert_eq!(dropped(&body), expected, "{body}");
    assert!(!stderr.contains("the sandbox denies"), "{stderr}");
}

/// A tracked directory may hold links to directories, as the
/// `/usr/lib/x86_64-linux-gnu` that `pkg-config` scripts search does. They are
/// followed, so a change behind the link causes a rebuild, and an unhashable
/// input is named.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_directory_link_in_a_tracked_directory_is_hashed_and_named_on_error() {
    use std::os::unix::fs::symlink;
    let dir = unique("dir-link");
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(
        &dir,
        r#"fn main() {
    println!("cargo:rerun-if-changed=assets");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={dir}/native");
}
"#,
    );
    fs::create_dir_all(ws.join("assets")).expect("assets");
    fs::create_dir_all(ws.join("shared/icons")).expect("shared");
    fs::write(ws.join("shared/icons/a.svg"), "one").expect("icon");
    symlink("../shared", ws.join("assets/shared")).expect("link");
    fs::create_dir_all(ws.join("native")).expect("native");
    fs::create_dir_all(ws.join("versions/1")).expect("versions");
    fs::write(ws.join("versions/1/data"), "one").expect("data");
    symlink("../versions/1", ws.join("native/current")).expect("link");
    // Whether the build script and the library were executed.
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let body = json_stdout(&xqua(&home, &ws, &["build", "--json"]));
        let units = body["data"]["receipt"]["units"].as_array().expect("units");
        ["run", "lib"].map(|kind| {
            let unit = units.iter().find(|unit| unit["kind"] == kind);
            !unit.expect("unit")["fresh"].as_bool().expect("fresh")
        })
    };
    assert_eq!(build(), [true, true]);
    assert_eq!(build(), [false, false], "unchanged targets must stay fresh");
    fs::write(ws.join("shared/icons/a.svg"), "two").expect("icon");
    assert!(build()[0], "a change behind the link must rerun the script");
    fs::write(ws.join("versions/1/data"), "two").expect("data");
    assert_eq!(build(), [false, true], "only the library searches `native`");

    symlink("looped", ws.join("assets/looped")).expect("looped link");
    let failed = output(&home, &ws, &["build", "--json"]);
    assert_eq!(failed.status.code(), Some(2));
    let text = String::from_utf8_lossy(&failed.stdout).into_owned();
    for part in ["engine.hash", "scripted 0.1.0 (", "assets/looped: "] {
        assert!(text.contains(part), "missing {part:?}: {text}");
    }
}

/// `cxx-build` links the package directory into `OUT_DIR`. The link is part of
/// the output, but the target directory behind it is not.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_link_to_the_package_in_out_dir_stays_fresh() {
    use std::os::unix::fs::symlink;
    let dir = unique("out-dir-link");
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(
        &dir,
        r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let link = out.join("crate/me");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(std::env::var("CARGO_MANIFEST_DIR").unwrap(), &link).unwrap();
}
"#,
    );
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        json_stdout(&xqua(&home, &ws, &["build", "--json"]))["data"]["receipt"]["units"].take()
    };
    let stale = |units: &Value| {
        let units = units.as_array().expect("units");
        units.iter().filter(|unit| unit["fresh"] != true).count()
    };
    assert_ne!(stale(&build()), 0);
    for _ in 0..2 {
        let units = build();
        assert_eq!(stale(&units), 0, "{units:#}");
    }
    let mut stack = vec![home.clone(), ws.clone()];
    let mut link = None;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir").flatten() {
            if entry.file_type().expect("type").is_dir() {
                stack.push(entry.path());
            } else if entry.path().ends_with("crate/me") {
                link = Some(entry.path());
            }
        }
    }
    let link = link.expect("the link in OUT_DIR");
    let parent = link.parent().unwrap();
    let mut mode = fs::metadata(parent).expect("mode").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o755);
    fs::set_permissions(parent, mode).expect("writable");
    fs::remove_file(&link).expect("remove link");
    symlink(ws.join("src"), &link).expect("retarget");
    let units = build();
    assert_ne!(
        stale(&units),
        0,
        "a retargeted link must be noticed: {units:#}"
    );
}

/// A dependency links `prebuilt/` into its `OUT_DIR` and declares it. Every way
/// a dependent can read through that link, or a regular file beside it, has to
/// notice a change. Both read patch modes run: a patch leaves out the engine
/// directories, so the keys have to notice a regular file in either mode.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_change_behind_a_link_in_out_dir_reaches_dependents() {
    for read_patch in ["off", "auto"] {
        check_out_dir_dependents(read_patch);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_out_dir_dependents(read_patch: &str) {
    let dir = unique(&format!("out-dir-dependents-{read_patch}"));
    let _ = fs::remove_dir_all(&dir);
    let (home, ws) = script_package(&dir, "fn main() {}\n");
    fs::remove_dir_all(ws.join("src")).expect("src");
    fs::remove_file(ws.join("build.rs")).expect("build.rs");
    let link_and = |rest: &str| {
        format!(
            r#"use std::{{env::var, fs, os::unix::fs::symlink}};
fn main() {{
    let out = var("OUT_DIR").unwrap();
    let dir = var("CARGO_MANIFEST_DIR").unwrap();
    {rest}
}}
"#
        )
    };
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"foo-sys\", \"mid-sys\", \"direct\", \"helper\", \"relay\", \"app\"]\nresolver = \"2\"\n"
                .to_string(),
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"direct\",\n \"foo-sys\",\n \"mid-sys\",\n \"relay\",\n]\n\n\
             [[package]]\nname = \"direct\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"foo-sys\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n\
             [[package]]\nname = \"mid-sys\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo-sys\",\n]\n\n\
             [[package]]\nname = \"relay\"\nversion = \"0.1.0\"\ndependencies = [\n \"helper\",\n]\n"
                .to_string(),
        ),
        (
            "foo-sys/Cargo.toml",
            "[package]\nname = \"foo-sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"foo\"\n"
                .to_string(),
        ),
        (
            "foo-sys/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=prebuilt");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    println!("cargo:rerun-if-changed=objects");
    let _ = fs::remove_file(format!("{out}/objects"));
    symlink(format!("{dir}/objects"), format!("{out}/objects")).unwrap();
    fs::copy(format!("{dir}/prebuilt/copied"), format!("{out}/copied")).unwrap();
    println!("cargo:rustc-link-search=native={out}/libs");
    println!("cargo:rustc-link-lib=static:-bundle=foo");
    println!("cargo:out={out}");"#,
            ),
        ),
        (
            "foo-sys/src/lib.rs",
            "pub const INCLUDED: &str = include_str!(concat!(env!(\"OUT_DIR\"), \"/libs/include\"));\n\
             extern \"C\" { fn foo() -> i32; }\npub fn native() -> i32 { unsafe { foo() } }\n"
                .to_string(),
        ),
        // Links into the `OUT_DIR` of `foo-sys` and passes that on.
        (
            "mid-sys/Cargo.toml",
            "[package]\nname = \"mid-sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"mid\"\n\
             [dependencies]\nfoo-sys = { path = \"../foo-sys\" }\n"
                .to_string(),
        ),
        (
            "mid-sys/build.rs",
            link_and(
                r#"let _ = dir;
    println!("cargo:rerun-if-changed=build.rs");
    let _ = fs::remove_file(format!("{out}/foo"));
    symlink(var("DEP_FOO_OUT").unwrap(), format!("{out}/foo")).unwrap();
    println!("cargo:out={out}");"#,
            ),
        ),
        ("mid-sys/src/lib.rs", String::new()),
        // Declares only its script, but searches the directory natively.
        (
            "direct/Cargo.toml",
            "[package]\nname = \"direct\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "direct/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=build.rs");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    println!("cargo:rustc-link-search=native={out}/libs");
    println!("cargo:rustc-link-lib=static:-bundle=bar");"#,
            ),
        ),
        (
            "direct/src/lib.rs",
            "extern \"C\" { fn bar() -> i32; }\npub fn native() -> i32 { unsafe { bar() } }\n"
                .to_string(),
        ),
        // A build-dependency that hands out its `OUT_DIR` as a path.
        (
            "helper/Cargo.toml",
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n".to_string(),
        ),
        (
            "helper/build.rs",
            link_and(
                r#"println!("cargo:rerun-if-changed=prebuilt");
    let _ = fs::remove_file(format!("{out}/libs"));
    symlink(format!("{dir}/prebuilt"), format!("{out}/libs")).unwrap();
    for name in ["file", "passed"] {
        fs::copy(format!("{dir}/prebuilt/{name}"), format!("{out}/{name}")).unwrap();
    }"#,
            ),
        ),
        (
            "helper/src/lib.rs",
            "pub fn dir() -> &'static str { env!(\"OUT_DIR\") }\n".to_string(),
        ),
        // Passes that path on without an output of its own.
        (
            "relay/Cargo.toml",
            "[package]\nname = \"relay\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"relay\"\n\
             [build-dependencies]\nhelper = { path = \"../helper\" }\n"
                .to_string(),
        ),
        (
            "relay/build.rs",
            r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:out={}", helper::dir());
    for (name, file) in [("BEHIND", "libs/behind"), ("FILE", "file")] {
        let value = std::fs::read_to_string(format!("{}/{file}", helper::dir())).unwrap();
        println!("cargo:rustc-env={name}={value}");
    }
}
"#
            .to_string(),
        ),
        (
            "relay/src/lib.rs",
            "pub const READ: [&str; 2] = [env!(\"BEHIND\"), env!(\"FILE\")];\n".to_string(),
        ),
        (
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\n\
             foo-sys = { path = \"../foo-sys\" }\nmid-sys = { path = \"../mid-sys\" }\ndirect = { path = \"../direct\" }\nrelay = { path = \"../relay\" }\n"
                .to_string(),
        ),
        (
            "app/build.rs",
            r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let foo = std::env::var("DEP_FOO_OUT").unwrap();
    let mid = std::env::var("DEP_MID_OUT").unwrap();
    let helper = std::env::var("DEP_RELAY_OUT").unwrap();
    for (name, path) in [
        ("LINKED", format!("{foo}/libs/linked")),
        ("COPIED", format!("{foo}/copied")),
        ("NESTED", format!("{mid}/foo/libs/nested")),
        ("PASSED", format!("{helper}/passed")),
        ("ONWARD", format!("{helper}/libs/onward")),
    ] {
        let value = std::fs::read_to_string(path).unwrap();
        println!("cargo:rustc-env={name}={value}");
    }
    println!("cargo:rustc-link-arg-bins={foo}/objects/arg.o");
}
"#
            .to_string(),
        ),
        (
            "app/src/main.rs",
            r#"extern "C" { fn arg() -> i32; }
fn main() {
    let arg = unsafe { arg() };
    let [behind, file] = relay::READ;
    print!(
        "lib={} arg={arg} include={} linked={} copied={} nested={} direct={} \
         behind={behind} file={file} passed={} onward={}",
        foo_sys::native(), foo_sys::INCLUDED, env!("LINKED"), env!("COPIED"), env!("NESTED"),
        direct::native(), env!("PASSED"), env!("ONWARD"),
    );
}
"#
            .to_string(),
        ),
    ];
    for (name, text) in files {
        let path = ws.join(name);
        fs::create_dir_all(path.parent().unwrap()).expect("dir");
        fs::write(path, text).expect("write");
    }
    let run = |program: &str, args: &[&str], cwd: &Path| {
        let status = Command::new(program).args(args).current_dir(cwd).status();
        assert!(status.expect(program).success(), "{program} {args:?}");
    };
    // One input: a file of `foo-sys` or `helper`, or `libbar.a` of `direct`.
    let write = |name: &str, value: u32| {
        let package = match name {
            "direct" => "direct",
            "behind" | "file" | "passed" | "onward" => "helper",
            _ => "foo-sys",
        };
        let sub = if name == "arg" { "objects" } else { "prebuilt" };
        let dir = ws.join(package).join(sub);
        fs::create_dir_all(&dir).expect("prebuilt");
        let symbol = match name {
            "lib" => "foo",
            "direct" => "bar",
            "arg" => "arg",
            _ => return fs::write(dir.join(name), value.to_string()).expect("value"),
        };
        let source = ws.join(format!("{symbol}.c"));
        let object = if name == "arg" {
            dir.join("arg.o")
        } else {
            ws.join(format!("{symbol}.o"))
        };
        let code = format!("int {symbol}(void) {{ return {value}; }}\n");
        fs::write(&source, code).expect("c");
        let object = object.to_str().expect("utf-8");
        let source = source.to_str().expect("utf-8");
        run("cc", &["-c", source, "-o", object], &dir);
        if name != "arg" {
            let archive = format!("lib{symbol}.a");
            let _ = fs::remove_file(dir.join(&archive));
            run("ar", &["rcs", &archive, object], &dir);
        }
    };
    let build = || {
        std::thread::sleep(std::time::Duration::from_millis(1200));
        xqua(&home, &ws, &["build", "--read-patch", read_patch, "--json"])
    };
    let mut want = [
        "lib", "arg", "include", "linked", "copied", "nested", "direct", "behind", "file",
        "passed", "onward",
    ]
    .map(|name| (name, 1));
    let check = |want: &[(&str, u32)], what: &str| {
        let out = Command::new(ws.join("target/debug/app")).output();
        let printed = String::from_utf8_lossy(&out.expect("app").stdout).into_owned();
        let want: Vec<String> = want.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(printed, want.join(" "), "{what}");
    };
    for (name, value) in want {
        write(name, value);
    }
    build();
    check(&want, "first build");
    let units = json_stdout(&build())["data"]["receipt"]["units"].take();
    let units = units.as_array().expect("units");
    assert!(units.iter().all(|unit| unit["fresh"] == true), "{units:#?}");
    // One file at a time, so that no other change can hide a stale one.
    let mut stale = Vec::new();
    for (name, value) in &mut want {
        *value = 2;
        write(name, 2);
        build();
        let out = Command::new(ws.join("target/debug/app")).output();
        let printed = String::from_utf8_lossy(&out.expect("app").stdout).into_owned();
        if !printed.contains(&format!("{name}=2")) {
            stale.push(*name);
        }
    }
    assert!(
        stale.is_empty(),
        "stale after a change (read patch {read_patch}): {stale:?}"
    );
    // Units restored from the shared store are keyed the same way.
    want[1].1 = 1;
    write("arg", 1);
    fs::remove_dir_all(home.join("build/engine")).expect("engine dirs");
    build();
    check(&want, "restored units");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rustup_tool_exists(toolchain: &str, tool: &str) -> bool {
    let Ok(output) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", toolchain, tool])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let resolved = String::from_utf8_lossy(&output.stdout).trim().to_string();
    !resolved.is_empty() && PathBuf::from(&resolved).is_file()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discover_cargo_fmt_toolchain() -> Option<String> {
    let output = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut candidates = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(name) = line.split(" (").next().map(str::trim) else {
            continue;
        };
        if name.is_empty() || candidates.iter().any(|seen| seen == name) {
            continue;
        }
        if rustup_tool_exists(name, "cargo-fmt") && rustup_tool_exists(name, "rustfmt") {
            candidates.push(name.to_string());
        }
    }
    candidates
        .iter()
        .find(|tc| tc.contains("nightly"))
        .or_else(|| candidates.first())
        .cloned()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_run_cargo_fmt_under_sandbox_require() {
    let Some(toolchain) = discover_cargo_fmt_toolchain() else {
        return;
    };
    let fx = fixture("cargo-fmt-sandbox");
    fs::create_dir_all(fx.worktree.join("src")).expect("src");
    fs::write(
        fx.worktree.join("Cargo.toml"),
        "[package]\nname = \"fmtcheck\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        fx.worktree.join("src/lib.rs"),
        "pub fn greet() -> &'static str {\n    \"ok\"\n}\n",
    )
    .expect("lib.rs");

    // 1. Ambient RUSTUP_TOOLCHAIN=<toolchain>
    let ambient = command(&fx.home, &fx.worktree)
        .env("RUSTUP_TOOLCHAIN", &toolchain)
        .args([
            "run",
            "--json",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--",
            "cargo",
            "fmt",
            "--all",
            "--",
            "--check",
        ])
        .output()
        .expect("run ambient cargo fmt");
    assert!(
        ambient.status.success(),
        "ambient RUSTUP_TOOLCHAIN={toolchain} cargo fmt failed: {}{}",
        String::from_utf8_lossy(&ambient.stdout),
        String::from_utf8_lossy(&ambient.stderr)
    );
    let ambient_json = json_stdout(&ambient);
    assert_enforced_sandbox(
        ambient_json["data"]["sandbox"].as_str().unwrap_or(""),
        &ambient_json,
    );

    // 2. Declared --env RUSTUP_TOOLCHAIN=<toolchain> (ambient removed)
    let declared_env = format!("RUSTUP_TOOLCHAIN={toolchain}");
    let declared = command(&fx.home, &fx.worktree)
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "run",
            "--json",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--env",
            &declared_env,
            "--",
            "cargo",
            "fmt",
            "--all",
            "--",
            "--check",
        ])
        .output()
        .expect("run declared cargo fmt");
    assert!(
        declared.status.success(),
        "declared --env RUSTUP_TOOLCHAIN={toolchain} cargo fmt failed: {}{}",
        String::from_utf8_lossy(&declared.stdout),
        String::from_utf8_lossy(&declared.stderr)
    );
    let declared_json = json_stdout(&declared);
    assert_enforced_sandbox(
        declared_json["data"]["sandbox"].as_str().unwrap_or(""),
        &declared_json,
    );

    // 3. Prove ~/.cargo (or a .cargo sibling proxy dir) remains unreadable under the sandbox
    let cargo_bin = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cargo/bin"))
        .filter(|p| p.is_dir());
    if let Some(cargo_bin) = cargo_bin {
        let probe = format!("ls {:?}", cargo_bin.display());
        let (denied, denied_json) =
            run_json(&fx, &["--sandbox", "require", "--", "sh", "-c", &probe]);
        assert!(
            !denied.status.success(),
            "~/.cargo/bin must remain unreadable under sandbox: {denied_json}"
        );
    }
}

#[cfg(target_os = "macos")]
fn discover_rustc() -> PathBuf {
    match discover_host_toolchain() {
        HostToolchain::Channel(channel) => {
            let out = Command::new("rustup")
                .env_remove("RUSTUP_TOOLCHAIN")
                .args(["which", "--toolchain", &channel, "rustc"])
                .output()
                .expect("rustup which rustc");
            assert!(out.status.success(), "rustup which rustc failed");
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
        HostToolchain::Path(sysroot) => sysroot.join("bin").join("rustc"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn test_macos_seatbelt_preserves_dyld_env_in_non_sip_binary() {
    let fx = fixture("macos-dyld");
    let src = fx.worktree.join("probe.rs");
    let bin = fx.worktree.join("probe-dyld");
    fs::write(
        &src,
        "fn main() {\n\
             println!(\n\
                 \"FB={} LP={}\",\n\
                 std::env::var(\"DYLD_FALLBACK_LIBRARY_PATH\").unwrap_or_default(),\n\
                 std::env::var(\"DYLD_LIBRARY_PATH\").unwrap_or_default()\n\
             );\n\
         }\n",
    )
    .expect("write probe.rs");
    let rustc = discover_rustc();
    let compiled = Command::new(&rustc)
        .args([src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("compile probe-dyld");
    assert!(
        compiled.status.success(),
        "rustc probe.rs failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let out = command(&fx.home, &fx.worktree)
        .args([
            "run",
            "--in",
            &fx.session,
            "--sandbox",
            "require",
            "--env",
            "DYLD_FALLBACK_LIBRARY_PATH=/tmp/xqua-dyld-fb",
            "--env",
            "DYLD_LIBRARY_PATH=/tmp/xqua-dyld-lp",
            "--",
            "./probe-dyld",
        ])
        .output()
        .expect("run probe-dyld");
    assert!(
        out.status.success(),
        "probe-dyld failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("FB=/tmp/xqua-dyld-fb LP=/tmp/xqua-dyld-lp"),
        "DYLD_* env was stripped: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        stderr.contains("sandbox=seatbelt-v1"),
        "expected seatbelt-v1 in stderr summary: {stderr:?}"
    );
}

#[cfg(target_os = "windows")]
mod windows_sandbox {
    use super::*;

    #[test]
    fn test_windows_auto_fallback_require_refusal_off_and_proof() {
        assert_eq!(xqua_os::WINDOWS_FALLBACK_LABEL, "windows-restricted-v2");
        let fx = fixture("win-sandbox");

        let (auto_out, auto_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "--version"]);
        assert!(auto_out.status.success(), "{auto_json}");
        assert_eq!(auto_json["ok"], true, "{auto_json}");
        assert_eq!(
            auto_json["data"]["sandbox"],
            xqua_os::WINDOWS_FALLBACK_LABEL,
            "{auto_json}"
        );
        assert_eq!(auto_json["data"]["replayed"], false, "{auto_json}");

        let records = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["evidence", "ls", "--session", &fx.session, "--json"],
        ));
        let action_id = records["data"]["records"]
            .as_array()
            .expect("evidence records")
            .iter()
            .find(|r| r["kind"] == "action")
            .and_then(|r| r["id"].as_str())
            .expect("action evidence id")
            .to_string();
        let shown = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["evidence", "show", &action_id, "--json"],
        ));
        let unverified = shown["data"]["body"]["proof"]["unverified"]
            .as_array()
            .expect("proof.unverified");
        assert!(
            unverified.iter().any(|v| v == "sandbox:unenforced"),
            "expected sandbox:unenforced in proof.unverified: {shown}"
        );

        let (req_out, req_json) = run_json(&fx, &["--sandbox", "require", "--", BIN, "--version"]);
        assert_eq!(req_out.status.code(), Some(2), "{req_json}");
        assert_eq!(req_json["ok"], false, "{req_json}");
        assert_eq!(
            req_json["error"]["code"], "sandbox.unsupported",
            "{req_json}"
        );

        let (off_out, off_json) = run_json(&fx, &["--sandbox", "off", "--", BIN, "--help"]);
        assert!(off_out.status.success(), "{off_json}");
        assert_eq!(off_json["data"]["sandbox"], "off", "{off_json}");
    }

    #[test]
    fn test_windows_replay_refuses_off_and_open_network() {
        let fx = fixture("win-replay");

        let (off_out, off_json) = run_json(&fx, &["--sandbox", "off", "--", BIN, "--help"]);
        assert!(off_out.status.success(), "{off_json}");
        assert_eq!(off_json["data"]["sandbox"], "off", "{off_json}");
        assert_eq!(off_json["data"]["replayed"], false, "{off_json}");

        let (auto_out, auto_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "--help"]);
        assert!(auto_out.status.success(), "{auto_json}");
        assert_eq!(auto_json["data"]["replayed"], false, "{auto_json}");
        assert_eq!(
            auto_json["data"]["sandbox"],
            xqua_os::WINDOWS_FALLBACK_LABEL,
            "{auto_json}"
        );

        let (open_out, open_json) =
            run_json(&fx, &["--network", "--sandbox", "auto", "--", BIN, "-V"]);
        assert!(open_out.status.success(), "{open_json}");
        assert_eq!(open_json["data"]["replayed"], false, "{open_json}");
        assert_eq!(open_json["data"]["network"], true, "{open_json}");

        let (closed_out, closed_json) = run_json(&fx, &["--sandbox", "auto", "--", BIN, "-V"]);
        assert!(closed_out.status.success(), "{closed_json}");
        assert_eq!(closed_json["data"]["replayed"], false, "{closed_json}");
        assert_eq!(closed_json["data"]["network"], false, "{closed_json}");
    }

    #[test]
    fn test_windows_run_env_clear_isolation() {
        let fx = fixture("win-env-clear");
        let out = command(&fx.home, &fx.worktree)
            .env("XQUA_HOST_SECRET_CANARY", "must-not-leak")
            .args([
                "run",
                "--in",
                &fx.session,
                "--sandbox",
                "auto",
                "--env",
                "XQUA_EXPLICIT_VAR=visible",
                "--",
                "cmd.exe",
                "/d",
                "/c",
                "set",
            ])
            .output()
            .expect("run cmd.exe set");
        assert!(
            out.status.success(),
            "cmd.exe set failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.lines().any(|line| line
                .trim()
                .eq_ignore_ascii_case("XQUA_EXPLICIT_VAR=visible")),
            "explicit --env missing under Windows sandbox: stdout={stdout:?}"
        );
        assert!(
            !stdout.contains("XQUA_HOST_SECRET_CANARY"),
            "host canary leaked into Windows sandboxed child: stdout={stdout:?}"
        );
        let expected_tag = format!("sandbox={}", xqua_os::WINDOWS_FALLBACK_LABEL);
        assert!(
            stderr.contains(&expected_tag),
            "expected {expected_tag} in stderr summary: {stderr:?}"
        );
    }
}
