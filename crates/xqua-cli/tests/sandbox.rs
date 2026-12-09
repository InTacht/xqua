//! Live Linux Landlock checks for `xqua run` and a build script.

use std::{
    fs,
    net::TcpListener,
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
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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

#[cfg(target_os = "linux")]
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
    assert!(
        data["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{data}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_run_tcp_policy() {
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
    assert!(
        denied_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{denied_json}"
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

#[cfg(target_os = "linux")]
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
    assert!(
        again_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{again_json}"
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

#[cfg(target_os = "linux")]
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
    let status = Command::new("cargo")
        .current_dir(&ws)
        .args(["generate-lockfile"])
        .status()
        .expect("cargo");
    assert!(status.success(), "generate-lockfile");
    xqua(&home, &ws, &["toolchain", "resolve", "--channel", "stable"]);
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
    assert!(!leak.exists(), "leak file");
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn discover_cargo_fmt_toolchain() -> String {
    let output = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        .expect("rustup toolchain list");
    assert!(
        output.status.success(),
        "rustup toolchain list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
        .expect("at least one installed rustup toolchain must provide cargo-fmt and rustfmt")
}

#[cfg(target_os = "linux")]
#[test]
fn test_run_cargo_fmt_under_landlock_require() {
    let toolchain = discover_cargo_fmt_toolchain();
    let fx = fixture("cargo-fmt-landlock");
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
    assert!(
        ambient_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{ambient_json}"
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
    assert!(
        declared_json["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v"),
        "{declared_json}"
    );

    // 3. Prove ~/.cargo (or a .cargo sibling proxy dir) remains unreadable under Landlock
    let cargo_bin = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cargo/bin"))
        .filter(|p| p.is_dir());
    if let Some(cargo_bin) = cargo_bin {
        let probe = format!("ls {:?}", cargo_bin.display());
        let (denied, denied_json) =
            run_json(&fx, &["--sandbox", "require", "--", "sh", "-c", &probe]);
        assert!(
            !denied.status.success(),
            "~/.cargo/bin must remain unreadable under Landlock: {denied_json}"
        );
    }
}
