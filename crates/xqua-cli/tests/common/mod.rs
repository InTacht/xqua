//! Shared integration test helpers for `xqua-cli` test binaries.

#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

pub const BIN: &str = env!("CARGO_BIN_EXE_xqua");

pub fn git_null_config() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

pub fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", git_null_config())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER")
        .env_remove("XQUA_TEST_LOCAL_UNITS")
        .env_remove("XQUA_TEST_NO_BARRIER")
        .env_remove("XQUA_TEST_BOOT_ID")
        .env_remove("XQUA_TEST_FAIL_UNIT")
        .env_remove("XQUA_TEST_INCR_KILL");
    cmd
}

pub fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

pub fn ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

pub fn ok_json(output: &Output, what: &str) -> Value {
    ok(output, what);
    json_out(output)
}

pub fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, text).expect("write file");
}

pub fn fresh_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create home dir");
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    home
}

pub fn git_out(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", git_null_config())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .env("LC_ALL", "C")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed in {}: {}",
        cwd.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

pub fn git(cwd: &Path, args: &[&str]) {
    let _ = git_out(cwd, args);
}

pub fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(cwd, &["commit", "-q", "-m", message]);
}

/// Lines for a stand-in tool that `xqua test` runs. They check that the tool runs as a
/// test suite, start an `xqua check` in the same checkout, and wait for `ctl/go`.
pub fn hold_as_suite(home: &Path, ws: &Path, ctl: &Path, eco: &str) -> String {
    let (home, ws, ctl) = (home.display(), ws.display(), ctl.display());
    format!(
        "[ \"$XQUA_IN_SUITE\" = 1 ] || exit 9\n[ -z \"$XQUA_LOCK_WAIT\" ] || exit 8\n\
         (cd {ws} && XQUA_HOME={home} {BIN} --lock-timeout 2 check --eco {eco} --sandbox off --read-patch off) >{ctl}/nested 2>&1\n\
         touch {ctl}/held\nwhile [ ! -e {ctl}/go ]; do sleep 0.05; done\n"
    )
}

/// Beside an `xqua test` that runs [`hold_as_suite`], a second command waits as long as
/// `XQUA_LOCK_WAIT` says, for every lock that the first one keeps.
pub fn second_command_waits_as_told(home: &Path, ws: &Path, ctl: &Path, eco: &str) {
    use std::time::{Duration, Instant};
    fs::create_dir_all(ctl).expect("ctl");
    let args = |verb| {
        [
            verb,
            "--eco",
            eco,
            "--sandbox",
            "off",
            "--read-patch",
            "off",
        ]
    };
    let first = command(home, ws)
        .args(args("test"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start xqua test");
    let end = Instant::now() + Duration::from_secs(60);
    while !ctl.join("held").exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let start = Instant::now();
    let second = command(home, ws)
        .env("XQUA_LOCK_WAIT", "1")
        .args(args("check"))
        .output()
        .expect("run xqua check");
    let took = start.elapsed();
    write(&ctl.join("go"), "");
    ok(&first.wait_with_output().expect("wait"), "xqua test");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert_eq!(second.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("Blocking waiting"), "{stderr}");
    assert!(took < Duration::from_secs(30), "{took:?}: {stderr}");
    if cfg!(target_os = "linux") {
        assert!(stderr.contains("xqua test (process "), "{stderr}");
        let nested = fs::read_to_string(ctl.join("nested")).expect("nested");
        assert!(nested.contains("started this command"), "{nested}");
    }
}

/// Append `text` to the `config.toml` of `home`.
pub fn append_config(home: &Path, text: &str) {
    let config = home.join("config.toml");
    let old = fs::read_to_string(&config).unwrap_or_default();
    write(&config, &format!("{old}\n{text}\n"));
}

/// The directory as an entry in `config.toml` has to name it.
pub fn canonical(dir: &Path) -> PathBuf {
    xqua_os::simplify_windows_verbatim(fs::canonicalize(dir).expect("canonical directory"))
}

/// Allow what `lists` names to the `xqua.toml` in `workspace`, for example
/// `sandbox_off = ["build"]`.
pub fn allow(home: &Path, workspace: &Path, lists: &str) {
    let root = serde_json::json!(canonical(workspace));
    append_config(home, &format!("[[grants]]\nworkspace = {root}\n{lists}"));
}

/// The entry that an error tells the user to add.
pub fn printed_entry(error: &Value) -> String {
    let message = error["error"]["message"].as_str().expect("message");
    message[message.find("[[grants]]").expect("entry")..].to_string()
}

/// An `xqua.toml` table for the task `name`. `extra` holds further keys.
pub fn task(name: &str, argv: &[&str], extra: &str) -> String {
    let argv = serde_json::json!(argv);
    format!("\n[[tasks]]\nname = \"{name}\"\nargv = {argv}\n{extra}\n")
}

/// The first JSON value in the output of a command that prints more after it.
pub fn first_json(output: &Output) -> Value {
    serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .next()
        .and_then(Result::ok)
        .unwrap_or_else(|| {
            panic!(
                "no JSON in stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
}

/// Every crate directory `<home>/build/vendor/c/<crate id>`, with the package
/// directory in it.
pub fn crate_dirs(home: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(home.join("build/vendor/c"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let top = entry.path();
        let package = fs::read_dir(&top)
            .expect("crate dir")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.is_dir())
            .expect("package dir");
        out.push((top, package));
    }
    out.sort();
    out
}

/// The package directory of the only crate `<name>-<version>`.
pub fn crate_dir(home: &Path, package: &str) -> PathBuf {
    let mut found: Vec<PathBuf> = crate_dirs(home)
        .into_iter()
        .map(|(_, dir)| dir)
        .filter(|dir| dir.ends_with(package))
        .collect();
    assert_eq!(found.len(), 1, "one {package} in {found:?}");
    found.remove(0)
}

/// A directory source for stock cargo with every crate of `home`.
pub fn cargo_source(home: &Path, dest: &Path) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).expect("mkdir");
        for entry in fs::read_dir(from).expect("read dir").flatten() {
            let to = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy(&entry.path(), &to);
            } else {
                fs::copy(entry.path(), &to).expect("copy");
            }
        }
    }
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest).expect("mkdir");
    for (top, package) in crate_dirs(home) {
        let to = dest.join(package.file_name().expect("name"));
        copy(&package, &to);
        let marker: Value =
            serde_json::from_slice(&fs::read(top.join(".xqua-crate.json")).expect("marker"))
                .expect("marker JSON");
        let checksum = serde_json::json!({"files": {}, "package": marker["checksum"]});
        fs::write(to.join(".cargo-checksum.json"), checksum.to_string()).expect("checksum");
    }
    fs::canonicalize(dest).expect("source")
}
