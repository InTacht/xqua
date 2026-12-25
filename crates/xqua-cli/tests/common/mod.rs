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
        .env_remove("XQUA_TEST_DEV_KILL_AFTER");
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
