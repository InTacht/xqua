//! Framed action key tests: platform and task split, tool identity through a
//! rustup proxy, and unambiguous vector framing.

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Mutex};

use xqua_build::{
    ActionSpec, Mount, RUSTUP_PROXIED_TOOLS, RelPath, ToolId, build_key, resolve_tool,
    resolve_tool_in_env,
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn path_env() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
}

fn spec(tool: ToolId, argv: &[&str]) -> ActionSpec {
    ActionSpec {
        tool,
        argv: argv.iter().map(|arg| arg.to_string()).collect(),
        cwd: RelPath::parse(".").unwrap(),
        inputs: BTreeMap::new(),
        env: BTreeMap::new(),
        host: "host-a".to_string(),
        target: "target-a".to_string(),
        outputs: Vec::new(),
    }
}

fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

#[test]
fn test_action_key_platform_split() {
    let tool = resolve_tool("sh", &path_env()).expect("sh resolves");
    let base = spec(tool, &["sh", "-c", "true"]);
    let left = build_key(&base, "/usr/bin:/bin").expect("key");
    let mut changed = base.clone();
    changed.host = "host-b".to_string();
    let right = build_key(&changed, "/usr/bin:/bin").expect("key");
    assert_eq!(
        left.task_key, right.task_key,
        "a host change is platform only"
    );
    assert_ne!(left.platform_key, right.platform_key);
    assert_ne!(left.key, right.key);

    let mut path_changed = base.clone();
    path_changed.env.clear();
    let a = build_key(&base, "/usr/bin:/bin").expect("key");
    let b = build_key(&path_changed, "/opt/bin:/bin").expect("key");
    assert_ne!(a.platform_key, b.platform_key, "PATH is platform");
    assert_eq!(a.task_key, b.task_key, "PATH is not task");
}

#[test]
fn test_action_key_task_change() {
    let tool = resolve_tool("sh", &path_env()).expect("sh resolves");
    let left = build_key(&spec(tool.clone(), &["sh", "-c", "true"]), "/bin").expect("key");
    let right = build_key(&spec(tool, &["sh", "-c", "false"]), "/bin").expect("key");
    assert_eq!(left.platform_key, right.platform_key, "argv is task only");
    assert_ne!(left.task_key, right.task_key);
    assert_ne!(left.key, right.key);
}

#[test]
fn test_action_key_vector_framing() {
    let tool = resolve_tool("sh", &path_env()).expect("sh resolves");
    let base = spec(tool.clone(), &["a", "b"]);
    let first = build_key(&base, "/bin").expect("key");
    let second = build_key(&base, "/bin").expect("key");
    assert_eq!(first.key, second.key, "the same spec keys identically");

    // An element boundary cannot be forged by embedding a separator.
    let split = spec(tool.clone(), &["a", "b"]);
    let joined = spec(tool, &["a\0b"]);
    assert_ne!(
        build_key(&split, "/bin").unwrap().task_key,
        build_key(&joined, "/bin").unwrap().task_key,
        "framing keeps vectors unambiguous"
    );

    // Input mounts are sorted, so insertion order does not change the key.
    let mut with_input = spec(resolve_tool("sh", &path_env()).unwrap(), &["sh"]);
    with_input.inputs.insert(
        Mount::parse("a").unwrap(),
        xqua_cas::TreeHash::parse("1".repeat(64)).unwrap(),
    );
    let mut reversed = with_input.clone();
    let tree = reversed.inputs.remove(&Mount::parse("a").unwrap()).unwrap();
    reversed.inputs.insert(Mount::parse("a").unwrap(), tree);
    assert_eq!(
        build_key(&with_input, "/bin").unwrap().key,
        build_key(&reversed, "/bin").unwrap().key
    );
}

#[test]
fn test_action_key_toolchain_switch() {
    let _guard = ENV_LOCK.lock().unwrap();
    let original = std::env::var_os("RUSTUP_TOOLCHAIN");
    let path = path_env();
    // Both toolchains are installed on the build host and in CI.
    unsafe {
        std::env::set_var("RUSTUP_TOOLCHAIN", "stable");
    }
    let stable = resolve_tool("cargo", &path).expect("stable cargo resolves");
    unsafe {
        std::env::set_var("RUSTUP_TOOLCHAIN", "nightly");
    }
    let nightly = resolve_tool("cargo", &path).expect("nightly cargo resolves");
    match original {
        Some(value) => unsafe { std::env::set_var("RUSTUP_TOOLCHAIN", value) },
        None => unsafe { std::env::remove_var("RUSTUP_TOOLCHAIN") },
    }

    assert_ne!(
        stable.tool_path, nightly.tool_path,
        "rustup selects a real toolchain path"
    );
    assert_ne!(
        build_key(&spec(stable, &["cargo", "-V"]), "/bin")
            .unwrap()
            .key,
        build_key(&spec(nightly, &["cargo", "-V"]), "/bin")
            .unwrap()
            .key,
        "switching the toolchain changes the action key"
    );
}

#[test]
fn test_resolve_tool_rustfmt_and_declared_rustup_toolchain() {
    let _guard = ENV_LOCK.lock().unwrap();
    for expected in [
        "cargo",
        "rustc",
        "rustdoc",
        "rustfmt",
        "cargo-fmt",
        "clippy-driver",
        "cargo-clippy",
    ] {
        assert!(
            RUSTUP_PROXIED_TOOLS.contains(&expected),
            "missing rustup proxied tool {expected}"
        );
    }
    let path = path_env();
    let mut stable_env = BTreeMap::new();
    stable_env.insert("RUSTUP_TOOLCHAIN".to_string(), "stable".to_string());
    let mut nightly_env = BTreeMap::new();
    nightly_env.insert("RUSTUP_TOOLCHAIN".to_string(), "nightly".to_string());

    let stable_fmt =
        resolve_tool_in_env("rustfmt", &path, &stable_env).expect("stable rustfmt resolves");
    let nightly_fmt =
        resolve_tool_in_env("rustfmt", &path, &nightly_env).expect("nightly rustfmt resolves");
    assert_ne!(
        stable_fmt.tool_path, nightly_fmt.tool_path,
        "declared RUSTUP_TOOLCHAIN selects distinct rustfmt toolchains"
    );
    assert_ne!(
        stable_fmt.version_hash, nightly_fmt.version_hash,
        "distinct rustfmt toolchains carry distinct version hashes"
    );

    let stable_cargo =
        resolve_tool_in_env("cargo", &path, &stable_env).expect("stable cargo resolves");
    let nightly_cargo =
        resolve_tool_in_env("cargo", &path, &nightly_env).expect("nightly cargo resolves");
    assert_ne!(
        stable_cargo.tool_path, nightly_cargo.tool_path,
        "declared RUSTUP_TOOLCHAIN selects distinct cargo toolchains"
    );
}

#[test]
fn test_unresolvable_rustup_proxy_is_refused() {
    let dir = scratch("rustup-broken");
    let rustup = dir.join("rustup");
    fs::write(&rustup, "#!/bin/sh\nexit 1\n").expect("write rustup");
    set_executable(&rustup);
    // A byte-identical copy is detected as the rustup proxy it shadows.
    let cargo = dir.join("cargo");
    fs::copy(&rustup, &cargo).expect("copy cargo");
    set_executable(&cargo);
    let path = dir.to_string_lossy().into_owned();
    let error = resolve_tool("cargo", &path)
        .expect_err("a rustup proxy that cannot be resolved must be refused");
    assert_eq!(error.code, "tool.unresolved");
}

#[test]
fn test_action_key_tool_replace() {
    let dir = scratch("tool-replace");
    let script = dir.join("mytool");
    fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write");
    set_executable(&script);
    let path = dir.to_string_lossy().into_owned();
    let first = resolve_tool("mytool", &path).expect("first tool");
    fs::write(&script, "#!/bin/sh\nexit 1\n").expect("rewrite");
    set_executable(&script);
    let second = resolve_tool("mytool", &path).expect("second tool");
    assert_ne!(
        first.file_hash, second.file_hash,
        "replacing the binary changes its hash"
    );
    assert_ne!(
        build_key(&spec(first, &["mytool"]), &path).unwrap().key,
        build_key(&spec(second, &["mytool"]), &path).unwrap().key,
        "replacing the binary changes the action key"
    );
}

#[cfg(unix)]
fn set_executable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path).expect("meta").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod");
}

#[cfg(not(unix))]
fn set_executable(_path: &std::path::Path) {}
