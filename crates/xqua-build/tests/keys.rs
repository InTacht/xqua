//! Framed action key tests: platform and task split, tool identity through a
//! rustup proxy, and unambiguous vector framing.

use std::{collections::BTreeMap, fs, path::PathBuf, process::Command, sync::Mutex};

use xqua_build::{
    ActionSpec, Mount, RUSTUP_PROXIED_TOOLS, RelPath, ToolId, build_key, resolve_tool,
    resolve_tool_in_env,
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn path_env() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
}

fn rustup_proxy_path_env() -> String {
    let raw = path_env();
    let rustup_exe = format!("rustup{}", std::env::consts::EXE_SUFFIX);
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&raw).collect();
    if let Some(pos) = dirs.iter().position(|dir| dir.join(&rustup_exe).is_file())
        && pos > 0
    {
        let proxy_dir = dirs.remove(pos);
        dirs.insert(0, proxy_dir);
    }
    std::env::join_paths(dirs)
        .map(|joined| joined.to_string_lossy().into_owned())
        .unwrap_or(raw)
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

fn two_installed_toolchains(tools: &[&str]) -> (String, String) {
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
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(name) = line.split(" (").next().map(str::trim) else {
            continue;
        };
        if name.is_empty() || found.iter().any(|seen| seen == name) {
            continue;
        }
        if tools.iter().all(|tool| rustup_tool_exists(name, tool)) {
            found.push(name.to_string());
        }
    }
    assert!(
        found.len() >= 2,
        "need at least 2 installed rustup toolchains with {tools:?}, found {found:?}"
    );
    if let (Some(non_nightly), Some(nightly)) = (
        found.iter().find(|tc| !tc.contains("nightly")),
        found.iter().find(|tc| tc.contains("nightly")),
    ) {
        return (non_nightly.clone(), nightly.clone());
    }
    (found[0].clone(), found[1].clone())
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
    let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let original = std::env::var_os("RUSTUP_TOOLCHAIN");
    let path = rustup_proxy_path_env();
    let (first_tc, second_tc) = two_installed_toolchains(&["cargo"]);
    unsafe {
        std::env::set_var("RUSTUP_TOOLCHAIN", &first_tc);
    }
    let first = resolve_tool("cargo", &path);
    unsafe {
        std::env::set_var("RUSTUP_TOOLCHAIN", &second_tc);
    }
    let second = resolve_tool("cargo", &path);
    match original {
        Some(value) => unsafe { std::env::set_var("RUSTUP_TOOLCHAIN", value) },
        None => unsafe { std::env::remove_var("RUSTUP_TOOLCHAIN") },
    }
    drop(guard);
    let first = first.unwrap_or_else(|e| panic!("cargo resolves for {first_tc}: {e}"));
    let second = second.unwrap_or_else(|e| panic!("cargo resolves for {second_tc}: {e}"));

    assert_ne!(
        first.tool_path, second.tool_path,
        "rustup selects a real toolchain path"
    );
    assert_ne!(first, second, "switching the toolchain changes ToolId");
    assert_ne!(
        build_key(&spec(first, &["cargo", "-V"]), "/bin")
            .unwrap()
            .key,
        build_key(&spec(second, &["cargo", "-V"]), "/bin")
            .unwrap()
            .key,
        "switching the toolchain changes the action key"
    );
}

#[test]
fn test_resolve_tool_rustfmt_and_declared_rustup_toolchain() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    let path = rustup_proxy_path_env();
    let (first_tc, second_tc) = two_installed_toolchains(&["rustfmt", "cargo"]);
    let mut first_env = BTreeMap::new();
    first_env.insert("RUSTUP_TOOLCHAIN".to_string(), first_tc.clone());
    let mut second_env = BTreeMap::new();
    second_env.insert("RUSTUP_TOOLCHAIN".to_string(), second_tc.clone());

    let first_fmt = resolve_tool_in_env("rustfmt", &path, &first_env)
        .unwrap_or_else(|e| panic!("rustfmt resolves for {first_tc}: {e}"));
    let second_fmt = resolve_tool_in_env("rustfmt", &path, &second_env)
        .unwrap_or_else(|e| panic!("rustfmt resolves for {second_tc}: {e}"));
    assert_ne!(
        first_fmt.tool_path, second_fmt.tool_path,
        "declared RUSTUP_TOOLCHAIN selects distinct rustfmt toolchains"
    );
    assert_ne!(
        first_fmt, second_fmt,
        "distinct rustfmt toolchains produce distinct ToolIds"
    );
    if first_tc.contains("nightly") != second_tc.contains("nightly") {
        assert_ne!(
            first_fmt.version_hash, second_fmt.version_hash,
            "distinct rustfmt toolchains carry distinct version hashes"
        );
    }

    let first_cargo = resolve_tool_in_env("cargo", &path, &first_env)
        .unwrap_or_else(|e| panic!("cargo resolves for {first_tc}: {e}"));
    let second_cargo = resolve_tool_in_env("cargo", &path, &second_env)
        .unwrap_or_else(|e| panic!("cargo resolves for {second_tc}: {e}"));
    assert_ne!(
        first_cargo.tool_path, second_cargo.tool_path,
        "declared RUSTUP_TOOLCHAIN selects distinct cargo toolchains"
    );
    assert_ne!(
        first_cargo, second_cargo,
        "distinct cargo toolchains produce distinct ToolIds"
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
fn test_rustup_proxy_beside_rustup_with_distinct_bytes() {
    // Homebrew on macOS installs rustup and its proxies side by side with
    // distinct file hashes (e.g. separate Mach-O ad-hoc signatures).
    let dir = scratch("rustup-homebrew-proxy");
    let rustup = dir.join("rustup");
    fs::write(&rustup, "#!/bin/sh\nexit 1\n").expect("write rustup");
    set_executable(&rustup);
    let cargo = dir.join("cargo");
    fs::write(&cargo, "#!/bin/sh\n# distinct bytes\nexit 0\n").expect("write cargo");
    set_executable(&cargo);
    let path = dir.to_string_lossy().into_owned();
    let error = resolve_tool("cargo", &path)
        .expect_err("cargo beside rustup must be treated as a proxy even with distinct bytes");
    assert_eq!(error.code, "tool.unresolved");
}

#[cfg(unix)]
#[test]
fn test_rustup_proxy_with_distinct_bytes_resolves_through_rustup_which() {
    let dir = scratch("rustup-homebrew-resolve");
    let proxy_dir = dir.join("cellar-bin");
    let tc_dir = dir.join("toolchain-bin");
    fs::create_dir_all(&proxy_dir).expect("proxy dir");
    fs::create_dir_all(&tc_dir).expect("tc dir");

    let real_cargo = tc_dir.join("cargo");
    fs::write(&real_cargo, "#!/bin/sh\necho 'cargo 1.97.1 (stub)'\n").expect("real cargo");
    set_executable(&real_cargo);

    let rustup = proxy_dir.join("rustup");
    fs::write(
        &rustup,
        format!("#!/bin/sh\necho '{}'\n", real_cargo.display()),
    )
    .expect("rustup stub");
    set_executable(&rustup);

    let proxy_cargo = proxy_dir.join("cargo");
    fs::write(
        &proxy_cargo,
        "#!/bin/sh\n# different binary bytes\nexit 0\n",
    )
    .expect("proxy cargo");
    set_executable(&proxy_cargo);

    let path = proxy_dir.to_string_lossy().into_owned();
    let resolved = resolve_tool("cargo", &path).expect("resolves through rustup which");
    assert_eq!(resolved.tool_path, real_cargo);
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
