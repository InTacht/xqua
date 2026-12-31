//! Cross-platform integration tests for `[capabilities]` profiles, static
//! polyglot capability scanning, runtime enforcement, MCP dispatch, config
//! weakening detection, and gate integration.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn xqua_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xqua")
}

fn run_xqua(home: &Path, dir: &Path, args: &[&str]) -> (i32, Value, String) {
    run_xqua_with_env(home, dir, args, &[])
}

fn run_xqua_with_env(
    home: &Path,
    dir: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (i32, Value, String) {
    let mut cmd = Command::new(xqua_bin());
    cmd.current_dir(dir)
        .env("XQUA_HOME", home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.args(args).output().expect("run xqua");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        json!({
            "_raw_stdout": stdout,
            "_raw_stderr": stderr,
        })
    });
    (code, parsed, stderr)
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args(args)
        .status()
        .expect("git");
    assert!(status.success(), "git {:?} failed", args);
}

fn discover_rust_channel() -> String {
    if let Ok(val) = std::env::var("RUSTUP_TOOLCHAIN") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["toolchain", "list"])
        .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(name) = line.split_whitespace().next()
                && line.contains("(default)")
            {
                return name.to_string();
            }
        }
        if let Some(first) = stdout
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().next())
        {
            return first.to_string();
        }
    }
    "stable".to_string()
}

fn mcp_call_capabilities_check(home: &Path, dir: &Path, profile: Option<&str>) -> Value {
    let mut child = Command::new(xqua_bin())
        .current_dir(dir)
        .env("XQUA_HOME", home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .args(["mcp", "--cwd", &dir.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xqua mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0.1" }
        }
    });
    writeln!(stdin, "{init_req}").unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();

    let mut args = json!({
        "op": "capabilities_check",
        "cwd": dir.to_string_lossy(),
    });
    if let Some(p) = profile {
        args["profile"] = json!(p);
    }
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "xqua_intel",
            "arguments": args,
        }
    });
    writeln!(stdin, "{call_req}").unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    line.clear();
    reader.read_line(&mut line).unwrap();
    let _ = child.wait();
    serde_json::from_str(&line).expect("mcp response json")
}

#[test]
fn static_polyglot_capabilities_list_and_mcp() {
    let tmp = xqua_test_support::scratch("cap-static");
    let home = tmp.join("home");
    let repo = tmp.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("js")).unwrap();
    fs::create_dir_all(repo.join("py")).unwrap();
    fs::create_dir_all(repo.join("go")).unwrap();

    git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"capdemo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"
use std::time::Duration;

pub fn target_os() -> &'static str {
    let _d = Duration::from_millis(5);
    std::env::consts::OS
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_only_fs_is_exempt() {
        let _ = std::fs::metadata("Cargo.toml");
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/net_mod.rs"),
        "pub fn pure_num() -> i32 { 7 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("js/pure.ts"),
        "export function add(a: number, b: number) { return a + b; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("py/pure.py"),
        "def mul(a: int, b: int) -> int:\n    return a * b\n",
    )
    .unwrap();
    fs::write(
        repo.join("go/pure.go"),
        "package pure\nimport \"net/url\"\nfunc Parse(s string) (*url.URL, error) { return url.Parse(s) }\n",
    )
    .unwrap();
    fs::write(
        repo.join("xqua.toml"),
        r#"
[workspace]
schema = 1
name = "capdemo"
members = []

[capabilities]
enforce = "deny"

[[capabilities.profiles]]
name = "pure"
allow = []
paths = ["src/**", "js/**", "py/**", "go/**"]

[[capabilities.profiles]]
name = "net_only"
allow = ["net"]
paths = ["src/net_mod.rs"]
"#,
    )
    .unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init pure"]);

    let (code, list_out, stderr) = run_xqua(&home, &repo, &["capabilities", "list", "--json"]);
    assert_eq!(code, 0, "list failed: {stderr} {list_out}");
    assert_eq!(list_out["data"]["enforce"], "deny");
    assert_eq!(list_out["data"]["profiles"].as_array().unwrap().len(), 2);
    let posture = list_out["data"]["runtime_posture"].as_str().unwrap();
    if cfg!(windows) {
        assert_eq!(posture, "degraded");
    } else {
        assert!(posture == "enforced" || posture == "degraded");
    }

    let (code, check_out, stderr) = run_xqua(&home, &repo, &["capabilities", "check", "--json"]);
    assert_eq!(code, 0, "pure check failed: {stderr} {check_out}");
    assert_eq!(check_out["data"]["verdict"], "pass");
    assert!(check_out["data"].get("findings").is_none());

    let (code, unknown_out, _) = run_xqua(
        &home,
        &repo,
        &["capabilities", "check", "--profile", "missing", "--json"],
    );
    assert_ne!(code, 0);
    assert_eq!(
        unknown_out["error"]["code"],
        "workspace.unknown_capability_profile"
    );

    let mcp_resp = mcp_call_capabilities_check(&home, &repo, None);
    assert_eq!(mcp_resp["result"]["isError"], false, "mcp: {mcp_resp}");
    assert_eq!(
        mcp_resp["result"]["structuredContent"]["data"]["verdict"],
        "pass"
    );

    // Introduce capability violations across Rust (multi-profile), TS, Python, Go.
    fs::write(
        repo.join("src/net_mod.rs"),
        "pub fn read_it() { let _ = std::fs::read_to_string(\"x\"); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("js/bad.ts"),
        "export async function g() { return fetch(\"https://example.com\"); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("py/bad.py"),
        "import subprocess\ndef run():\n    return subprocess.run([\"echo\"])\n",
    )
    .unwrap();
    fs::write(
        repo.join("go/bad.go"),
        "package pure\nimport \"os/exec\"\nfunc Run() { _ = exec.Command(\"echo\") }\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add violations"]);

    let (code, fail_out, _) = run_xqua(&home, &repo, &["capabilities", "check", "--json"]);
    assert_ne!(code, 0);
    assert_eq!(fail_out["error"]["code"], "capabilities.violation");

    // Unparsed .rs file fails closed under enforce = "deny".
    fs::write(repo.join("src/broken.rs"), "pub fn broken( {\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add unparsed"]);
    let (code, unparsed_out, _) = run_xqua(&home, &repo, &["capabilities", "check", "--json"]);
    assert_ne!(code, 0);
    assert_eq!(unparsed_out["error"]["code"], "capabilities.violation");
}

#[test]
fn runtime_capability_profile_virtual_clock_env_and_cache_invalidation() {
    let tmp = xqua_test_support::scratch("cap-runtime");
    let home = tmp.join("home");
    let repo = tmp.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"caprt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"caprt\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{}\"\n", discover_rust_channel()),
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "/target\n").unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"
#[cfg(test)]
mod tests {
    #[test]
    fn verify_runtime_capabilities() {
        let clock = std::env::var("XQUA_VIRTUAL_CLOCK_MS").expect("virtual clock");
        let mode = std::env::var("XQUA_DEMO_MODE").expect("env override");
        if mode == "alpha" {
            assert_eq!(clock, "1700000000000");
        } else if mode == "beta" {
            assert_eq!(clock, "1800000000000");
        } else {
            panic!("unexpected mode: {mode}");
        }
        assert!(
            std::env::var("XQUA_AMBIENT_SECRET").is_err(),
            "ambient secret must be stripped under !allow_env"
        );
        if std::env::var("XQUA_EXPECT_ENFORCED_FS").as_deref() == Ok("1") {
            let write_res = std::fs::write("should_not_write.txt", "nope");
            assert!(
                write_res.is_err(),
                "workspace write should be denied under !allow_fs"
            );
        }
        if std::env::var("XQUA_EXPECT_ENFORCED_NET").as_deref() == Ok("1") {
            let net_res = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([192, 0, 2, 1], 80)),
                std::time::Duration::from_millis(200),
            );
            assert!(
                net_res.is_err(),
                "external network connect should be denied under !allow_net"
            );
        }
    }
}
"#,
    )
    .unwrap();
    let base_toml = r#"
[workspace]
schema = 1
name = "caprt"
members = []

[capabilities]
enforce = "off"

[[capabilities.profiles]]
name = "sim_a"
allow = []
paths = ["src/**"]
virtual_clock_ms = 1700000000000
env_overrides = { XQUA_DEMO_MODE = "alpha" }

[[capabilities.profiles]]
name = "sim_b"
allow = []
paths = ["src/**"]
virtual_clock_ms = 1800000000000
env_overrides = { XQUA_DEMO_MODE = "beta" }
"#;
    fs::write(repo.join("xqua.toml"), base_toml).unwrap();
    let (_, list_out, _) = run_xqua(&home, &repo, &["capabilities", "list", "--json"]);
    let posture = list_out["data"]["runtime_posture"].as_str().unwrap_or("");
    let backend = list_out["data"]["sandbox_backend"].as_str().unwrap_or("");
    let expect_fs = if posture == "enforced" { "1" } else { "0" };
    let expect_net = if backend == "seatbelt-v1"
        || backend
            .strip_prefix("landlock-v")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|v| v >= 4)
    {
        "1"
    } else {
        "0"
    };
    fs::write(
        repo.join("xqua.toml"),
        format!(
            r#"
[workspace]
schema = 1
name = "caprt"
members = []

[capabilities]
enforce = "off"

[[capabilities.profiles]]
name = "sim_a"
allow = []
paths = ["src/**"]
virtual_clock_ms = 1700000000000
env_overrides = {{ XQUA_DEMO_MODE = "alpha", XQUA_EXPECT_ENFORCED_FS = "{expect_fs}", XQUA_EXPECT_ENFORCED_NET = "{expect_net}" }}

[[capabilities.profiles]]
name = "sim_b"
allow = []
paths = ["src/**"]
virtual_clock_ms = 1800000000000
env_overrides = {{ XQUA_DEMO_MODE = "beta", XQUA_EXPECT_ENFORCED_FS = "{expect_fs}", XQUA_EXPECT_ENFORCED_NET = "{expect_net}" }}
"#
        ),
    )
    .unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init runtime"]);

    // Unknown --capability-profile fails closed.
    let (code, unknown_out, _) = run_xqua(
        &home,
        &repo,
        &["test", "--capability-profile", "missing", "--json"],
    );
    assert_ne!(code, 0);
    assert_eq!(
        unknown_out["error"]["code"],
        "workspace.unknown_capability_profile"
    );

    // Run sim_a with ambient secret present in parent env.
    let (code, out_a, stderr) = run_xqua_with_env(
        &home,
        &repo,
        &["test", "--capability-profile", "sim_a", "--json"],
        &[("XQUA_AMBIENT_SECRET", "top_secret")],
    );
    assert_eq!(code, 0, "sim_a test failed: {stderr} {out_a}");
    assert_eq!(
        out_a["data"]["tests"]["capabilities_runtime"]["profile"],
        "sim_a"
    );
    assert_eq!(
        out_a["data"]["tests"]["capabilities_runtime"]["virtual_clock_ms"],
        1700000000000u64
    );

    // Run sim_b: changing virtual_clock_ms / env_overrides must bust the test cache.
    let (code, out_b, stderr) = run_xqua_with_env(
        &home,
        &repo,
        &["test", "--capability-profile", "sim_b", "--json"],
        &[("XQUA_AMBIENT_SECRET", "top_secret")],
    );
    assert_eq!(code, 0, "sim_b test failed: {stderr} {out_b}");
    assert_eq!(
        out_b["data"]["tests"]["capabilities_runtime"]["profile"],
        "sim_b"
    );
    assert_eq!(
        out_b["data"]["tests"]["capabilities_runtime"]["virtual_clock_ms"],
        1800000000000u64
    );
}

#[test]
fn laws_weakening_and_session_gates_with_capabilities() {
    let tmp = xqua_test_support::scratch("cap-gates");
    let home = tmp.join("home");
    let repo = tmp.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"capgates\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"capgates\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{}\"\n", discover_rust_channel()),
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "/target\n").unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    #[test]
    fn clock_present() {
        assert_eq!(std::env::var("XQUA_VIRTUAL_CLOCK_MS").as_deref(), Ok("42000"));
    }
}
"#,
    )
    .unwrap();
    let base_toml = r#"
[workspace]
schema = 1
name = "capgates"
members = []

[sessions]
landing = "gated"

[gates]
required = []

[laws]
check_mutation = "deny"

[capabilities]
enforce = "deny"
default_profile = "pure"

[[capabilities.profiles]]
name = "pure"
allow = []
paths = ["src/**"]
virtual_clock_ms = 42000

[[gates.checks]]
name = "cap"
argv = ["xqua", "capabilities", "check"]

[[gates.checks]]
name = "cap_rp"
argv = ["xqua", "capabilities", "check"]
read_patch = "require"

[[gates.checks]]
name = "test"
argv = ["xqua", "test"]
capability_profile = "pure"
"#;
    fs::write(repo.join("xqua.toml"), base_toml).unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);

    // Register workspace, create session, and run gates.
    let (code, _, stderr) = run_xqua(&home, &repo, &["workspace", "init", "--json"]);
    assert_eq!(code, 0, "workspace init failed: {stderr}");
    let (code, _, stderr) = run_xqua(
        &home,
        &repo,
        &[
            "workspace",
            "add",
            &repo.to_string_lossy(),
            "--pin",
            "main",
            "--json",
        ],
    );
    assert_eq!(code, 0, "workspace add failed: {stderr}");

    let (code, sess_out, stderr) = run_xqua(
        &home,
        &repo,
        &[
            "session",
            "new",
            "--workspace",
            "capgates",
            "--slug",
            "s1",
            "--json",
        ],
    );
    assert_eq!(code, 0, "session new failed: {stderr} {sess_out}");
    let sid = sess_out["data"]["id"].as_str().unwrap().to_string();
    let wt = std::path::PathBuf::from(
        sess_out["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("wt"),
    );

    let (code, _, stderr) = run_xqua(&home, &repo, &["session", "open", &sid, "--json"]);
    assert_eq!(code, 0, "session open failed: {stderr}");

    // Refuse read_patch = require on capabilities gate.
    let (code, rp_out, _) = run_xqua(
        &home,
        &wt,
        &["run", "--in", &sid, "--gate", "cap_rp", "--json"],
    );
    assert_ne!(code, 0);
    assert_eq!(rp_out["error"]["code"], "readpatch.unsupported");

    let (code, cap_gate_out, stderr) = run_xqua(
        &home,
        &wt,
        &["run", "--in", &sid, "--gate", "cap", "--json"],
    );
    assert_eq!(code, 0, "cap gate failed: {stderr} {cap_gate_out}");

    let (code, test_gate_out, stderr) = run_xqua(
        &home,
        &wt,
        &["run", "--in", &sid, "--gate", "test", "--json"],
    );
    assert_eq!(code, 0, "test gate failed: {stderr} {test_gate_out}");

    let (code, gate_out, stderr) = run_xqua(&home, &repo, &["session", "gate", &sid, "--json"]);
    assert_eq!(code, 0, "session gate failed: {stderr} {gate_out}");

    // Weakening [capabilities] in xqua.toml triggers laws check_mutated.
    let weakened_toml = base_toml.replace("enforce = \"deny\"", "enforce = \"warn\"");
    fs::write(repo.join("xqua.toml"), weakened_toml).unwrap();
    let (code, laws_out, _) = run_xqua(&home, &repo, &["laws", "check", "--json"]);
    assert_ne!(code, 0);
    assert_eq!(laws_out["error"]["code"], "laws.check_mutated");
}
