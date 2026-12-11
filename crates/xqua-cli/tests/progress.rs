//! End-to-end integration tests for pure-ASCII stderr progress reporting,
//! `-q`/`--quiet`, `--progress <auto|plain|off>`, `--json` stdout purity,
//! `xqua mcp` guards, and `-v`/`--verbose` refusal.

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC")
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

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn stdout_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_pure_ascii(bytes: &[u8], context: &str) {
    assert!(
        bytes.iter().all(|&b| b <= 0x7f && b != b'\r' && b != 0x1b),
        "{context} emitted non-ASCII, CR, or ANSI bytes: {:?}",
        String::from_utf8_lossy(bytes)
    );
}

fn assert_no_progress_lines(stderr: &str, context: &str) {
    for needle in [
        "Fetching [",
        "Fetched ",
        "Vendoring [",
        "Vendored ",
        "Verifying vendor",
        "Verified vendor",
        "Compiling [",
        "Compiled [",
        "Checking [",
        "Checked [",
        "Clipping [",
        "Clipped [",
        "Running [",
        "Ran [",
        "Cached [",
        "Failed [",
        "Cancelled [",
        "Finished ",
    ] {
        assert!(
            !stderr.contains(needle),
            "{context}: unexpected progress marker `{needle}` in stderr:\n{stderr}"
        );
    }
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not valid JSON ({e}):\nstdout: {}\nstderr: {}",
            stdout_str(output),
            stderr_str(output)
        )
    })
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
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
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=ProgressTest",
            "-c",
            "user.email=progress@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

struct RegCrate {
    name: &'static str,
    version: &'static str,
    bytes: Vec<u8>,
}

impl RegCrate {
    fn new(name: &'static str, version: &'static str, files: &[(&str, &str)]) -> Self {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, body) in files {
                let mut header = tar::Header::new_gnu();
                header
                    .set_path(format!("{name}-{version}/{path}"))
                    .expect("path");
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append(&header, body.as_bytes()).expect("append");
            }
            builder.finish().expect("finish");
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_bytes).expect("gzip");
        Self {
            name,
            version,
            bytes: encoder.finish().expect("finish gzip"),
        }
    }

    fn alpha() -> Self {
        Self::new(
            "alpha",
            "1.0.0",
            &[
                (
                    "Cargo.toml",
                    "[package]\nname = \"alpha\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
                ),
                (
                    "src/lib.rs",
                    "pub fn alpha() -> &'static str {\n    \"alpha\"\n}\n",
                ),
            ],
        )
    }
}

fn registry(crates: &[&RegCrate]) -> RegistryServer {
    let mut entries = Vec::new();
    for krate in crates {
        entries.push(RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path(krate.name)),
            format!(
                "{{\"name\":\"{}\",\"vers\":\"{}\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                krate.name,
                krate.version,
                sha256(&krate.bytes)
            ),
        ));
        entries.push(RegistryEntry::new(
            format!("/crates/{}/{}/download", krate.name, krate.version),
            krate.bytes.clone(),
        ));
    }
    let server = RegistryServer::start(entries).expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    server
}

fn fresh_home(root: &Path, name: &str) -> PathBuf {
    let home = root.join(name);
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    )
    .expect("config");
    home
}

struct WorkspaceFixture {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    server: RegistryServer,
}

fn write_progress_workspace(ws: &Path, alpha: &RegCrate) {
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    );
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"util\", \"pm\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nalpha = \"=1.0.0\"\nutil = { path = \"../util\" }\npm = { path = \"../pm\" }\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"{} {} {}\", alpha::alpha(), util::util(), pm::answer!());\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn smoke_test() {\n        assert_eq!(util::util(), 7);\n        assert_eq!(pm::answer!(), 42);\n    }\n}\n",
    );
    write(
        &ws.join("util/Cargo.toml"),
        "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("util/src/lib.rs"),
        "pub fn util() -> u32 {\n    if cfg!(util_ready) { 7 } else { 0 }\n}\n",
    );
    write(
        &ws.join("util/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:rustc-check-cfg=cfg(util_ready)\");\n    println!(\"cargo:rustc-cfg=util_ready\");\n}\n",
    );
    write(
        &ws.join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write(
        &ws.join("pm/src/lib.rs"),
        "use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_input: TokenStream) -> TokenStream {\n    \"42\".parse().unwrap()\n}\n",
    );
    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"alpha\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"alpha\",\n \"pm\",\n \"util\",\n]\n\n\
         [[package]]\nname = \"pm\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"util\"\nversion = \"0.1.0\"\n",
        sha256(&alpha.bytes)
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
}

fn setup_workspace(tag: &str) -> WorkspaceFixture {
    let dir = xqua_test_support::scratch(tag);
    let home = fresh_home(&dir, "home");
    let ws = dir.join("ws");
    let alpha = RegCrate::alpha();
    write_progress_workspace(&ws, &alpha);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let server = registry(&[&alpha]);
    let fetched = xqua(&home, &ws, &["fetch", "--registry", &server.url()]);
    ok(&fetched, "xqua fetch");
    settle();
    WorkspaceFixture {
        dir,
        home,
        ws,
        server,
    }
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(home: &Path, cwd: &Path) -> Self {
        let mut cmd = command(home, cwd);
        cmd.args(["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn xqua mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    fn send_raw(&mut self, value: &Value) {
        let line = serde_json::to_string(value).expect("encode");
        let stdin = self.stdin.as_mut().expect("stdin");
        writeln!(stdin, "{line}").expect("write");
        stdin.flush().expect("flush");
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read");
        assert!(n > 0, "unexpected EOF from xqua mcp");
        serde_json::from_str(line.trim_end()).expect("valid json-rpc")
    }

    fn request(&mut self, method: &str, params: Option<Value>) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            msg.as_object_mut().unwrap().insert("params".to_string(), p);
        }
        self.send_raw(&msg);
        let resp = self.read_response();
        assert_eq!(resp["id"], id);
        resp
    }

    fn initialize(&mut self) {
        let resp = self.request(
            "initialize",
            Some(json!({ "protocolVersion": "2025-03-26" })),
        );
        assert!(resp.get("result").is_some(), "initialize failed: {resp}");
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }));
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.request(
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": arguments,
            })),
        )
    }

    fn close_and_wait(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let output = self.child.wait_with_output().expect("wait mcp");
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

#[test]
fn test_native_build_check_clippy_test_no_run_progress_lines() {
    let fx = setup_workspace("progress-build-modes");

    // 1. Cold `xqua build`: vendor materialize + compile + build-script + proc-macro + bin + Finished.
    let build = xqua(&fx.home, &fx.ws, &["build"]);
    ok(&build, "xqua build");
    assert!(
        build.stdout.is_empty(),
        "xqua build stdout should be empty, got: {}",
        stdout_str(&build)
    );
    assert_pure_ascii(&build.stderr, "xqua build");
    let build_err = stderr_str(&build);
    for needle in [
        "Vendoring [0/1] crates",
        "Vendored 1 crates in ",
        "Compiling [",
        "Compiled [",
        "Running [",
        "Ran [",
        "alpha 1.0.0 (lib, normal)",
        "pm 0.1.0 (proc-macro, host)",
        "util 0.1.0 (build-script, host)",
        "util 0.1.0 (build-script run, normal)",
        "app 0.1.0 (bin app, normal)",
        "Finished dev [",
    ] {
        assert!(
            build_err.contains(needle),
            "expected `{needle}` in cold build stderr:\n{build_err}"
        );
    }

    // 2. Cold `xqua check`: Checking / Checked / Finished.
    let check = xqua(&fx.home, &fx.ws, &["check"]);
    ok(&check, "xqua check");
    assert!(check.stdout.is_empty(), "check stdout must be empty");
    assert_pure_ascii(&check.stderr, "xqua check");
    let check_err = stderr_str(&check);
    for needle in ["Checking [", "Checked [", "Finished dev ["] {
        assert!(
            check_err.contains(needle),
            "expected `{needle}` in check stderr:\n{check_err}"
        );
    }

    // 3. Cold `xqua clippy`: Clipping / Clipped / Finished.
    let clippy = xqua(&fx.home, &fx.ws, &["clippy"]);
    ok(&clippy, "xqua clippy");
    assert!(clippy.stdout.is_empty(), "clippy stdout must be empty");
    assert_pure_ascii(&clippy.stderr, "xqua clippy");
    let clippy_err = stderr_str(&clippy);
    for needle in ["Clipping [", "Clipped [", "Finished dev ["] {
        assert!(
            clippy_err.contains(needle),
            "expected `{needle}` in clippy stderr:\n{clippy_err}"
        );
    }

    // 4. Cold `xqua test --no-run`: test target compiled + Finished.
    let test_no_run = xqua(&fx.home, &fx.ws, &["test", "--no-run"]);
    ok(&test_no_run, "xqua test --no-run");
    assert!(
        test_no_run.stdout.is_empty(),
        "test --no-run stdout must be empty"
    );
    assert_pure_ascii(&test_no_run.stderr, "xqua test --no-run");
    let tnr_err = stderr_str(&test_no_run);
    for needle in [
        "Compiling [",
        "Compiled [",
        "bin-test app",
        "Finished test [",
    ] {
        assert!(
            tnr_err.contains(needle),
            "expected `{needle}` in test --no-run stderr:\n{tnr_err}"
        );
    }

    // 5. Cold `xqua test` in a fresh home: `Finished` appears before test-runner output.
    let test_home = fresh_home(&fx.dir, "home-test-order");
    ok(
        &xqua(
            &test_home,
            &fx.ws,
            &["fetch", "--registry", &fx.server.url()],
        ),
        "fetch for test order",
    );
    let test_run = xqua(&test_home, &fx.ws, &["test", "-p", "app"]);
    ok(&test_run, "xqua test -p app");
    let tr_err = stderr_str(&test_run);
    let tr_out = stdout_str(&test_run);
    let finished_pos = tr_err
        .find("Finished test [")
        .unwrap_or_else(|| panic!("expected Finished line in stderr:\n{tr_err}"));
    let runner_pos = tr_err
        .find("Running unittests app/src/main.rs")
        .unwrap_or_else(|| panic!("expected test runner banner in stderr:\n{tr_err}"));
    assert!(
        finished_pos < runner_pos,
        "expected Finished before test runner banner:\n{tr_err}"
    );
    assert!(
        tr_out.contains("smoke_test"),
        "expected test output on stdout:\n{tr_out}"
    );
}

#[test]
fn test_warm_noop_emits_zero_progress_lines() {
    let fx = setup_workspace("progress-warm-noop");
    ok(&xqua(&fx.home, &fx.ws, &["build"]), "cold build");
    let warm = xqua(&fx.home, &fx.ws, &["build"]);
    ok(&warm, "warm build");
    assert!(warm.stdout.is_empty(), "warm stdout must be empty");
    let err = stderr_str(&warm);
    assert_no_progress_lines(&err, "warm no-op build");
    assert!(
        err.contains("exit=0 enginekey="),
        "expected engine summary line on warm no-op:\n{err}"
    );
}

#[test]
fn test_quiet_and_progress_off_suppress_progress_keep_diagnostics() {
    let fx = setup_workspace("progress-quiet-off");

    // 1. Cold `xqua build -q`: zero progress AND zero summary line.
    let quiet_build = xqua(&fx.home, &fx.ws, &["build", "-q"]);
    ok(&quiet_build, "xqua build -q");
    assert!(quiet_build.stdout.is_empty(), "quiet stdout must be empty");
    let q_err = stderr_str(&quiet_build);
    assert_no_progress_lines(&q_err, "quiet cold build");
    assert!(
        !q_err.contains("exit=0 enginekey="),
        "quiet exit=0 must suppress engine summary:\n{q_err}"
    );

    // 2. Cold `xqua build --progress=off` in a fresh home: zero progress, keeps summary.
    let off_home = fresh_home(&fx.dir, "home-off");
    ok(
        &xqua(
            &off_home,
            &fx.ws,
            &["fetch", "--registry", &fx.server.url()],
        ),
        "fetch for progress=off",
    );
    let off_build = xqua(&off_home, &fx.ws, &["build", "--progress=off"]);
    ok(&off_build, "xqua build --progress=off");
    assert!(
        off_build.stdout.is_empty(),
        "progress=off stdout must be empty"
    );
    let off_err = stderr_str(&off_build);
    assert_no_progress_lines(&off_err, "progress=off build");
    assert!(
        off_err.contains("exit=0 enginekey="),
        "--progress=off should still print engine summary:\n{off_err}"
    );

    // 3. `xqua test --affected -q` on an empty diff suppresses `affected: 0 targets`.
    let aff_quiet = xqua(&fx.home, &fx.ws, &["test", "--affected", "-q"]);
    ok(&aff_quiet, "xqua test --affected -q");
    assert!(
        !stderr_str(&aff_quiet).contains("affected: 0 targets"),
        "quiet affected empty diff must suppress summary:\n{}",
        stderr_str(&aff_quiet)
    );

    // 4. Failing build without `-q` emits `Failed [` BEFORE the compiler error diagnostic.
    write(
        &fx.ws.join("app/src/main.rs"),
        "fn main() {\n    let unused_var = 1;\n    let _: u32 = \"not_a_u32\";\n}\n",
    );
    let fail_plain = xqua(&fx.home, &fx.ws, &["check"]);
    assert_eq!(fail_plain.status.code(), Some(101));
    let fail_plain_err = stderr_str(&fail_plain);
    let failed_pos = fail_plain_err
        .find("Failed [")
        .unwrap_or_else(|| panic!("expected `Failed [` line in stderr:\n{fail_plain_err}"));
    let diag_pos = fail_plain_err
        .find("error[E0308]")
        .unwrap_or_else(|| panic!("expected rustc E0308 in stderr:\n{fail_plain_err}"));
    assert!(
        failed_pos < diag_pos,
        "Failed progress line must precede compiler diagnostic:\n{fail_plain_err}"
    );

    // 5. Failing `xqua check -q` suppresses progress lines while keeping diagnostics and exit 101.
    let fail_quiet = xqua(&fx.home, &fx.ws, &["check", "-q"]);
    assert_eq!(fail_quiet.status.code(), Some(101));
    let fail_quiet_err = stderr_str(&fail_quiet);
    assert_no_progress_lines(&fail_quiet_err, "quiet failing check");
    assert!(
        fail_quiet_err.contains("error[E0308]"),
        "quiet check must preserve compiler errors:\n{fail_quiet_err}"
    );
}

#[test]
fn test_json_purity_and_explicit_progress_plain() {
    let fx = setup_workspace("progress-json-mcp");

    // 1. Cold `xqua build --json`: stdout is a single v:1 envelope, stderr has zero progress.
    let json_default = xqua(&fx.home, &fx.ws, &["build", "--json"]);
    ok(&json_default, "xqua build --json");
    let env = parse_json(&json_default);
    assert_eq!(env["v"], 1);
    assert_eq!(env["ok"], true);
    assert_no_progress_lines(&stderr_str(&json_default), "build --json default");

    // 2. Cold `xqua build --json --progress=plain`: stdout still pure JSON, stderr has progress.
    let plain_home = fresh_home(&fx.dir, "home-json-plain");
    ok(
        &xqua(
            &plain_home,
            &fx.ws,
            &["fetch", "--registry", &fx.server.url()],
        ),
        "fetch for json+plain",
    );
    let json_plain = xqua(
        &plain_home,
        &fx.ws,
        &["build", "--json", "--progress=plain"],
    );
    ok(&json_plain, "xqua build --json --progress=plain");
    let env_plain = parse_json(&json_plain);
    assert_eq!(env_plain["v"], 1);
    assert_eq!(env_plain["ok"], true);
    let err_plain = stderr_str(&json_plain);
    assert_pure_ascii(&json_plain.stderr, "build --json --progress=plain");
    assert!(
        err_plain.contains("Vendoring [")
            && err_plain.contains("Compiling [")
            && err_plain.contains("Compiled ["),
        "expected progress lines on stderr with --json --progress=plain:\n{err_plain}"
    );

    // 3. `xqua mcp`: rejects `--progress` in `extra_args` and emits zero progress on default calls.
    let mcp_home = fresh_home(&fx.dir, "home-mcp");
    ok(
        &xqua(
            &mcp_home,
            &fx.ws,
            &["fetch", "--registry", &fx.server.url()],
        ),
        "fetch for mcp",
    );
    let mut client = McpClient::spawn(&mcp_home, &fx.ws);
    client.initialize();

    for bad_args in [json!(["--progress=plain"]), json!(["--progress", "plain"])] {
        let resp = client.call_tool(
            "xqua_build",
            json!({
                "op": "check",
                "extra_args": bad_args,
            }),
        );
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for forbidden --progress in mcp extra_args: {resp}"
        );
    }

    let ok_resp = client.call_tool("xqua_build", json!({ "op": "check" }));
    assert_eq!(
        ok_resp["result"]["isError"], false,
        "mcp xqua_build check failed: {ok_resp}"
    );
    let (code, mcp_stderr) = client.close_and_wait();
    assert_eq!(code, 0);
    assert_no_progress_lines(&mcp_stderr, "mcp xqua_build default");
}

#[test]
fn test_fetch_progress_and_quiet() {
    let dir = xqua_test_support::scratch("progress-fetch");
    let ws = dir.join("ws");
    let alpha = RegCrate::alpha();
    write_progress_workspace(&ws, &alpha);
    let server = registry(&[&alpha]);

    // 1. Cold `xqua fetch --progress=plain`: Fetching / Fetched on stderr.
    let home = fresh_home(&dir, "home-fetch");
    let cold = xqua(
        &home,
        &ws,
        &["fetch", "--progress=plain", "--registry", &server.url()],
    );
    ok(&cold, "cold xqua fetch --progress=plain");
    assert_pure_ascii(&cold.stderr, "cold xqua fetch");
    let cold_err = stderr_str(&cold);
    assert!(
        cold_err.contains("Fetching [0/1] crates") && cold_err.contains("Fetched 1 crates in "),
        "expected Fetching and Fetched lines in cold fetch stderr:\n{cold_err}"
    );

    // 2. Warm cached `xqua fetch`: zero Fetching / Fetched lines.
    let warm = xqua(&home, &ws, &["fetch", "--registry", &server.url()]);
    ok(&warm, "warm xqua fetch");
    assert_no_progress_lines(&stderr_str(&warm), "warm cached fetch");

    // 3. Cold `xqua fetch -q`: empty stdout and empty stderr.
    let quiet_home = fresh_home(&dir, "home-fetch-quiet");
    let quiet = xqua(
        &quiet_home,
        &ws,
        &["fetch", "-q", "--registry", &server.url()],
    );
    ok(&quiet, "cold xqua fetch -q");
    assert!(
        quiet.stdout.is_empty(),
        "fetch -q stdout must be empty, got: {}",
        stdout_str(&quiet)
    );
    assert!(
        quiet.stderr.is_empty(),
        "fetch -q stderr must be empty, got: {}",
        stderr_str(&quiet)
    );
}

#[test]
fn test_verbose_remains_refused() {
    let fx = setup_workspace("progress-verbose-refused");
    for argv in [
        &["build", "-v", "--json"][..],
        &["check", "--verbose", "--json"][..],
        &["test", "-vv", "--json"][..],
        &["build", "--progress=bogus", "--json"][..],
    ] {
        let out = xqua(&fx.home, &fx.ws, argv);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, stderr: {}",
            stderr_str(&out)
        );
        let env = parse_json(&out);
        assert_eq!(env["ok"], false);
        assert_eq!(
            env["error"]["code"], "conformance.argv_unsupported",
            "expected conformance.argv_unsupported for {argv:?}: {env}"
        );
    }
}
