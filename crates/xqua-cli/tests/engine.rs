//! Engine process tests: `xqua build|check` on the native engine through
//! the real binary and the real rustc 1.97.1, over a loopback fixture
//! registry, plus the cargo `-vv` oracle. Every home, workspace, and engine
//! dir lives under the cargo target dir; no test reads ambient `XQUA_HOME`.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

// ---- process helpers

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        // Fixture toolchains sit in the scratch directory beside the home.
        .env("XQUA_TRUSTED_TOOLCHAINS", home.parent().expect("scratch"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS");
    command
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn error_code(output: &Output) -> String {
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    value["error"]["code"].as_str().unwrap_or("").to_string()
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn script(path: &Path, body: &str) {
    write(path, body);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// Sources written in the last second are racy (the compile-window rule
/// leaves no slot), so a fixture settles before its first engine run.
fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

// ---- registry crates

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

    fn manifest(name: &str, version: &str, extra: &str) -> String {
        format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{extra}"
        )
    }

    fn alpha() -> Self {
        Self::new(
            "alpha",
            "1.0.0",
            &[
                ("Cargo.toml", &Self::manifest("alpha", "1.0.0", "")),
                (
                    "src/lib.rs",
                    "pub fn alpha() -> &'static str {\n    \"alpha\"\n}\n",
                ),
            ],
        )
    }

    /// A registry crate with a build script that sets a cfg.
    fn bsreg() -> Self {
        Self::new(
            "bsreg",
            "0.1.0",
            &[
                ("Cargo.toml", &Self::manifest("bsreg", "0.1.0", "")),
                (
                    "src/lib.rs",
                    "pub fn bsreg() -> u32 {\n    if cfg!(bsreg_on) { 1 } else { 0 }\n}\n",
                ),
                (
                    "build.rs",
                    "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:rustc-check-cfg=cfg(bsreg_on)\");\n    println!(\"cargo:rustc-cfg=bsreg_on\");\n}\n",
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

// ---- workspace fixture

/// The fixture: path packages `app` (bin with a build script reading
/// `DEP_DEMO_ROOT`), `util` (lib whose script writes `OUT_DIR/gen.rs` and a
/// cfg), `sys` (`links = "demo"`), and `pm` (a proc macro); registry
/// packages `alpha` and `bsreg` (with a build script).
struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    _server: RegistryServer,
}

const UTIL_LIB: &str = "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n\npub fn util() -> u32 {\n    if cfg!(util_cfg) { GEN } else { 0 }\n}\n";
const UTIL_BUILD: &str = "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:rerun-if-changed=data.txt\");\n    println!(\"cargo:rustc-check-cfg=cfg(util_cfg)\");\n    println!(\"cargo:rustc-cfg=util_cfg\");\n    let data = std::fs::read_to_string(\"data.txt\").unwrap();\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"gen.rs\"), format!(\"pub const GEN: u32 = {};\\n\", data.trim())).unwrap();\n}\n";
const APP_MAIN: &str = "fn main() {\n    println!(\"{} {} {} {} {} {}\", alpha::alpha(), bsreg::bsreg(), util::util(), sys::sys(), pm::answer!(), env!(\"DEMO_ROOT\"));\n}\n";

fn write_workspace(ws: &Path) {
    let alpha = RegCrate::alpha();
    let bsreg = RegCrate::bsreg();
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"util\", \"sys\", \"pm\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        &RegCrate::manifest(
            "app",
            "0.1.0",
            "[dependencies]\nalpha = \"=1.0.0\"\nbsreg = \"=0.1.0\"\nutil = { path = \"../util\" }\nsys = { path = \"../sys\" }\npm = { path = \"../pm\" }\n",
        ),
    );
    write(&ws.join("app/src/main.rs"), APP_MAIN);
    write(
        &ws.join("app/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-env-changed=DEP_DEMO_ROOT\");\n    println!(\"cargo:rustc-env=DEMO_ROOT={}\", std::env::var(\"DEP_DEMO_ROOT\").unwrap());\n}\n",
    );
    write(
        &ws.join("util/Cargo.toml"),
        &RegCrate::manifest("util", "0.1.0", ""),
    );
    write(&ws.join("util/src/lib.rs"), UTIL_LIB);
    write(&ws.join("util/build.rs"), UTIL_BUILD);
    write(&ws.join("util/data.txt"), "7\n");
    write(
        &ws.join("sys/Cargo.toml"),
        &RegCrate::manifest("sys", "0.1.0", "links = \"demo\"\n"),
    );
    write(
        &ws.join("sys/src/lib.rs"),
        "pub fn sys() -> u32 {\n    3\n}\n",
    );
    write(
        &ws.join("sys/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:root=/demo/root\");\n}\n",
    );
    write(
        &ws.join("pm/Cargo.toml"),
        &RegCrate::manifest("pm", "0.1.0", "[lib]\nproc-macro = true\n"),
    );
    write(
        &ws.join("pm/src/lib.rs"),
        "use proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_input: TokenStream) -> TokenStream {\n    \"42\".parse().unwrap()\n}\n",
    );
    let mut lock = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );
    lock.push_str(
        "\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"alpha\",\n \"bsreg\",\n \"pm\",\n \"sys\",\n \"util\",\n]\n",
    );
    for krate in [&alpha, &bsreg] {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
            krate.name,
            krate.version,
            sha256(&krate.bytes)
        ));
    }
    for name in ["pm", "sys", "util"] {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
    }
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("fixture lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
}

fn home_config(home: &Path, extra: &str) {
    std::fs::create_dir_all(home).expect("home");
    std::fs::write(
        home.join("config.toml"),
        format!("[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n{extra}"),
    )
    .expect("config");
}

/// A git-initialized fixture workspace with its registry crates fetched.
fn fixture(tag: &str) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");
    write_workspace(&ws);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let alpha = RegCrate::alpha();
    let bsreg = RegCrate::bsreg();
    let server = registry(&[&alpha, &bsreg]);
    let fetched = xqua(&home, &ws, &["fetch", "--registry", &server.url()]);
    ok(&fetched, "xqua fetch");
    settle();
    Fx {
        dir,
        home,
        ws,
        _server: server,
    }
}

fn engine(fx: &Fx, args: &[&str]) -> Output {
    let mut all = vec![args[0], "--json"];
    all.extend_from_slice(&args[1..]);
    xqua(&fx.home, &fx.ws, &all)
}

// ---- toolchain helpers

fn real_tool(name: &str) -> PathBuf {
    let output = Command::new("rustup")
        .args(["which", name, "--toolchain", TOOLCHAIN])
        .output()
        .expect("rustup which");
    assert!(output.status.success(), "rustup which {name}");
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}

/// The rustup home in use, so a test that moves `HOME` never makes rustup
/// install a toolchain into the fake one.
fn rustup_home() -> PathBuf {
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".rustup"))
}

/// A path toolchain under `dir`: `bin/rustc` is the recorder (or the real
/// binary), `bin/cargo` and `bin/rustdoc` the real 1.97.1 binaries.
fn path_toolchain(dir: &Path, rustc: Option<String>) -> PathBuf {
    let bin = dir.join("bin");
    let _ = std::fs::remove_dir_all(&bin);
    std::fs::create_dir_all(&bin).expect("bin");
    match rustc {
        Some(body) => script(&bin.join("rustc"), &body),
        None => symlink(real_tool("rustc"), bin.join("rustc")).expect("rustc link"),
    }
    symlink(real_tool("cargo"), bin.join("cargo")).expect("cargo link");
    symlink(real_tool("rustdoc"), bin.join("rustdoc")).expect("rustdoc link");
    dir.to_path_buf()
}

fn use_path_toolchain(ws: &Path, toolchain: &Path) {
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", toolchain.display()),
    );
}

// ---- the oracle

/// A recorder `rustc`: appends one line per call to `<log>/<pid>` holding
/// the argv (0x1f separated), 0x1e, the cwd, 0x1e, and the parent command
/// name, then execs the real 1.97.1 rustc.
fn recorder_body(log: &Path) -> String {
    std::fs::create_dir_all(log).expect("log dir");
    format!(
        "#!/bin/sh\nf={log}/$$\nfor arg in \"$@\"; do printf '%s\\037' \"$arg\" >> \"$f\"; done\nprintf '\\036%s\\036%s\\n' \"$(pwd -P)\" \"$(cat /proc/$PPID/comm)\" >> \"$f\"\nexec {real} \"$@\"\n",
        log = log.display(),
        real = real_tool("rustc").display()
    )
}

/// One recorded rustc call.
#[derive(Clone, Debug)]
struct Recorded {
    args: Vec<String>,
    cwd: String,
    parent: String,
}

fn read_recorder(log: &Path) -> Vec<Recorded> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(log) else {
        return out;
    };
    for entry in entries.flatten() {
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        for line in text.lines() {
            let mut parts = line.splitn(3, '\u{1e}');
            let argv = parts.next().unwrap_or("");
            let cwd = parts.next().unwrap_or("").to_string();
            let parent = parts.next().unwrap_or("").to_string();
            let args = argv
                .split('\u{1f}')
                .filter(|a| !a.is_empty())
                .map(str::to_string)
                .collect();
            out.push(Recorded { args, cwd, parent });
        }
    }
    out
}

/// A compile, not a probe (`-vV`, `--print`, the `___` crate).
fn is_compile(args: &[String]) -> bool {
    args.iter()
        .position(|a| a == "--crate-name")
        .and_then(|at| args.get(at + 1))
        .is_some_and(|name| name != "___")
}

/// The commands of cargo's `-vv` stderr: each starts at "Running `" and ends
/// at the first backtick outside shell quotes; the text between is split
/// with POSIX shell quoting, so a multi-line quoted value stays one token.
fn parse_vv(text: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("Running `") {
        let body = &rest[at + "Running `".len()..];
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut started = false;
        let mut chars = body.char_indices();
        let mut end = body.len();
        while let Some((index, c)) = chars.next() {
            match c {
                '`' => {
                    end = index + 1;
                    break;
                }
                '\'' => {
                    started = true;
                    for (_, q) in chars.by_ref() {
                        if q == '\'' {
                            break;
                        }
                        current.push(q);
                    }
                }
                '"' => {
                    started = true;
                    while let Some((_, q)) = chars.next() {
                        match q {
                            '"' => break,
                            '\\' => {
                                if let Some((_, next)) = chars.next() {
                                    if !matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                                        current.push('\\');
                                    }
                                    if next != '\n' {
                                        current.push(next);
                                    }
                                }
                            }
                            _ => current.push(q),
                        }
                    }
                }
                '\\' => {
                    started = true;
                    if let Some((_, next)) = chars.next()
                        && next != '\n'
                    {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if started {
                        tokens.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                c => {
                    started = true;
                    current.push(c);
                }
            }
        }
        if started {
            tokens.push(current);
        }
        commands.push(tokens);
        rest = &body[end..];
    }
    commands
}

/// One process of either side, before normalization.
#[derive(Clone, Debug)]
struct Proc {
    program: String,
    args: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
}

/// Split a `-vv` command into its leading `NAME=value` env and the process.
fn vv_proc(tokens: &[String]) -> Proc {
    let mut env = BTreeMap::new();
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        match token.split_once('=') {
            Some((name, value))
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                env.insert(name.to_string(), value.to_string());
                index += 1;
            }
            _ => break,
        }
    }
    Proc {
        program: tokens.get(index).cloned().unwrap_or_default(),
        args: tokens
            .get(index + 1..)
            .map(<[String]>::to_vec)
            .unwrap_or_default(),
        cwd: None,
        env,
    }
}

/// Names removed from both sides before the environment comparison.
const ENV_DROPPED: [&str; 20] = [
    "PATH",
    "HOME",
    "TERM",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "XQUA_IN_ACTION",
    "CFLAGS",
    "CXXFLAGS",
    "CARGO_MAKEFLAGS",
    "CC",
    "CXX",
    "SDKROOT",
    "XQUA_CC_CACHE_DIR",
    "XQUA_CC_MACOS_SKIP_PROBE_DSYM",
    "XQUA_CC_REAL_CC",
    "XQUA_CC_REAL_CC_DIGEST",
    "XQUA_CC_REAL_CXX",
    "XQUA_CC_REAL_CXX_DIGEST",
];

/// Path tokens, applied longest first, then every 16-hex metadata value is
/// masked and returned in order for the bijection check.
struct Norm {
    tokens: Vec<(String, String)>,
    /// `<store>/r`: a shared run root `<store>/r/<pre2>/<bs_pre>/root` is
    /// the engine's `<TARGET>` for its run (shared store oracle 3, the only edit).
    store_runs: String,
}

impl Norm {
    fn new(pairs: &[(&Path, &str)]) -> Self {
        let mut tokens: Vec<(String, String)> = pairs
            .iter()
            .map(|(path, token)| (path.to_string_lossy().into_owned(), token.to_string()))
            .collect();
        tokens.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Norm {
            tokens,
            store_runs: String::new(),
        }
    }

    fn with_store(mut self, home: &Path) -> Self {
        let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        self.store_runs = format!("{}/", home.join("build/shared/r").display());
        self
    }

    /// Replace every `<store>/r/<2 hex>/<64 hex>/root` with `<TARGET>`.
    fn store_roots(&self, value: &str) -> String {
        if self.store_runs.is_empty() {
            return value.to_string();
        }
        let mut out = String::new();
        let mut rest = value;
        while let Some(at) = rest.find(&self.store_runs) {
            out.push_str(&rest[..at]);
            let tail = &rest[at + self.store_runs.len()..];
            let hex =
                |s: &str, n: usize| s.len() >= n && s[..n].bytes().all(|b| b.is_ascii_hexdigit());
            if hex(tail, 2)
                && tail[2..].starts_with('/')
                && hex(&tail[3..], 64)
                && tail[67..].starts_with("/root")
            {
                out.push_str("<TARGET>");
                rest = &tail[72..];
            } else {
                out.push_str(&self.store_runs);
                rest = tail;
            }
        }
        out.push_str(rest);
        out
    }

    fn text(&self, value: &str, hashes: &mut Vec<String>) -> String {
        let mut out = self.store_roots(value);
        for (path, token) in &self.tokens {
            out = out.replace(path.as_str(), token);
        }
        mask_hashes(&out, hashes)
    }
}

/// Replace each 16-hex run that follows `-` or `=` and is not followed by
/// an alphanumeric with `<H>`, collecting the values.
fn mask_hashes(text: &str, hashes: &mut Vec<String>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let preceded = index > 0 && matches!(bytes[index - 1], b'-' | b'=');
        if preceded {
            let run = bytes[index..]
                .iter()
                .take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                .count();
            let after = bytes.get(index + run);
            if run == 16 && !after.is_some_and(|b| b.is_ascii_alphanumeric()) {
                hashes.push(text[index..index + 16].to_string());
                out.push_str("<H>");
                index += 16;
                continue;
            }
        }
        let c = text[index..].chars().next().expect("char");
        out.push(c);
        index += c.len_utf8();
    }
    out
}

/// Make a published (read-only) tree removable.
fn writable_tree(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if meta.is_dir() {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            writable_tree(&entry.path());
        }
    }
}

/// A normalized process line and its metadata values in order.
#[derive(Clone, Debug)]
struct Line {
    text: String,
    hashes: Vec<String>,
}

fn normalize_proc(proc: &Proc, norm: &Norm) -> Line {
    let mut hashes = Vec::new();
    let mut parts = vec![format!("prog {}", norm.text(&proc.program, &mut hashes))];
    let mut iter = proc.args.iter();
    let mut args = Vec::new();
    while let Some(arg) = iter.next() {
        if arg == "--color" || arg == "--diagnostic-width" || arg == "--remap-path-prefix" {
            iter.next();
            continue;
        }
        if arg.starts_with("--color=") || arg.starts_with("--diagnostic-width=") {
            continue;
        }
        if arg == "-C"
            && iter
                .clone()
                .next()
                .is_some_and(|v| v.starts_with("incremental="))
        {
            iter.next();
            continue;
        }
        args.push(norm.text(arg, &mut hashes));
    }
    parts.push(format!("args {}", args.join(" ")));
    if let Some(cwd) = &proc.cwd {
        parts.push(format!("cwd {}", norm.text(cwd, &mut hashes)));
    }
    for (name, value) in &proc.env {
        if ENV_DROPPED.contains(&name.as_str()) {
            continue;
        }
        parts.push(format!("env {name}={}", norm.text(value, &mut hashes)));
    }
    Line {
        text: parts.join(" | "),
        hashes,
    }
}

/// Pair equal lines so the engine-to-cargo metadata map is a bijection.
/// Returns the map, or the first conflict.
fn bijection(engine: &[Line], cargo: &[Line]) -> Result<BTreeMap<String, String>, String> {
    let mut groups: BTreeMap<&str, (Vec<&Line>, Vec<&Line>)> = BTreeMap::new();
    for line in engine {
        groups.entry(&line.text).or_default().0.push(line);
    }
    for line in cargo {
        groups.entry(&line.text).or_default().1.push(line);
    }
    let mut ordered: Vec<(Vec<&Line>, Vec<&Line>)> = groups.into_values().collect();
    ordered.sort_by_key(|(e, _)| e.len());
    let mut forward = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    fn bind(
        e: &Line,
        c: &Line,
        forward: &mut BTreeMap<String, String>,
        reverse: &mut BTreeMap<String, String>,
    ) -> bool {
        if e.hashes.len() != c.hashes.len() {
            return false;
        }
        for (a, b) in e.hashes.iter().zip(&c.hashes) {
            match (forward.get(a), reverse.get(b)) {
                (Some(x), _) if x != b => return false,
                (_, Some(y)) if y != a => return false,
                _ => {
                    forward.insert(a.clone(), b.clone());
                    reverse.insert(b.clone(), a.clone());
                }
            }
        }
        true
    }
    fn search(
        groups: &[(Vec<&Line>, Vec<&Line>)],
        forward: &mut BTreeMap<String, String>,
        reverse: &mut BTreeMap<String, String>,
    ) -> bool {
        let Some(((engine, cargo), rest)) = groups.split_first() else {
            return true;
        };
        let Some((first, others)) = engine.split_first() else {
            return search(rest, forward, reverse);
        };
        for (index, candidate) in cargo.iter().enumerate() {
            let (mut f, mut r) = (forward.clone(), reverse.clone());
            if bind(first, candidate, &mut f, &mut r) {
                let mut remaining = cargo.clone();
                remaining.remove(index);
                let mut next = vec![(others.to_vec(), remaining)];
                next.extend_from_slice(rest);
                if search(&next, &mut f, &mut r) {
                    *forward = f;
                    *reverse = r;
                    return true;
                }
            }
        }
        false
    }
    if search(&ordered, &mut forward, &mut reverse) {
        Ok(forward)
    } else {
        Err("no pairing keeps the metadata map a bijection".to_string())
    }
}

/// Assert equal multisets (every difference printed first) and a bijection.
fn assert_equal(label: &str, engine: &[Line], cargo: &[Line]) -> BTreeMap<String, String> {
    let count = |lines: &[Line]| {
        let mut set: BTreeMap<String, usize> = BTreeMap::new();
        for line in lines {
            *set.entry(line.text.clone()).or_default() += 1;
        }
        set
    };
    let (left, right) = (count(engine), count(cargo));
    for (line, n) in &left {
        if right.get(line) != Some(n) {
            eprintln!("{label}: engine only x{n}: {line}");
        }
    }
    for (line, n) in &right {
        if left.get(line) != Some(n) {
            eprintln!("{label}: cargo only x{n}: {line}");
        }
    }
    assert!(!engine.is_empty(), "{label}: the engine set is empty");
    assert_eq!(left, right, "{label}: engine and cargo multisets differ");
    let map = bijection(engine, cargo).unwrap_or_else(|e| panic!("{label}: {e}"));
    eprintln!(
        "{label}: {} processes, equal=true, {} metadata values bijective",
        engine.len(),
        map.len()
    );
    map
}

struct TestEnv(PathBuf);

impl xqua_home::Env for TestEnv {
    fn var(&self, key: &str) -> Option<String> {
        (key == "XQUA_HOME").then(|| self.0.to_string_lossy().into_owned())
    }

    fn temp_dir(&self) -> PathBuf {
        PathBuf::from("/nonexistent-temp-dir")
    }
}

/// The engine side of one run: every executed unit's result record (argv,
/// env, stdout) from the receipt's action keys.
fn engine_records(
    home: &Path,
    receipt: &Value,
) -> Vec<(String, xqua_build::ResultRecord, Vec<u8>)> {
    let host = xqua_os::Host::real();
    let home = xqua_home::Home::resolve(&TestEnv(home.to_path_buf()), &host).expect("home");
    let cas = xqua_cas::Cas::new(&home, &host);
    let mut out = Vec::new();
    for unit in receipt["units"].as_array().expect("units") {
        let Some(key) = unit["action_key"].as_str() else {
            continue;
        };
        let record = xqua_build::load_result(&cas, key)
            .expect("load result")
            .expect("result present");
        let stdout = xqua_cas::BlobKey::parse(record.stdout_blob.clone())
            .ok()
            .and_then(|blob| cas.get_blob(&blob).ok())
            .unwrap_or_default();
        out.push((
            unit["kind"].as_str().unwrap_or("").to_string(),
            record,
            stdout,
        ));
    }
    out
}

/// Every file below `dir`, relative.
fn file_names(dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.insert(
                    path.strip_prefix(dir)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    out
}

/// Inputs of one oracle case.
struct Case<'a> {
    label: &'a str,
    /// `check` or `build` plus flags, shared by both sides.
    args: &'a [&'a str],
    home: &'a Path,
    engine_ws: &'a Path,
    plain_ws: &'a Path,
    engine_log: &'a Path,
    plain_log: &'a Path,
    engine_tc: &'a Path,
    plain_tc: &'a Path,
    scratch: &'a Path,
    /// Keep the shared store the previous case populated:
    /// registry units hit, and only the units that execute are compared.
    populated: bool,
}

/// Per-case result for the report.
struct Verdict {
    processes: usize,
    scripts: usize,
    /// Units served from the shared store (zero unless `populated`).
    hits: usize,
}

/// Run one oracle case: the engine from an empty engine dir, then plain cargo
/// `-vv` with a fresh target dir and the same vendor dir; compare.
fn oracle_case(case: &Case<'_>) -> Verdict {
    let label = case.label;
    for log in [case.engine_log, case.plain_log] {
        let _ = std::fs::remove_dir_all(log);
        std::fs::create_dir_all(log).expect("log");
    }
    // A portable run's `NUM_JOBS` is the home's `[jobs].cpu`, not `-j`;
    // the oracle home pins it to the `-j 4` both sides pass.
    let config_path = case.home.join("config.toml");
    let config = std::fs::read_to_string(&config_path).unwrap_or_default();
    if !config.contains("[jobs]") {
        std::fs::write(&config_path, format!("{config}\n[jobs]\ncpu = 4\n")).expect("config");
    }
    // Every case starts from no engine dir and, unless `populated`, an
    // empty shared store (the oracle home is its own), so every unit that is
    // not a store hit executes and is recorded.
    let _ = std::fs::remove_dir_all(case.home.join("build/engine/dirs"));
    if !case.populated {
        for part in ["u", "r"] {
            let dir = case.home.join("build/shared").join(part);
            writable_tree(&dir);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("store dir");
        }
    }
    let mut args = vec![case.args[0], "--json", "-j", "4"];
    args.extend_from_slice(&case.args[1..]);
    let started = Instant::now();
    let out = xqua_env(case.home, case.engine_ws, &args, &[("XQUA_AUTO_LLD", "0")]);
    ok(&out, &format!("{label}: engine"));
    eprintln!("{label}: engine cold {:?}", started.elapsed());
    let data = &json(&out)["data"];
    let receipt = &data["receipt"];
    let units = receipt["units"].as_array().expect("units");
    let hit = |u: &&Value| u["shared"] == "hit";
    let hits_run = units
        .iter()
        .filter(hit)
        .filter(|u| u["kind"] == "run")
        .count();
    let hits = units.iter().filter(hit).count();
    for u in units.iter().filter(|u| !hit(u)) {
        assert!(
            u["action_key"].is_string(),
            "{label}: a unit neither executed nor hit: {u}"
        );
    }
    if case.populated {
        assert!(hits > 0, "{label}: the populated store served no unit");
    } else {
        assert_eq!(hits, 0, "{label}: the store was not empty");
    }
    let engine_dir = PathBuf::from(receipt["engine_dir"].as_str().expect("engine dir"));
    let vendor = common::cargo_source(case.home, &case.scratch.join("cargo-source"));
    let home = std::fs::canonicalize(case.home).expect("home");
    let crates: Vec<PathBuf> = [case.home, &home]
        .into_iter()
        .flat_map(common::crate_dirs)
        .map(|(top, _)| top)
        .collect();
    let engine_raw = engine_dir.clone();
    let engine_dir = std::fs::canonicalize(&engine_raw).expect("engine dir");
    let plain_target = case
        .scratch
        .join(format!("plain-target-{}", label.replace(' ', "-")));
    let _ = std::fs::remove_dir_all(&plain_target);
    let started = Instant::now();
    // Through the rustup proxy on PATH, as a user runs cargo: the proxy
    // appends `<toolchain>/lib` to `LD_LIBRARY_PATH`.
    let plain = Command::new("cargo")
        .args(case.args)
        .args(["--locked", "--offline", "-vv", "-j", "4"])
        .args([
            "--config",
            "source.crates-io.replace-with=\"xqua-vendor\"",
            "--config",
            &format!("source.xqua-vendor.directory=\"{}\"", vendor.display()),
        ])
        .current_dir(case.plain_ws)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", case.scratch.join("plain-home"))
        .env("RUSTUP_HOME", rustup_home())
        .env("CARGO_HOME", case.scratch.join("plain-cargo-home"))
        .env("CARGO_TARGET_DIR", &plain_target)
        .env("RUSTC", case.plain_tc.join("bin/rustc"))
        .env("RUSTDOC", case.plain_tc.join("bin/rustdoc"))
        .output()
        .expect("plain cargo");
    ok(&plain, &format!("{label}: plain cargo"));
    eprintln!("{label}: cargo cold {:?}", started.elapsed());
    let sysroot = real_tool("rustc")
        .parent()
        .and_then(Path::parent)
        .expect("sysroot")
        .to_path_buf();
    let ews = std::fs::canonicalize(case.engine_ws).expect("ws");
    let pws = std::fs::canonicalize(case.plain_ws).expect("ws");
    let mut pairs: Vec<(&Path, &str)> = vec![
        (&ews, "<WS>"),
        (&pws, "<WS>"),
        (&vendor, "<VENDOR>"),
        (&engine_dir, "<TARGET>"),
        (&engine_raw, "<TARGET>"),
        (&plain_target, "<TARGET>"),
        (case.engine_tc, "<TOOLCHAIN>"),
        (case.plain_tc, "<TOOLCHAIN>"),
        (&sysroot, "<SYSROOT>"),
    ];
    pairs.extend(crates.iter().map(|top| (top.as_path(), "<VENDOR>")));
    let norm = Norm::new(&pairs).with_store(case.home);

    // Cargo side: the `-vv` commands, rustc cwd from the recorder by argv.
    let commands = parse_vv(&stderr(&plain));
    let recorded = read_recorder(case.plain_log);
    let direct: Vec<&Recorded> = recorded
        .iter()
        .filter(|r| is_compile(&r.args) && !r.parent.starts_with("build-script"))
        .collect();
    for r in &recorded {
        assert!(
            r.parent.starts_with("build-script") || r.parent == "cargo" || !is_compile(&r.args),
            "{label}: cargo's rustc parent is {:?} (a wrapper?)",
            r.parent
        );
    }
    let mut cwd_by_args: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for r in &direct {
        cwd_by_args
            .entry(r.args.clone())
            .or_default()
            .push(r.cwd.clone());
    }
    let mut cargo_lines = Vec::new();
    let mut cargo_is_script = Vec::new();
    let mut cargo_rustc = 0;
    let mut cargo_scripts: Vec<Proc> = Vec::new();
    for tokens in &commands {
        let mut proc = vv_proc(tokens);
        if proc.program.ends_with("/rustc") {
            if !is_compile(&proc.args) {
                continue;
            }
            cargo_rustc += 1;
            proc.cwd = cwd_by_args
                .get_mut(&proc.args)
                .and_then(Vec::pop)
                .or_else(|| panic!("{label}: no recorded cwd for {:?}", proc.args));
        } else {
            cargo_scripts.push(proc.clone());
        }
        cargo_is_script.push(!proc.program.ends_with("/rustc"));
        cargo_lines.push(normalize_proc(&proc, &norm));
    }
    assert_eq!(
        cargo_rustc,
        direct.len(),
        "{label}: the -vv parser and the recorder disagree on cargo's rustc count"
    );

    // Engine side: result records, rustc cwd from the engine recorder.
    let records = engine_records(case.home, receipt);
    let engine_recorded = read_recorder(case.engine_log);
    let mut engine_cwd: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for r in engine_recorded
        .iter()
        .filter(|r| is_compile(&r.args) && !r.parent.starts_with("build-script"))
    {
        assert_eq!(
            r.parent, "xqua",
            "{label}: engine rustc parent {:?}",
            r.parent
        );
        engine_cwd
            .entry(r.args.clone())
            .or_default()
            .push(r.cwd.clone());
    }
    let auth = format!(
        "-j --jobserver-auth=fifo:{}",
        engine_raw.join("jobserver.fifo").display()
    );
    let mut engine_lines = Vec::new();
    let mut engine_scripts = Vec::new();
    let mut engine_rustc = 0;
    for (kind, record, stdout) in &records {
        assert_eq!(
            record.env.get("CARGO_MAKEFLAGS"),
            Some(&auth),
            "{label}: {kind} jobserver auth"
        );
        let is_script = kind == "run";
        let mut proc = Proc {
            program: record.tool.tool_path.to_string_lossy().into_owned(),
            args: record.argv[1..].to_vec(),
            cwd: None,
            env: record.env.clone(),
        };
        if is_script {
            let pkg = &record.env["CARGO_MANIFEST_DIR"];
            let out = &record.env["OUT_DIR"];
            let want = format!("-ffile-prefix-map={pkg}=/xq/pkg -ffile-prefix-map={out}=/xq/out");
            assert_eq!(record.env.get("CFLAGS"), Some(&want), "{label}: CFLAGS");
            assert_eq!(record.env.get("CXXFLAGS"), Some(&want), "{label}: CXXFLAGS");
            engine_scripts.push((proc.clone(), stdout.clone()));
        } else {
            engine_rustc += 1;
            proc.cwd = engine_cwd
                .get_mut(&proc.args)
                .and_then(Vec::pop)
                .or_else(|| panic!("{label}: no engine recorder line for {:?}", proc.args));
        }
        engine_lines.push(normalize_proc(&proc, &norm));
    }
    let engine_direct = engine_recorded
        .iter()
        .filter(|r| is_compile(&r.args) && !r.parent.starts_with("build-script"))
        .count();
    assert_eq!(
        engine_rustc, engine_direct,
        "{label}: the engine recorder and the result records disagree"
    );
    if case.populated {
        // Compare only the units that executed. Cargo's lines are
        // kept up to each engine line's count; what is dropped must be
        // exactly the store hits, compiles and runs alike.
        let mut want: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &engine_lines {
            *want.entry(&line.text).or_default() += 1;
        }
        let (mut kept, mut dropped, mut dropped_runs) = (Vec::new(), 0, 0);
        for (line, script) in cargo_lines.iter().zip(&cargo_is_script) {
            match want.get_mut(line.text.as_str()) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    kept.push(line.clone());
                }
                _ => {
                    dropped += 1;
                    dropped_runs += usize::from(*script);
                }
            }
        }
        assert_eq!(
            (dropped, dropped_runs),
            (hits, hits_run),
            "{label}: cargo lines without an executed engine unit are not the store hits"
        );
        cargo_lines = kept;
    }
    let map = assert_equal(label, &engine_lines, &cargo_lines);

    // Build-script oracle: directives and OUT_DIR file names per run.
    assert_eq!(
        engine_scripts.len() + hits_run,
        cargo_scripts.len(),
        "{label}: script runs"
    );
    for (proc, stdout) in &engine_scripts {
        let out = PathBuf::from(&proc.env["OUT_DIR"]);
        let run_dir = out.parent().expect("run dir");
        let name = run_dir
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let (pkg, hash) = name.rsplit_once('-').expect("pkg-hash");
        let cargo_hash = map
            .get(hash)
            .unwrap_or_else(|| panic!("{label}: {name} unmapped"));
        let profile = run_dir.parent().and_then(Path::parent).expect("profile");
        let profile_name = profile.file_name().expect("profile name");
        let cargo_run = plain_target
            .join(profile_name)
            .join("build")
            .join(format!("{pkg}-{cargo_hash}"));
        let directives = |text: &str| -> BTreeMap<String, usize> {
            let mut set = BTreeMap::new();
            for line in text.lines().filter(|l| l.starts_with("cargo:")) {
                let mut hashes = Vec::new();
                *set.entry(norm.text(line, &mut hashes)).or_insert(0) += 1;
            }
            set
        };
        let cargo_output = std::fs::read_to_string(cargo_run.join("output")).unwrap_or_default();
        let (mut mine, theirs) = (
            directives(&String::from_utf8_lossy(stdout)),
            directives(&cargo_output),
        );
        // cc-rs reads `CC_SHELL_ESCAPED_FLAGS` only when a flags variable is
        // set, so the engine's own `CFLAGS` prefix maps add
        // this one directive; nothing else is excused.
        mine.remove("cargo:rerun-if-env-changed=CC_SHELL_ESCAPED_FLAGS");
        for (line, n) in &mine {
            if theirs.get(line) != Some(n) {
                eprintln!("{label}: {pkg} engine directive x{n}: {line}");
            }
        }
        for (line, n) in &theirs {
            if mine.get(line) != Some(n) {
                eprintln!("{label}: {pkg} cargo directive x{n}: {line}");
            }
        }
        assert!(mine == theirs, "{label}: {pkg} directives differ");
        let (mine, theirs) = (file_names(&out), file_names(&cargo_run.join("out")));
        assert!(
            mine == theirs,
            "{label}: {pkg} OUT_DIR files differ: engine only {:?}, cargo only {:?}",
            mine.difference(&theirs).collect::<Vec<_>>(),
            theirs.difference(&mine).collect::<Vec<_>>()
        );
    }
    Verdict {
        processes: engine_lines.len(),
        scripts: engine_scripts.len(),
        hits,
    }
}

fn copy_tree(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .args(["-a", from.to_str().unwrap(), to.to_str().unwrap()])
        .status()
        .expect("cp");
    assert!(status.success());
}

/// Set up both recorder toolchains and the plain copy under `scratch`.
struct OracleSetup {
    engine_log: PathBuf,
    plain_log: PathBuf,
    engine_tc: PathBuf,
    plain_tc: PathBuf,
    plain_ws: PathBuf,
}

fn oracle_setup(ws: &Path, scratch: &Path) -> OracleSetup {
    let engine_log = scratch.join("engine.log");
    let plain_log = scratch.join("plain.log");
    let engine_tc = path_toolchain(&scratch.join("tc-engine"), Some(recorder_body(&engine_log)));
    let plain_tc = path_toolchain(&scratch.join("tc-plain"), Some(recorder_body(&plain_log)));
    let plain_ws = scratch.join("plain-ws");
    let _ = std::fs::remove_dir_all(&plain_ws);
    copy_tree(ws, &plain_ws);
    let _ = std::fs::remove_dir_all(plain_ws.join("target"));
    use_path_toolchain(ws, &engine_tc);
    use_path_toolchain(&plain_ws, &plain_tc);
    OracleSetup {
        engine_log,
        plain_log,
        engine_tc,
        plain_tc,
        plain_ws,
    }
}

#[test]
fn test_oracle_vv_parser() {
    // A recorded multi-line description, single quotes with an escaped quote,
    // and a command whose end backtick follows a quoted backtick.
    let text = "   Compiling util v0.1.0\n     Running `CARGO=/tc/bin/cargo CARGO_PKG_DESCRIPTION='first line\nsecond line with a `tick` and it'\\''s ok' CARGO_PKG_NAME=util /tc/bin/rustc --crate-name util --edition=2021 util/src/lib.rs --cfg 'feature=\"std\"'`\n     Running `/t/debug/build/util-0123456789abcdef/build-script-build`\n";
    let commands = parse_vv(text);
    assert_eq!(commands.len(), 2, "{commands:?}");
    let first = vv_proc(&commands[0]);
    assert_eq!(
        first.env["CARGO_PKG_DESCRIPTION"],
        "first line\nsecond line with a `tick` and it's ok"
    );
    assert_eq!(first.env["CARGO_PKG_NAME"], "util");
    assert_eq!(first.program, "/tc/bin/rustc");
    assert_eq!(
        first.args,
        [
            "--crate-name",
            "util",
            "--edition=2021",
            "util/src/lib.rs",
            "--cfg",
            "feature=\"std\""
        ]
    );
    let second = vv_proc(&commands[1]);
    assert!(second.env.is_empty());
    assert!(second.program.ends_with("build-script-build"));
    // Metadata masking feeds the bijection; a 64-hex value is untouched.
    let mut hashes = Vec::new();
    let masked = mask_hashes(
        &format!(
            "-C metadata=0123456789abcdef libx-fedcba9876543210.rlib sum-{}",
            "a".repeat(64)
        ),
        &mut hashes,
    );
    assert_eq!(
        masked,
        format!("-C metadata=<H> libx-<H>.rlib sum-{}", "a".repeat(64))
    );
    assert_eq!(hashes, ["0123456789abcdef", "fedcba9876543210"]);
    // A pairing that maps one cargo value to two engine values is refused.
    let line = |text: &str, hashes: &[&str]| Line {
        text: text.to_string(),
        hashes: hashes.iter().map(|h| h.to_string()).collect(),
    };
    assert!(
        bijection(
            &[line("a", &["e1"]), line("b", &["e2"])],
            &[line("a", &["c1"]), line("b", &["c1"])]
        )
        .is_err()
    );
    assert!(bijection(&[line("a", &["e1", "e2"])], &[line("a", &["c1", "c2"])]).is_ok());
}

#[test]
#[should_panic(expected = "the engine set is empty")]
fn test_oracle_refuses_empty() {
    assert_equal("empty", &[], &[]);
}

#[test]
fn test_engine_fixture_oracle() {
    let fx = fixture("e2d-oracle");
    // `util/extra` reaches util through app's dependency edge.
    let util = fx.ws.join("util/Cargo.toml");
    let text = std::fs::read_to_string(&util).expect("util manifest");
    write(&util, &format!("{text}\n[features]\nextra = []\n"));
    let scratch = fx.dir.join("oracle");
    // The recorder rustc writes argv logs beside the workspace.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    let setup = oracle_setup(&fx.ws, &scratch);
    settle();
    for (label, args, populated) in [
        ("check", &["check"][..], false),
        ("build", &["build"][..], false),
        // Again over the store the build just populated.
        ("build populated store", &["build"][..], true),
        ("build release", &["build", "--release"][..], false),
        (
            "check -p app --features util/extra",
            &["check", "-p", "app", "--features", "util/extra"][..],
            false,
        ),
    ] {
        let verdict = oracle_case(&Case {
            label,
            args,
            home: &fx.home,
            engine_ws: &fx.ws,
            plain_ws: &setup.plain_ws,
            engine_log: &setup.engine_log,
            plain_log: &setup.plain_log,
            engine_tc: &setup.engine_tc,
            plain_tc: &setup.plain_tc,
            scratch: &scratch,
            populated,
        });
        if populated {
            // The registry units hit; the path units still execute.
            assert!(verdict.hits >= 3, "{label}: {} hits", verdict.hits);
            assert!(verdict.processes >= 3, "{label}");
            continue;
        }
        // path, registry, script, proc macro, and links are all present.
        assert!(
            verdict.scripts >= 4,
            "{label}: {} script runs",
            verdict.scripts
        );
        assert!(verdict.processes >= 10, "{label}");
    }
}

/// `XQUA_ENGINE_CORPUS=<copy of this repository>` and
/// `XQUA_ENGINE_CORPUS_HOME=<home with its crates fetched>`: the five cases
/// of the corpus oracle. Reported by the e2e.
#[test]
#[ignore]
fn corpus_oracle_engine() {
    let (Some(copy), Some(home)) = (
        std::env::var_os("XQUA_ENGINE_CORPUS").map(PathBuf::from),
        std::env::var_os("XQUA_ENGINE_CORPUS_HOME").map(PathBuf::from),
    ) else {
        eprintln!(
            "corpus_oracle_engine: XQUA_ENGINE_CORPUS and XQUA_ENGINE_CORPUS_HOME are unset; skipped"
        );
        return;
    };
    let scratch = copy.parent().expect("parent").join("oracle-engine");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let setup = oracle_setup(&copy, &scratch);
    settle();
    // `build populated store` reruns `build` over the shared
    // store the previous case populated and compares the units that execute.
    let populated = ("build populated store", vec!["build"], true);
    let cases: Vec<(&str, Vec<&str>, bool)> = match std::env::var("XQUA_ENGINE_CORPUS_CASES") {
        Ok(only) if only == "dev" => vec![
            ("check", vec!["check"], false),
            ("build", vec!["build"], false),
            populated,
        ],
        _ => vec![
            ("check", vec!["check"], false),
            ("build", vec!["build"], false),
            populated,
            ("check release", vec!["check", "--release"], false),
            ("build release", vec!["build", "--release"], false),
            (
                "check cli no-default-features",
                vec!["check", "-p", "xqua-cli", "--no-default-features"],
                false,
            ),
        ],
    };
    for (label, args, populated) in &cases {
        let verdict = oracle_case(&Case {
            label,
            args,
            home: &home,
            engine_ws: &copy,
            plain_ws: &setup.plain_ws,
            engine_log: &setup.engine_log,
            plain_log: &setup.plain_log,
            engine_tc: &setup.engine_tc,
            plain_tc: &setup.plain_tc,
            scratch: &scratch,
            populated: *populated,
        });
        if *populated {
            assert!(verdict.hits > 0, "{label}: no store hit");
        }
        eprintln!(
            "corpus {label}: processes={} scripts={} equal=true hits={}",
            verdict.processes, verdict.scripts, verdict.hits
        );
    }
}

// ---- process tests

fn xqua_env(home: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = command(home, cwd);
    command.args(args);
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("run xqua")
}

/// The `data` of a successful engine run.
fn engine_ok(fx: &Fx, args: &[&str]) -> Value {
    let out = engine(fx, args);
    ok(&out, &format!("{args:?}"));
    let data = json(&out)["data"].clone();
    assert_eq!(data["engine"], "native", "{data}");
    data
}

/// The receipt line of the unit labelled `label`.
fn unit<'a>(data: &'a Value, label: &str) -> &'a Value {
    data["receipt"]["units"]
        .as_array()
        .expect("units")
        .iter()
        .find(|u| u["unit"] == label)
        .unwrap_or_else(|| panic!("no unit {label} in {}", data["receipt"]["units"]))
}

fn executed(data: &Value, label: &str) -> bool {
    !unit(data, label)["fresh"].as_bool().expect("fresh")
}

const UTIL_LIB_U: &str = "util 0.1.0 (lib)";
const UTIL_RUN: &str = "util 0.1.0 (build-script run)";
const SYS_LIB: &str = "sys 0.1.0 (lib)";
const SYS_RUN: &str = "sys 0.1.0 (build-script run)";
const APP_BIN: &str = "app 0.1.0 (bin app)";
const APP_RUN: &str = "app 0.1.0 (build-script run)";

fn run_app(fx: &Fx) -> String {
    let output = Command::new(fx.ws.join("target/debug/app"))
        .output()
        .expect("run app");
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn touch_old(path: &Path) {
    let status = Command::new("touch")
        .args(["-d", "2020-01-01", path.to_str().unwrap()])
        .status()
        .expect("touch");
    assert!(status.success());
}

/// A hook toolchain: `bin/rustc` reacts to marker files in `<dir>/ctl` when
/// compiling crate `util`: `kill` (dies by SIGKILL), `sleep` (touches
/// `started`, then sleeps), `hold` (touches `started`, then waits for `go`),
/// `race` (edits `util/src/lib.rs` once, then compiles).
fn hook_toolchain(fx: &Fx) -> (PathBuf, PathBuf) {
    // The stand-in rustc touches control files beside the workspace, then
    // execs the real compiler.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    let ctl = fx.dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let body = format!(
        "#!/bin/sh\nctl={ctl}\ncase \" $* \" in *\" --crate-name util \"*)\n  if [ -e $ctl/kill ]; then kill -9 $$; fi\n  if [ -e $ctl/sleep ]; then touch $ctl/started; sleep 60; fi\n  if [ -e $ctl/hold ]; then touch $ctl/started; while [ ! -e $ctl/go ]; do sleep 0.02; done; fi\n  if [ -e $ctl/race ]; then rm -f $ctl/race; printf '\\n// raced\\n' >> {ws}/util/src/lib.rs; fi\n;;\nesac\nexec {real} \"$@\"\n",
        ctl = ctl.display(),
        ws = fx.ws.display(),
        real = real_tool("rustc").display()
    );
    let tc = path_toolchain(&fx.dir.join("tc-hook"), Some(body));
    use_path_toolchain(&fx.ws, &tc);
    (tc, ctl)
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn spawn_engine(fx: &Fx, args: &[&str]) -> std::process::Child {
    command(&fx.home, &fx.ws)
        .args(args)
        .arg("--json")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xqua")
}

#[test]
fn test_engine_noop() {
    let fx = fixture("e2d-noop");
    write(
        &fx.ws.join("util/src/extra.rs"),
        "pub fn unused_helper_fixture() {}\n",
    );
    write(
        &fx.ws.join("util/src/lib.rs"),
        &format!("{UTIL_LIB}mod extra;\n"),
    );
    settle();
    let first = engine(&fx, &["build"]);
    ok(&first, "first build");
    assert!(
        stderr(&first).contains("unused_helper_fixture"),
        "{}",
        stderr(&first)
    );
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
    let data = json(&first)["data"].clone();
    assert_eq!(data["fresh"], 0);
    // test_engine_worker_ranks, the real path: every rank a worker took is
    // at least 28, and the action chain was taken.
    let ranks: Vec<u64> = data["receipt"]["worker_ranks"]
        .as_array()
        .expect("worker ranks")
        .iter()
        .map(|r| r.as_u64().expect("rank"))
        .collect();
    assert!(ranks.contains(&28) && ranks.contains(&35), "{ranks:?}");
    assert!(ranks.iter().all(|&r| r >= 28), "{ranks:?}");
    let second = engine(&fx, &["build"]);
    ok(&second, "second build");
    let again = json(&second)["data"].clone();
    assert_eq!(again["executed"], 0, "{again}");
    assert_eq!(again["fresh"], again["units"]);
    assert!(
        stderr(&second).contains("unused_helper_fixture"),
        "diagnostics are replayed: {}",
        stderr(&second)
    );
    // A missing diagnostics file recompiles that unit.
    let units = PathBuf::from(data["receipt"]["engine_dir"].as_str().unwrap()).join("debug/units");
    let mut removed = 0;
    for name in dir_names(&units) {
        if name.ends_with(".diag")
            && std::fs::read_to_string(units.join(&name))
                .unwrap_or_default()
                .contains("unused_helper_fixture")
        {
            std::fs::remove_file(units.join(&name)).expect("rm diag");
            removed += 1;
        }
    }
    assert_eq!(removed, 1);
    let third = engine_ok(&fx, &["build"]);
    assert!(executed(&third, UTIL_LIB_U), "{third}");
    assert!(!executed(&third, SYS_LIB));
}

/// A warm dev no-op neither probes the toolchain nor rehashes the vendor dir
/// while nothing changed (both read through their stat caches), and each
/// comes back when its input changes: a vendor file edit rehashes and
/// repairs, an edited pin file re-probes. A gate always does both.
#[test]
fn test_engine_noop_skips_probe_and_rehash() {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture("e2d-noop-stat");
    let first = engine_ok(&fx, &["build"]);
    assert!(first["receipt"]["vendor_id"].is_string());
    settle();
    // The crates were too young for a record in the first run, which does not wait
    // for them on ext4. The next one checks them again and records them.
    assert_eq!(engine_ok(&fx, &["build"])["executed"], 0);
    let second = engine_ok(&fx, &["build"]);
    assert_eq!(second["executed"], 0, "{second}");
    assert_eq!(second["receipt"]["vendor_verify"], "stat", "{second}");
    assert_eq!(second["receipt"]["toolchain_probe"], "cached", "{second}");

    // An edited vendor file: full rehash, repair, and the same build.
    let file = common::crate_dirs(&fx.home)[0].1.join("Cargo.toml");
    let package = file.parent().expect("package dir").to_path_buf();
    let mode = |path: &Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("chmod")
    };
    mode(&package, 0o755);
    mode(&file, 0o644);
    let mut bytes = std::fs::read(&file).expect("read");
    bytes.extend_from_slice(b"\n");
    std::fs::write(&file, bytes).expect("edit");
    mode(&file, 0o644);
    mode(&package, 0o755);
    let edited = engine_ok(&fx, &["build"]);
    assert_eq!(edited["receipt"]["vendor_verify"], "full", "{edited}");
    let events = events_of(&fx.home);
    assert!(
        events.iter().any(|kind| kind == "vendor.repaired"),
        "{events:?}"
    );

    // An edited pin file re-probes.
    let pin = fx.ws.join("rust-toolchain.toml");
    let text = std::fs::read_to_string(&pin).expect("pin");
    write(&pin, &format!("# edited\n{text}"));
    let reprobed = engine_ok(&fx, &["build"]);
    assert_eq!(
        reprobed["receipt"]["toolchain_probe"], "probed",
        "{reprobed}"
    );
}

/// Every event kind in the home's durable log, in sequence order.
fn events_of(home: &Path) -> Vec<String> {
    events(home)
        .into_iter()
        .filter_map(|event| event["kind"].as_str().map(str::to_string))
        .collect()
}

fn dir_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn test_freshness_ignores_mtime() {
    let fx = fixture("e2d-mtime");
    engine_ok(&fx, &["build"]);
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
    // New content with an older mtime.
    let data = fx.ws.join("util/data.txt");
    write(&data, "9\n");
    touch_old(&data);
    let lib = fx.ws.join("sys/src/lib.rs");
    write(&lib, "pub fn sys() -> u32 {\n    5\n}\n");
    touch_old(&lib);
    let run = engine_ok(&fx, &["build"]);
    for label in [UTIL_RUN, UTIL_LIB_U, SYS_LIB, APP_BIN] {
        assert!(executed(&run, label), "{label}");
    }
    assert_eq!(run_app(&fx), "alpha 1 9 5 42 /demo/root");
}

/// A same-size edit in place with the mtime restored to the
/// nanosecond leaves only the ctime changed; the stat cache must rehash it.
#[test]
fn test_freshness_ctime_only() {
    let fx = fixture("e2d-ctime");
    engine_ok(&fx, &["build"]);
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
    settle();
    assert_eq!(engine_ok(&fx, &["build"])["executed"], 0);
    let lib = fx.ws.join("sys/src/lib.rs");
    let before = std::fs::metadata(&lib).expect("stat");
    let text = std::fs::read_to_string(&lib).expect("read");
    let edited = text.replace("    3\n", "    6\n");
    assert_eq!(edited.len(), text.len());
    std::fs::write(&lib, edited).expect("write in place");
    std::fs::File::options()
        .write(true)
        .open(&lib)
        .expect("open")
        .set_modified(before.modified().expect("mtime"))
        .expect("restore mtime");
    let after = std::fs::metadata(&lib).expect("stat");
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        (after.size(), after.ino(), after.mtime(), after.mtime_nsec()),
        (
            before.size(),
            before.ino(),
            before.mtime(),
            before.mtime_nsec()
        ),
        "only the ctime may differ"
    );
    assert_ne!(
        (after.ctime(), after.ctime_nsec()),
        (before.ctime(), before.ctime_nsec())
    );
    settle();
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, SYS_LIB), "{run}");
    assert_eq!(run_app(&fx), "alpha 1 7 6 42 /demo/root");
}

/// The caller's environment reaches rustc as with cargo, and an
/// `option_env!` name the caller sets is an env-dep keyed by its value.
#[test]
fn test_engine_caller_env() {
    let fx = fixture("e2d-caller-env");
    write(
        &fx.ws.join("util/src/lib.rs"),
        &format!(
            "{UTIL_LIB}\npub fn probe() -> &'static str {{\n    option_env!(\"XQ_CALLER_PROBE\").unwrap_or(\"none\")\n}}\n"
        ),
    );
    write(
        &fx.ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", util::probe());\n}\n",
    );
    settle();
    let build = |value: Option<&str>| -> Value {
        let mut command = command(&fx.home, &fx.ws);
        command.args(["build", "--json"]);
        match value {
            Some(value) => command.env("XQ_CALLER_PROBE", value),
            None => command.env_remove("XQ_CALLER_PROBE"),
        };
        let out = command.output().expect("run xqua");
        ok(&out, &format!("build with {value:?}"));
        json(&out)["data"].clone()
    };
    build(Some("one"));
    assert_eq!(run_app(&fx), "one", "the caller's value is embedded");
    settle();
    assert_eq!(build(Some("one"))["executed"], 0);
    let changed = build(Some("two"));
    assert!(executed(&changed, UTIL_LIB_U), "{changed}");
    assert!(!executed(&changed, SYS_LIB));
    assert_eq!(run_app(&fx), "two");
    let unset = build(None);
    assert!(executed(&unset, UTIL_LIB_U), "{unset}");
    assert_eq!(run_app(&fx), "none");
}

const FEATURE_LIB: &str = "#![feature(never_type)]\n";

/// In a dev run every forwarded name rustc reads outside dep-info
/// is keyed, so toggling `RUSTC_BOOTSTRAP` re-executes (here: fails without
/// it) instead of replaying a stale success; the receipt records it.
#[test]
fn test_engine_rustc_env_keyed() {
    let fx = fixture("e2d-rustc-env");
    write(
        &fx.ws.join("util/src/lib.rs"),
        &format!("{FEATURE_LIB}{UTIL_LIB}\npub fn never() -> Option<!> {{\n    None\n}}\n"),
    );
    settle();
    let run = |bootstrap: Option<&str>| {
        let mut command = command(&fx.home, &fx.ws);
        command.args(["build", "--json"]);
        match bootstrap {
            Some(value) => command.env("RUSTC_BOOTSTRAP", value),
            None => command.env_remove("RUSTC_BOOTSTRAP"),
        };
        command.output().expect("run xqua")
    };
    let first = run(Some("1"));
    ok(&first, "a nightly feature with RUSTC_BOOTSTRAP=1");
    let data = json(&first)["data"].clone();
    let receipt: Value = serde_json::from_slice(
        &std::fs::read(data["receipt_path"].as_str().expect("receipt path")).expect("receipt"),
    )
    .expect("receipt json");
    assert_eq!(receipt["rustc_env"]["RUSTC_BOOTSTRAP"], "1", "{receipt}");
    settle();
    let again = run(Some("1"));
    ok(&again, "unchanged");
    assert_eq!(json(&again)["data"]["executed"], 0);
    let without = run(None);
    assert_eq!(without.status.code(), Some(101), "{}", stderr(&without));
    let data = json(&without)["data"].clone();
    assert!(executed(&data, UTIL_LIB_U), "{data}");
}

#[test]
fn test_closure_keys() {
    let fx = fixture("e2d-closure");
    engine_ok(&fx, &["build"]);
    // Only a function body changes: the link unit still relinks.
    write(
        &fx.ws.join("sys/src/lib.rs"),
        "pub fn sys() -> u32 {\n    4\n}\n",
    );
    settle();
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, SYS_LIB));
    assert!(
        executed(&run, APP_BIN),
        "the bin relinks against the new rlib"
    );
    assert!(!executed(&run, UTIL_LIB_U));
    assert_eq!(run_app(&fx), "alpha 1 7 4 42 /demo/root");
}

#[test]
fn test_engine_failure_and_signals() {
    let fx = fixture("e2d-fail");
    let (_tc, ctl) = hook_toolchain(&fx);
    settle();
    // A compile error exits 101 and writes no slot.
    let lib = fx.ws.join("util/src/lib.rs");
    write(&lib, &format!("{UTIL_LIB}fn broken( {{}}\n"));
    settle();
    let failed = engine(&fx, &["build"]);
    assert_eq!(failed.status.code(), Some(101), "{}", stderr(&failed));
    let failed_env = json(&failed);
    assert_eq!(failed_env["ok"], false, "{failed_env}");
    assert_eq!(failed_env["data"]["exit"], 101, "{failed_env}");
    assert!(failed_env.get("error").is_none(), "{failed_env}");
    let failed_units: Vec<String> = failed_env["data"]["receipt"]["units"]
        .as_array()
        .expect("units")
        .iter()
        .filter(|u| u["state"] == "failed")
        .map(|u| u["unit"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(failed_units, [UTIL_LIB_U]);
    let failed_check = engine(&fx, &["check"]);
    assert_eq!(
        failed_check.status.code(),
        Some(101),
        "{}",
        stderr(&failed_check)
    );
    let check_env = json(&failed_check);
    assert_eq!(check_env["ok"], false, "{check_env}");
    assert_eq!(check_env["data"]["exit"], 101, "{check_env}");
    assert!(check_env.get("error").is_none(), "{check_env}");
    write(&lib, UTIL_LIB);
    settle();
    // A signal death of rustc exits 128 + 9.
    write(&ctl.join("kill"), "");
    let killed = engine(&fx, &["build"]);
    assert_eq!(killed.status.code(), Some(137), "{}", stderr(&killed));
    let killed_env = json(&killed);
    assert_eq!(killed_env["ok"], false, "{killed_env}");
    assert_eq!(killed_env["data"]["exit"], 137, "{killed_env}");
    assert!(killed_env.get("error").is_none(), "{killed_env}");
    std::fs::remove_file(ctl.join("kill")).expect("rm kill");
    // SIGINT to xqua cancels the running unit and exits 130.
    write(&ctl.join("sleep"), "");
    let child = spawn_engine(&fx, &["build"]);
    wait_for(&ctl.join("started"));
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let started = Instant::now();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(130), "{}", stderr(&out));
    let cancelled_env = json(&out);
    assert_eq!(cancelled_env["ok"], false, "{cancelled_env}");
    assert_eq!(cancelled_env["data"]["exit"], 130, "{cancelled_env}");
    assert!(cancelled_env.get("error").is_none(), "{cancelled_env}");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the sleeping rustc was not killed"
    );
    std::fs::remove_file(ctl.join("sleep")).expect("rm sleep");
    // No slot was written for util by any of the three: it executes now.
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, UTIL_LIB_U));
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
}

#[test]
fn test_engine_busy() {
    let fx = fixture("e2d-busy");
    let (_tc, ctl) = hook_toolchain(&fx);
    write(&ctl.join("sleep"), "");
    settle();
    let child = spawn_engine(&fx, &["build"]);
    wait_for(&ctl.join("started"));

    let started = Instant::now();
    let fast = engine(&fx, &["check", "--lock-timeout", "0"]);
    let elapsed = started.elapsed();
    assert_eq!(fast.status.code(), Some(2), "{}", stderr(&fast));
    assert!(
        elapsed < Duration::from_secs(15),
        "engine.busy (--lock-timeout 0) took {elapsed:?}"
    );
    let fast_env = json(&fast);
    assert_eq!(fast_env["ok"], false, "{fast_env}");
    assert_eq!(error_code(&fast), "engine.busy", "{}", stderr(&fast));
    assert!(
        !stderr(&fast).contains("Blocking waiting"),
        "unexpected wait notice on --lock-timeout 0: {}",
        stderr(&fast)
    );

    let wait_started = Instant::now();
    let waited = engine(&fx, &["check", "--lock-timeout", "1"]);
    let wait_elapsed = wait_started.elapsed();
    assert_eq!(waited.status.code(), Some(2), "{}", stderr(&waited));
    assert!(
        wait_elapsed >= Duration::from_secs(1),
        "expected >= 1 s wait, got {wait_elapsed:?}"
    );
    let waited_env = json(&waited);
    assert_eq!(waited_env["ok"], false, "{waited_env}");
    assert_eq!(error_code(&waited), "engine.busy", "{}", stderr(&waited));
    assert!(
        stderr(&waited).contains("Blocking waiting for checkout build lock"),
        "missing wait notice: {}",
        stderr(&waited)
    );

    let _ = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(130));
    std::fs::remove_file(ctl.join("sleep")).expect("rm sleep");
    // Released: the next run proceeds.
    engine_ok(&fx, &["check"]);
}

#[test]
fn test_engine_busy_waits_and_succeeds() {
    let fx = fixture("e2d-busy-wait");
    let (_tc, ctl) = hook_toolchain(&fx);
    write(&ctl.join("hold"), "");
    settle();
    let child1 = spawn_engine(&fx, &["build"]);
    wait_for(&ctl.join("started"));
    let mut child2 = spawn_engine(&fx, &["--lock-timeout", "30", "check"]);
    let child2_stderr = child2.stderr.take().expect("child2 stderr");
    let (tx, rx) = mpsc::channel();
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let mut signaled = false;
        let mut reader = BufReader::new(child2_stderr);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stderr");
            if n == 0 {
                break;
            }
            if !signaled && line.contains("Blocking waiting for checkout build lock") {
                signaled = true;
                let _ = tx.send(());
            }
            buf.push_str(&line);
        }
        buf
    });
    let noticed = rx.recv_timeout(Duration::from_secs(30)).is_ok();
    write(&ctl.join("go"), "");
    let out1 = child1.wait_with_output().expect("wait child1");
    let out2 = child2.wait_with_output().expect("wait child2");
    let err2 = stderr_reader.join().expect("join stderr reader");
    assert!(noticed, "child2 never logged wait notice; stderr:\n{err2}");
    assert_eq!(out1.status.code(), Some(0), "{}", stderr(&out1));
    let env1 = json(&out1);
    assert_eq!(env1["ok"], true, "{env1}");
    assert_eq!(env1["data"]["exit"], 0, "{env1}");
    assert_eq!(out2.status.code(), Some(0), "{err2}");
    let env2 = json(&out2);
    assert_eq!(env2["ok"], true, "{env2}");
    assert_eq!(env2["data"]["exit"], 0, "{env2}");
}

/// `--lock-timeout` bounds each wait, never the run. One unit
/// runs 12 s, past the 10 s timeout, and when its rustc has exited a peer
/// holds the record pack lock (rank 60) for 1.5 s, so the result publish
/// waits: the run still exits 0. The timeout leaves every other wait of the
/// run (the record appends of its other units, under a loaded full suite)
/// a wide margin.
#[test]
fn test_engine_lock_timeout_per_wait() {
    let fx = fixture("e2d-lock-renew");
    // The stand-in rustc holds a lock file the sandbox would not grant.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    let ctl = fx.dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let pack_lock = fx.home.join("cas/packs/p0.lock");
    let body = format!(
        "#!/bin/sh\nctl={ctl}\ncase \" $* \" in *\" --crate-name util \"*\" --crate-type lib \"*)\n  sleep 12\n  {real} \"$@\"; code=$?\n  setsid flock {lock} sh -c \"touch $ctl/held; sleep 1.5; touch $ctl/released\" >/dev/null 2>&1 </dev/null &\n  while [ ! -e $ctl/held ]; do sleep 0.02; done\n  exit $code;;\nesac\nexec {real} \"$@\"\n",
        ctl = ctl.display(),
        lock = pack_lock.display(),
        real = real_tool("rustc").display()
    );
    let tc = path_toolchain(&fx.dir.join("tc-renew"), Some(body));
    use_path_toolchain(&fx.ws, &tc);
    settle();
    let started = Instant::now();
    let out = xqua(
        &fx.home,
        &fx.ws,
        &["--lock-timeout", "10", "build", "--json"],
    );
    ok(&out, "a run longer than --lock-timeout");
    assert!(started.elapsed() > Duration::from_secs(12));
    assert!(ctl.join("held").exists(), "the pack lock was never held");
    wait_for(&ctl.join("released"));
    let data = json(&out)["data"].clone();
    assert!(executed(&data, UTIL_LIB_U), "{data}");
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
}

#[test]
fn test_compile_window_race() {
    let fx = fixture("e2d-race");
    let (_tc, ctl) = hook_toolchain(&fx);
    settle();
    // The hook edits util's source while its rustc runs: the outputs are
    // used, but no slot is written.
    write(&ctl.join("race"), "");
    let first = engine_ok(&fx, &["build"]);
    assert_eq!(unit(&first, UTIL_LIB_U)["racy"], true, "{first}");
    assert!(first["racy"].as_u64().unwrap() >= 1);
    settle();
    let second = engine_ok(&fx, &["build"]);
    assert!(executed(&second, UTIL_LIB_U), "a racy unit executes again");
    settle();
    let third = engine_ok(&fx, &["build"]);
    assert_eq!(third["executed"], 0, "{third}");
}

#[test]
fn test_script_window_race() {
    let fx = fixture("e2d-script-race");
    // The script rewrites a declared input. Landlock would refuse that write.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    // The script rewrites its own declared input while it runs.
    write(
        &fx.ws.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    if std::path::Path::new(\"race.flag\").exists() {\n        std::fs::remove_file(\"race.flag\").unwrap();\n        std::fs::write(\"data.txt\", \"7\\n\").unwrap();\n    }\n",
        ),
    );
    write(&fx.ws.join("util/race.flag"), "");
    settle();
    let first = engine_ok(&fx, &["build"]);
    assert_eq!(unit(&first, UTIL_RUN)["racy"], true, "{first}");
    settle();
    let second = engine_ok(&fx, &["build"]);
    assert!(executed(&second, UTIL_RUN), "a racy script runs again");
    settle();
    let third = engine_ok(&fx, &["build"]);
    assert_eq!(third["executed"], 0, "{third}");
}

#[test]
fn test_script_keys() {
    let fx = fixture("e2d-script-keys");
    write(
        &fx.ws.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    println!(\"cargo:rerun-if-changed=assets\");\n    println!(\"cargo:rerun-if-changed=absent.txt\");\n    println!(\"cargo:rerun-if-env-changed=UTIL_KNOB_2D\");\n",
        ),
    );
    write(&fx.ws.join("util/assets/a.txt"), "a\n");
    write(&fx.ws.join("util/absent.txt"), "here\n");
    // `sys`'s script declares nothing: its package tree is the input.
    write(
        &fx.ws.join("sys/build.rs"),
        "fn main() {\n    println!(\"cargo:root=/demo/root\");\n}\n",
    );
    settle();
    engine_ok(&fx, &["build"]);
    let step = |what: &str, change: &dyn Fn(), env: &[(&str, &str)], util: bool, sys: bool| {
        change();
        settle();
        let out = xqua_env(&fx.home, &fx.ws, &["build", "--json"], env);
        ok(&out, what);
        let data = json(&out)["data"].clone();
        assert_eq!(executed(&data, UTIL_RUN), util, "{what}: util run");
        assert_eq!(executed(&data, SYS_RUN), sys, "{what}: sys run");
    };
    step(
        "declared path",
        &|| write(&fx.ws.join("util/data.txt"), "8\n"),
        &[],
        true,
        false,
    );
    step(
        "undeclared path",
        &|| write(&fx.ws.join("util/notes.txt"), "x\n"),
        &[],
        false,
        false,
    );
    step(
        "dir entry",
        &|| write(&fx.ws.join("util/assets/b.txt"), "b\n"),
        &[],
        true,
        false,
    );
    step("env", &|| {}, &[("UTIL_KNOB_2D", "1")], true, false);
    step(
        "env unchanged",
        &|| {},
        &[("UTIL_KNOB_2D", "1")],
        false,
        false,
    );
    step(
        "package tree",
        &|| write(&fx.ws.join("sys/notes.txt"), "x\n"),
        &[("UTIL_KNOB_2D", "1")],
        false,
        true,
    );
    // An absent declared path is always stale, as in cargo.
    step(
        "absent path",
        &|| std::fs::remove_file(fx.ws.join("util/absent.txt")).expect("rm"),
        &[("UTIL_KNOB_2D", "1")],
        true,
        false,
    );
    step(
        "absent path again",
        &|| {},
        &[("UTIL_KNOB_2D", "1")],
        true,
        false,
    );
}

#[test]
fn test_script_cutoff_own_package() {
    let fx = fixture("e2d-cutoff");
    // app's script passes a version script to its own bins; util's script
    // declares an input that never reaches its outputs.
    write(
        &fx.ws.join("app/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-env-changed=DEP_DEMO_ROOT\");\n    println!(\"cargo:rerun-if-changed=vers.map\");\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    println!(\"cargo:rustc-link-arg-bins=-Wl,--version-script={dir}/vers.map\");\n    println!(\"cargo:rustc-env=DEMO_ROOT={}\", std::env::var(\"DEP_DEMO_ROOT\").unwrap());\n}\n",
    );
    write(
        &fx.ws.join("app/vers.map"),
        "{ global: main; local: *; };\n",
    );
    write(
        &fx.ws.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    println!(\"cargo:rerun-if-changed=unused.txt\");\n",
        ),
    );
    write(&fx.ws.join("util/unused.txt"), "one\n");
    settle();
    engine_ok(&fx, &["build"]);
    // Only `bs_key` changes: the own bin relinks.
    write(
        &fx.ws.join("app/vers.map"),
        "{ global: main; local: *; };\n# v2\n",
    );
    settle();
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, APP_RUN));
    assert!(
        executed(&run, APP_BIN),
        "the own bin relinks on a link-arg file"
    );
    // util's run re-executes with equal outputs: its own lib recompiles,
    // the downstream bin does not.
    write(&fx.ws.join("util/unused.txt"), "two\n");
    settle();
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, UTIL_RUN));
    assert!(
        executed(&run, UTIL_LIB_U),
        "bs_key is folded into its own units"
    );
    assert!(
        !executed(&run, APP_BIN),
        "downstream rebuilds only on output change"
    );
}

/// `(label, record)` for every executed unit of a run.
fn records(fx: &Fx, data: &Value) -> Vec<(String, xqua_build::ResultRecord)> {
    let labels: BTreeMap<String, String> = data["receipt"]["units"]
        .as_array()
        .expect("units")
        .iter()
        .filter_map(|u| {
            Some((
                u["action_key"].as_str()?.to_string(),
                u["unit"].as_str()?.to_string(),
            ))
        })
        .collect();
    engine_records(&fx.home, &data["receipt"])
        .into_iter()
        .map(|(_, record, _)| (labels[&record.key].clone(), record))
        .collect()
}

#[test]
fn test_script_env() {
    let fx = fixture("e2d-script-env");
    for (release, assertions) in [(false, true), (true, false)] {
        let args: &[&str] = if release {
            &["build", "--release"]
        } else {
            &["build"]
        };
        let data = engine_ok(&fx, args);
        let all = records(&fx, &data);
        let get = |label: &str| {
            &all.iter()
                .find(|(l, _)| l == label)
                .unwrap_or_else(|| panic!("{label} did not execute"))
                .1
        };
        let util_run = get(UTIL_RUN);
        assert_eq!(
            util_run.env.get("CARGO_CFG_FEATURE").map(String::as_str),
            Some("")
        );
        assert_eq!(
            util_run.env.contains_key("CARGO_CFG_DEBUG_ASSERTIONS"),
            assertions,
            "release={release}"
        );
        let profile = if release { "release" } else { "debug" };
        let engine_dir = data["receipt"]["engine_dir"].as_str().expect("engine dir");
        let ld = &util_run.env["LD_LIBRARY_PATH"];
        assert!(
            ld.starts_with(&format!(
                "{engine_dir}/{profile}:{engine_dir}/{profile}/deps:"
            )),
            "{ld}"
        );
        assert!(
            ld.contains("/lib/rustlib/x86_64-unknown-linux-gnu/lib:"),
            "{ld}"
        );
        assert_eq!(util_run.env["PROFILE"], profile);
        assert_eq!(util_run.env["CARGO_ENCODED_RUSTFLAGS"], "");
        assert_eq!(
            get(SYS_RUN)
                .env
                .get("CARGO_MANIFEST_LINKS")
                .map(String::as_str),
            Some("demo")
        );
        assert!(!util_run.env.contains_key("CARGO_MANIFEST_LINKS"));
    }
}

#[test]
fn test_directive_reach() {
    let fx = fixture("e2d-reach");
    // sys (a lib with a script) adds a search dir and a native lib.
    write(
        &fx.ws.join("sys/build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:root=/demo/root\");\n    println!(\"cargo:rustc-link-search=native={}\", std::env::var(\"OUT_DIR\").unwrap());\n    println!(\"cargo:rustc-link-lib=dylib=m\");\n}\n",
    );
    settle();
    let data = engine_ok(&fx, &["build"]);
    let all = records(&fx, &data);
    let argv = |label: &str| -> Vec<String> {
        all.iter()
            .find(|(l, _)| l == label)
            .unwrap_or_else(|| panic!("{label} did not execute"))
            .1
            .argv
            .clone()
    };
    let flag = |label: &str, name: &str, pred: &dyn Fn(&str) -> bool| -> Option<usize> {
        argv(label)
            .windows(2)
            .position(|w| w[0] == name && pred(&w[1]))
    };
    let search = |v: &str| v.starts_with("native=") && v.ends_with("/out");
    let lib = |v: &str| v == "dylib=m";
    // -L reaches the lib and every dependent; -l the lib only; -L before -l.
    let sys_l = flag(SYS_LIB, "-L", &search).expect("sys lib -L");
    let sys_lib = flag(SYS_LIB, "-l", &lib).expect("sys lib -l");
    assert!(sys_l < sys_lib, "every -L precedes every -l");
    assert!(
        flag(APP_BIN, "-L", &search).is_some(),
        "a dependent gets -L"
    );
    assert!(
        flag(APP_BIN, "-l", &lib).is_none(),
        "a dependent never gets -l"
    );
    assert!(
        flag(UTIL_LIB_U, "-L", &search).is_none(),
        "a non-dependent gets nothing"
    );
    // A script's cfg reaches its own lib only; its rustc-env its own units.
    let has_cfg = |label: &str| flag(label, "--cfg", &|v| v == "util_cfg").is_some();
    assert!(has_cfg(UTIL_LIB_U));
    assert!(!has_cfg(APP_BIN));
    let env = |label: &str| {
        all.iter()
            .find(|(l, _)| l == label)
            .expect("unit")
            .1
            .env
            .clone()
    };
    assert_eq!(
        env(APP_BIN).get("DEMO_ROOT").map(String::as_str),
        Some("/demo/root")
    );
    assert!(!env(UTIL_LIB_U).contains_key("DEMO_ROOT"));
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
}

/// The folder of a `rustc-link-search` is an input by its direct entries.
#[test]
fn test_link_search_folder_inputs() {
    let fx = fixture("e2d-link-search");
    let (libs, real) = (fx.ws.join("libs"), fx.ws.join("real"));
    let put = |path: PathBuf, body: &str| {
        write(&path, body);
        settle();
    };
    let search = |lines: &str| {
        put(
            fx.ws.join("sys/build.rs"),
            &format!(
                "fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:rerun-if-changed=lib.txt\");\n    println!(\"cargo:root=/demo/root\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    let _ = &out;\n    let libs = {:?};\n    let _ = libs;\n{lines}}}\n",
                libs.display().to_string()
            ),
        );
    };
    let relinks = |verb: &str| executed(&engine_ok(&fx, &[verb]), APP_BIN);
    put(fx.ws.join("sys/lib.txt"), "one");
    put(real.join("libreal.so.1"), "one");
    put(libs.join("liba.a"), "one");
    put(libs.join("sub/libb.a"), "one");
    symlink("../real/libreal.so.1", libs.join("libreal.so")).expect("link");

    for kind in ["native=", ""] {
        search(&format!(
            "    println!(\"cargo:rustc-link-search={kind}{{libs}}\");\n"
        ));
        assert!(relinks("build"), "{kind}");
        assert!(!relinks("build"), "{kind}: nothing changed");
        put(libs.join("sub/libb.a"), kind);
        assert!(!relinks("build"), "{kind}: a subfolder is not searched");
        put(libs.join("liba.a"), &format!("changed {kind}"));
        assert!(relinks("build"), "{kind}: a changed library");
    }
    put(real.join("libreal.so.1"), "two");
    assert!(relinks("build"), "a changed target of a link");
    put(libs.join("libnew.a"), "new");
    assert!(relinks("build"), "an added library");
    std::fs::remove_file(libs.join("libnew.a")).expect("remove");
    assert!(relinks("build"), "a removed library");
    assert!(!relinks("build"));

    // A framework is a subfolder, also when the folder is named twice.
    search(
        "    println!(\"cargo:rustc-link-search=framework={libs}\");\n    println!(\"cargo:rustc-link-search=native={libs}\");\n",
    );
    assert!(relinks("build"));
    put(libs.join("sub/libb.a"), "framework");
    assert!(relinks("build"), "below a framework folder");
    assert!(!relinks("build"));

    // rustc joins a verbatim library name to the folder.
    search(
        "    println!(\"cargo:rustc-link-search=native={libs}\");\n    println!(\"cargo:rustc-link-lib=dylib:+verbatim=sub/libb.a\");\n",
    );
    assert!(relinks("check"));
    put(libs.join("sub/libb.a"), "verbatim");
    assert!(relinks("check"), "a library name with a folder");
    assert!(!relinks("check"));

    // The caller can name such a library too. A comment is a valid linker script.
    search("    println!(\"cargo:rustc-link-search=native={libs}\");\n");
    put(libs.join("sub/libb.a"), "/* one */");
    for flags in [
        &["-ldylib:+verbatim=sub/libb.a"][..],
        &["-l", "dylib:+verbatim=sub/libb.a"],
    ] {
        let mut args = vec!["rustc", "-p", "app", "--bin", "app", "--"];
        args.extend(flags);
        let relinks = || executed(&engine_ok(&fx, &args), APP_BIN);
        assert!(relinks(), "{flags:?}");
        assert!(!relinks(), "{flags:?}: nothing changed");
        put(libs.join("sub/libb.a"), &format!("/* {} */", flags.len()));
        assert!(relinks(), "{flags:?}: a library name with a folder");
    }

    // The objects of a thin archive lie elsewhere, often in a subfolder.
    put(libs.join("libthin.a"), "!<thin>\n/");
    assert!(relinks("build"));
    assert!(!relinks("build"));
    put(libs.join("sub/libb.a"), "member");
    assert!(relinks("build"), "a member of a thin archive");
    assert!(!relinks("build"));
    std::fs::remove_file(libs.join("libthin.a")).expect("remove");

    // `OUT_DIR` and its subfolders are inputs as a whole.
    for (dir, file) in [
        ("", "libown.a"),
        ("/libs", "libs/libown.a"),
        ("", "sub/libown.a"),
    ] {
        search(&format!(
            "    let file = format!(\"{{out}}/{file}\");\n    std::fs::create_dir_all(std::path::Path::new(&file).parent().unwrap()).unwrap();\n    std::fs::copy(\"lib.txt\", file).unwrap();\n    println!(\"cargo:rustc-link-search=native={{out}}{dir}\");\n"
        ));
        assert!(relinks("build"), "{file}");
        assert!(!relinks("build"), "{file}: nothing changed");
        put(fx.ws.join("sys/lib.txt"), file);
        assert!(relinks("build"), "{file}: a library that the script made");
    }
}

#[test]
fn test_signal_ends_the_reading_of_a_large_folder() {
    let fx = fixture("e2d-signal-digest");
    for directive in ["rerun-if-changed", "rustc-link-search=native"] {
        let big = fx.dir.join(directive.replace('=', "-"));
        write(&big.join("small"), "");
        write(
            &fx.ws.join("sys/build.rs"),
            &format!(
                "fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    println!(\"cargo:root=/demo/root\");\n    println!(\"cargo:{directive}={}\");\n}}\n",
                big.display()
            ),
        );
        settle();
        engine_ok(&fx, &["build"]);
        // 50 GiB without blocks on the disk: minutes to read.
        for index in 0..800 {
            let file = std::fs::File::create(big.join(format!("f{index}"))).expect("create");
            file.set_len(64 << 20).expect("set_len");
        }
        let mut child = command(&fx.home, &fx.ws)
            .arg("build")
            .spawn()
            .expect("spawn xqua");
        std::thread::sleep(Duration::from_secs(2));
        assert!(child.try_wait().expect("wait").is_none(), "still reading");
        let killed = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        assert!(killed.expect("kill").success());
        let start = std::time::Instant::now();
        let status = child.wait().expect("wait");
        assert_eq!(status.code(), Some(130), "{directive}");
        assert!(start.elapsed() < Duration::from_secs(30), "{directive}");
        std::fs::remove_dir_all(&big).expect("remove");
        write(&big.join("small"), "");
        engine_ok(&fx, &["build"]);
    }
}

/// Add `dep` to the lock's dependency list of path package `pkg`.
fn lock_dep(ws: &Path, pkg: &str, dep: &str) {
    let path = ws.join("Cargo.lock");
    let text = std::fs::read_to_string(&path).expect("lock");
    let from = format!("[[package]]\nname = \"{pkg}\"\nversion = \"0.1.0\"\n");
    assert!(text.contains(&from), "{pkg} in the lock");
    let to = format!("{from}dependencies = [\n \"{dep}\",\n]\n");
    std::fs::write(&path, text.replacen(&from, &to, 1)).expect("lock");
}

#[test]
fn test_links() {
    let fx = fixture("e2d-links");
    // util reaches sys only through a build-dependency: no `DEP_*`.
    let manifest = fx.ws.join("util/Cargo.toml");
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    write(
        &manifest,
        &format!("{text}\n[build-dependencies]\nsys = {{ path = \"../sys\" }}\n"),
    );
    lock_dep(&fx.ws, "util", "sys");
    settle();
    let data = engine_ok(&fx, &["build"]);
    let all = records(&fx, &data);
    let env = |label: &str| {
        all.iter()
            .find(|(l, _)| l == label)
            .expect("unit")
            .1
            .env
            .clone()
    };
    assert_eq!(
        env(APP_RUN).get("DEP_DEMO_ROOT").map(String::as_str),
        Some("/demo/root")
    );
    assert!(
        !env(UTIL_RUN).keys().any(|k| k.starts_with("DEP_")),
        "{:?}",
        env(UTIL_RUN)
    );
    // A second package with the same `links` value is refused before compiling.
    let util = fx.ws.join("util/Cargo.toml");
    let text = std::fs::read_to_string(&util).expect("manifest");
    write(
        &util,
        &text.replacen(
            "edition = \"2021\"\n",
            "edition = \"2021\"\nlinks = \"demo\"\n",
            1,
        ),
    );
    let out = engine(&fx, &["build"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert_eq!(error_code(&out), "conformance.links_duplicate");
}

#[test]
fn test_pipelining() {
    let fx = fixture("e2d-pipeline");
    // The stand-in rustc records pipeline order beside the workspace.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    // util's lib depends on sys's lib: it may start on sys's metadata.
    let manifest = fx.ws.join("util/Cargo.toml");
    let text = std::fs::read_to_string(&manifest).expect("manifest");
    write(
        &manifest,
        &format!("{text}\n[dependencies]\nsys = {{ path = \"../sys\" }}\n"),
    );
    lock_dep(&fx.ws, "util", "sys");
    // A barrier, never a timing window: the sys compile finishes its outputs
    // and then holds its exit until the util compile has started (at most
    // `limit` ticks of 50 ms); the util compile notes whether sys had exited
    // when it started, then releases sys. A pipelined consumer is therefore
    // always `before`; one that waits for exit is `after`, once the bound
    // runs out.
    let ctl = fx.dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let body = format!(
        "#!/bin/sh\nctl={ctl}\ncase \" $* \" in\n  *\" --crate-name sys \"*\" --crate-type lib \"*)\n    {real} \"$@\"; code=$?\n    i=0; limit=$(cat $ctl/limit)\n    while [ ! -e $ctl/util-started ] && [ $i -lt $limit ]; do sleep 0.05; i=$((i+1)); done\n    touch $ctl/sys-exited; exit $code;;\n  *\" --crate-name util \"*\" --crate-type lib \"*)\n    if [ -e $ctl/sys-exited ]; then touch $ctl/util-after; else touch $ctl/util-before; fi\n    touch $ctl/util-started;;\nesac\nexec {real} \"$@\"\n",
        ctl = ctl.display(),
        real = real_tool("rustc").display()
    );
    let tc = path_toolchain(&fx.dir.join("tc-pipe"), Some(body));
    use_path_toolchain(&fx.ws, &tc);
    // Build mode: a long bound, so only a missing pipeline reaches it.
    write(&ctl.join("limit"), "2400\n");
    settle();
    let data = engine_ok(&fx, &["build", "-j", "4"]);
    assert!(
        ctl.join("util-before").exists(),
        "util waited for sys to exit: {data}"
    );
    assert!(!ctl.join("util-after").exists());
    // The link unit still waits for every closure lib to finish.
    assert_eq!(run_app(&fx), "alpha 1 7 3 42 /demo/root");
    // In check mode nothing is pipelined: a consumer waits for exit, so sys
    // holds for its short bound and then exits first.
    for name in ["util-before", "util-started", "sys-exited"] {
        std::fs::remove_file(ctl.join(name)).expect("rm");
    }
    write(&ctl.join("limit"), "40\n");
    engine_ok(&fx, &["check", "-j", "4"]);
    assert!(
        ctl.join("util-after").exists(),
        "a check-mode consumer started before exit"
    );
}

fn empty_commit(cwd: &Path) {
    git(
        cwd,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "empty",
        ],
    );
}

fn git_head(cwd: &Path) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(["rev-parse", "HEAD"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git rev-parse");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A script that stamps `git rev-parse HEAD` and declares the usual
/// `../.git/HEAD` and ref paths. In the main checkout the ref file changes on
/// commit; in a linked worktree `.git` is a file, so both paths are absent
/// and, as in cargo 1.97.1, the script reruns every time and the
/// binary always embeds the current HEAD.
#[test]
fn test_script_git_head() {
    let fx = fixture("e2d-git-head");
    // `git rev-parse` locks `.git`. The sandbox keeps the workspace read-only.
    home_config(
        &fx.home,
        "[build]\nsandbox = \"off\"\nlink_splice = \"off\"\n",
    );
    write(
        &fx.ws.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    println!(\"cargo:rerun-if-changed=../.git/HEAD\");\n    println!(\"cargo:rerun-if-changed=../.git/refs/heads/main\");\n    let head = std::process::Command::new(\"git\").env(\"GIT_CONFIG_GLOBAL\", \"/dev/null\").env(\"GIT_CONFIG_NOSYSTEM\", \"1\").args([\"rev-parse\", \"HEAD\"]).output().unwrap();\n    println!(\"cargo:rustc-env=UTIL_HEAD={}\", String::from_utf8(head.stdout).unwrap().trim());\n",
        ),
    );
    write(
        &fx.ws.join("util/src/lib.rs"),
        &format!("{UTIL_LIB}\npub const HEAD: &str = env!(\"UTIL_HEAD\");\n"),
    );
    write(
        &fx.ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"{}\", util::HEAD);\n}\n",
    );
    commit_all(&fx.ws, "stamp head");
    settle();
    engine_ok(&fx, &["build"]);
    assert_eq!(run_app(&fx), git_head(&fx.ws));
    settle();
    assert_eq!(engine_ok(&fx, &["build"])["executed"], 0);
    // A commit with an equal tree changes the stamped ref.
    empty_commit(&fx.ws);
    settle();
    let run = engine_ok(&fx, &["build"]);
    assert!(executed(&run, UTIL_RUN), "the script key follows HEAD");
    assert_eq!(run_app(&fx), git_head(&fx.ws));

    // A linked worktree: `.git` is a file, so `../.git/HEAD` is absent.
    let wt = fx.dir.join("wt");
    git(
        &fx.ws,
        &["worktree", "add", "-q", "-b", "wt", wt.to_str().unwrap()],
    );
    settle();
    let build_wt = || {
        let out = xqua(&fx.home, &wt, &["build", "--json"]);
        ok(&out, "worktree build");
        json(&out)["data"].clone()
    };
    let app_wt = || {
        let out = Command::new(wt.join("target/debug/app"))
            .output()
            .expect("run app");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    build_wt();
    assert_eq!(app_wt(), git_head(&wt));
    settle();
    let again = build_wt();
    assert!(
        executed(&again, UTIL_RUN),
        "an absent rerun-if-changed path reruns the script every time: {again}"
    );
    empty_commit(&wt);
    settle();
    build_wt();
    assert_eq!(app_wt(), git_head(&wt), "the binary embeds the new HEAD");
}

#[test]
fn test_via_routing() {
    let fx = fixture("e2d-via");
    let native = engine_ok(&fx, &["check"]);
    assert!(native["enginekey"].is_string());
    let bridge = engine(&fx, &["check", "--via", "cargo"]);
    ok(&bridge, "bridge check");
    let data = json(&bridge)["data"].clone();
    assert!(data["buildkey"].is_string(), "{data}");
    assert!(data.get("enginekey").is_none_or(Value::is_null));
    let clippy = engine_ok(&fx, &["clippy"]);
    assert!(clippy["enginekey"].is_string(), "{clippy}");
    let clippy_bridge = engine(&fx, &["clippy", "--via", "cargo"]);
    ok(&clippy_bridge, "bridge clippy");
    let clippy_data = json(&clippy_bridge)["data"].clone();
    assert!(clippy_data["buildkey"].is_string(), "{clippy_data}");
    for args in [
        &["build", "--json", "--via", "native"][..],
        &["clippy", "--json", "--via", "native"][..],
    ] {
        let out = xqua(&fx.home, &fx.ws, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(error_code(&out), "conformance.unsupported", "{args:?}");
    }
}

/// A refusal before any rustc ran: exit 2, the code, and no engine dir with
/// compiled output.
fn refused(fx: &Fx, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut all = vec![args[0], "--json"];
    all.extend_from_slice(&args[1..]);
    let out = xqua_env(&fx.home, &fx.ws, &all, env);
    assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    let dirs = fx.home.join("build/engine/dirs");
    for key in dir_names(&dirs) {
        let deps = dirs.join(&key).join("debug/deps");
        assert!(
            dir_names(&deps).is_empty(),
            "{args:?} compiled before refusing"
        );
    }
    error_code(&out)
}

#[test]
fn test_engine_refusals() {
    let fx = fixture("e2d-refusals");
    let edit = |path: &str, from: &str, to: &str| {
        let file = fx.ws.join(path);
        let text = std::fs::read_to_string(&file).expect("read");
        assert!(text.contains(from), "{path}: {from}");
        std::fs::write(&file, text.replacen(from, to, 1)).expect("write");
    };
    let with = |path: &str, from: &str, to: &str, args: &[&str], code: &str| {
        let file = fx.ws.join(path);
        let saved = std::fs::read(&file).ok();
        if from.is_empty() {
            write(&file, to);
        } else {
            edit(path, from, to);
        }
        assert_eq!(refused(&fx, args, &[]), code, "{path}");
        match saved {
            Some(bytes) => std::fs::write(&file, bytes).expect("restore"),
            None => std::fs::remove_file(&file).expect("remove"),
        }
    };
    assert_eq!(
        refused(&fx, &["build", "--frobnicate"], &[]),
        "conformance.argv_unsupported"
    );
    assert_eq!(
        refused(&fx, &["build", "--target", "custom.json"], &[]),
        "conformance.argv_unsupported"
    );
    assert_eq!(
        refused(&fx, &["build"], &[("XQUA_IN_ACTION", "1")]),
        "conformance.nested_engine"
    );
    assert_eq!(
        refused(&fx, &["build"], &[("RUSTFLAGS", "-Zthreads=1")]),
        "conformance.rustflags_refused"
    );
    // Dangerous/invalid rustflags and empty linkers in env fail closed.
    for (name, value, code) in [
        (
            "CARGO_BUILD_RUSTFLAGS",
            "-C extra_filename=-x",
            "conformance.rustflags_refused",
        ),
        (
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "@argfile",
            "conformance.rustflags_refused",
        ),
        (
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "",
            "conformance.linker_refused",
        ),
        (
            "CARGO_PROFILE_DEV_OPT_LEVEL",
            "1",
            "conformance.config_refused",
        ),
        (
            "CARGO_PROFILE_RELEASE_LTO",
            "true",
            "conformance.config_refused",
        ),
        ("CARGO_BUILD_WARNINGS", "deny", "conformance.config_refused"),
        (
            "CARGO_BUILD_TARGET",
            "x86_64-unknown-linux-gnu",
            "conformance.config_refused",
        ),
    ] {
        assert_eq!(refused(&fx, &["build"], &[(name, value)]), code, "{name}");
    }
    // Compiler and wrapper overrides, each with a binary that
    // would run if the name were honoured.
    let decoy = fx.dir.join("decoy-rustc");
    script(
        &decoy,
        "#!/bin/sh
exit 0
",
    );
    let decoy = decoy.to_str().unwrap();
    for name in [
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTDOC",
    ] {
        assert_eq!(
            refused(&fx, &["build"], &[(name, decoy)]),
            "conformance.rustc_override",
            "{name}"
        );
    }
    // The caller's cargo home config, which plain cargo applies,
    // under the same deny rules as the repository's; `CARGO_HOME`, else
    // `$HOME/.cargo`, and both file names.
    let host_target = "[target.x86_64-unknown-linux-gnu]";
    for (n, (file, text, code)) in [
        (
            "config.toml",
            "[build]\nrustflags = [\"-Zthreads=1\"]\n".to_string(),
            "conformance.rustflags_refused",
        ),
        (
            "config.toml",
            "[profile.dev]\nopt-level = 1\n".to_string(),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            format!("{host_target}\nlinker = \"\"\n"),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            format!("{host_target}\nrustflags = [\"--out-dir\", \"/tmp\"]\n"),
            "conformance.rustflags_refused",
        ),
        (
            "config.toml",
            "[build]\nwarnings = \"deny\"\n".to_string(),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            "[target.x86_64-unknown-linux-gnu.demo]\nrustc-link-lib = [\"z\"]\n".to_string(),
            "conformance.config_refused",
        ),
        (
            "config",
            format!("[build]\nrustc = \"{decoy}\"\n"),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            format!("[build]\nrustc-wrapper = \"{decoy}\"\n"),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            format!("[build]\nrustc-workspace-wrapper = \"{decoy}\"\n"),
            "conformance.config_refused",
        ),
        (
            "config.toml",
            format!("[build]\nrustdoc = \"{decoy}\"\n"),
            "conformance.config_refused",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let cargo_home = fx.dir.join(format!("cargo-home-{n}"));
        write(&cargo_home.join(file), &text);
        assert_eq!(
            refused(
                &fx,
                &["build"],
                &[("CARGO_HOME", cargo_home.to_str().unwrap())]
            ),
            code,
            "CARGO_HOME {file}: {text}"
        );
        let user = fx.dir.join(format!("user-{n}"));
        write(&user.join(".cargo").join(file), &text);
        assert_eq!(
            refused(
                &fx,
                &["build"],
                &[
                    ("CARGO_HOME", ""),
                    ("HOME", user.to_str().unwrap()),
                    ("RUSTUP_HOME", rustup_home().to_str().unwrap()),
                ]
            ),
            code,
            "$HOME/.cargo/{file}: {text}"
        );
    }
    assert_eq!(
        refused(&fx, &["build", "-p", "util", "--features", "nope"], &[]),
        "build.feature_unknown"
    );
    with(
        "Cargo.toml",
        "",
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"util\", \"sys\", \"pm\"]\n\n[profile.dev]\nlto = \"bogus\"\n",
        &["build"],
        "conformance.profile_key",
    );
    with(
        "util/Cargo.toml",
        "edition = \"2021\"\n",
        "edition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
        &["build"],
        "conformance.target_kind",
    );
    with(
        "util/Cargo.toml",
        "edition = \"2021\"\n",
        "edition = \"2021\"\nlinks = \"demo\"\n",
        &["build"],
        "conformance.links_duplicate",
    );
    // A registry requirement the lock does not satisfy is the inherited bridge
    // `lock.stale`; a path edge the lock does not list is the engine's own.
    with(
        "app/Cargo.toml",
        "alpha = \"=1.0.0\"",
        "alpha = \"^1.0.1\"",
        &["build"],
        "lock.stale",
    );
    with(
        "util/Cargo.toml",
        "edition = \"2021\"\n",
        "edition = \"2021\"\n\n[dependencies]\nsys = { path = \"../sys\" }\n",
        &["build"],
        "conformance.lock_mismatch",
    );
    with(
        ".cargo/config.toml",
        "",
        "[target.x86_64-unknown-linux-gnu]\nlinker = \"\"\n",
        &["build"],
        "conformance.config_refused",
    );
    with(
        ".cargo/config.toml",
        "",
        "[build]\nrustflags = [\"-Cincremental=/tmp\"]\n",
        &["build"],
        "conformance.rustflags_refused",
    );
    with(
        ".cargo/config.toml",
        "",
        "[profile.dev]\nopt-level = 1\n",
        &["build"],
        "conformance.config_refused",
    );
    with(
        ".cargo/config.toml",
        "",
        "[build]\nwarnings = \"deny\"\n",
        &["build"],
        "conformance.config_refused",
    );
    with(
        ".cargo/config.toml",
        "",
        "[target.x86_64-unknown-linux-gnu.demo]\nrustc-link-lib = [\"z\"]\n",
        &["build"],
        "conformance.config_refused",
    );
    with(
        ".cargo/config.toml",
        "",
        "[env]\nKNOB = { value = \"x\", force = true }\n",
        &["build"],
        "conformance.config_refused",
    );
    // A script directive the engine does not support refuses after that
    // run, before any consumer.
    let file = fx.ws.join("sys/build.rs");
    write(
        &file,
        "fn main() {\n    println!(\"cargo::rustc-frobnicate=1\");\n}\n",
    );
    settle();
    let out = engine(&fx, &["build"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // The run itself ends: exit 2 with the code as its diagnosis, and the
    // consumers of `sys` never started.
    let env = json(&out);
    assert_eq!(env["ok"], false, "{env}");
    assert_eq!(env["data"]["exit"], 2, "{env}");
    assert!(env.get("error").is_none(), "{env}");
    let data = env["data"].clone();
    assert_eq!(data["diagnosis"], "conformance.script_directive", "{data}");
    assert_eq!(unit(&data, APP_BIN)["action_key"], Value::Null);
    assert_eq!(unit(&data, SYS_LIB)["action_key"], Value::Null);
    // Inert for a host build: accepted (after every refusal, since it
    // compiles).
    git(&fx.ws, &["checkout", "sys/build.rs"]);
    settle();
    ok(
        &xqua_env(
            &fx.home,
            &fx.ws,
            &["check", "--json"],
            &[
                ("CARGO_BUILD_WARNINGS", "warn"),
                ("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", "cc"),
                ("CARGO_INCREMENTAL", "0"),
                ("CARGO_UNSTABLE_BUILD_STD", "core"),
            ],
        ),
        "inert cargo env",
    );
}

#[test]
fn test_engine_gc() {
    let fx = fixture("e2d-gc");
    // A second checkout of the same workspace: its own engine dir.
    let second = fx.dir.join("ws2");
    copy_tree(&fx.ws, &second);
    let _ = std::fs::remove_dir_all(second.join("target"));
    settle();
    let a = engine_ok(&fx, &["check"]);
    let out = xqua(&fx.home, &second, &["check", "--json"]);
    ok(&out, "second checkout");
    let b = json(&out)["data"].clone();
    assert_ne!(a["enginekey"], b["enginekey"]);
    let dirs = fx.home.join("build/engine/dirs");
    let evicted = |reason: &str| {
        events(&fx.home)
            .iter()
            // The joint ceiling also evicts shared entries, counted apart.
            .filter(|e| {
                e["kind"] == "build.evicted"
                    && e["data"]["reason"] == reason
                    && e["data"]["kind"] != "shared"
            })
            .count()
    };
    // Root gone.
    std::fs::rename(&second, fx.dir.join("ws2-moved")).expect("move");
    engine_ok(&fx, &["check"]);
    assert_eq!(evicted("root_gone"), 1);
    assert!(!dirs.join(b["enginekey"].as_str().unwrap()).exists());
    std::fs::rename(fx.dir.join("ws2-moved"), &second).expect("move back");
    let out = xqua(&fx.home, &second, &["check", "--json"]);
    ok(&out, "second checkout again");
    // Over the engine budget: the other dir goes, never the pending one; a
    // locked one is skipped.
    let other = b["enginekey"].as_str().unwrap().to_string();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(
            fx.home
                .join("build/engine/locks")
                .join(format!("{other}.lock")),
        )
        .expect("lock file");
    lock.lock().expect("hold rank 26");
    home_config(&fx.home, "\n[build]\nengine_dir_budget_bytes = 1\n");
    engine_ok(&fx, &["check"]);
    assert_eq!(evicted("over_budget"), 0, "a locked dir is skipped");
    assert!(dirs.join(&other).exists());
    lock.unlock().expect("unlock");
    drop(lock);
    let run = engine_ok(&fx, &["check"]);
    assert_eq!(evicted("over_budget"), 1);
    assert!(!dirs.join(&other).exists());
    assert!(
        dirs.join(run["enginekey"].as_str().unwrap()).exists(),
        "the pending dir stays"
    );
    // The joint ceiling.
    let out = xqua(&fx.home, &second, &["check", "--json"]);
    ok(&out, "second checkout third");
    home_config(&fx.home, "\n[build]\njoint_dir_budget_bytes = 1\n");
    engine_ok(&fx, &["check"]);
    assert_eq!(evicted("joint_budget"), 1);
    // Low disk after eviction.
    home_config(
        &fx.home,
        "\n[build]\nlow_disk_bytes = 9223372036854775807\n",
    );
    let out = engine(&fx, &["check"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_code(&out), "build.disk_full", "{}", stderr(&out));
}

fn events(home: &Path) -> Vec<Value> {
    if !home.exists() {
        return Vec::new();
    }
    let output = xqua(home, home, &["events", "--json"]);
    ok(&output, "xqua events");
    json(&output)["data"]["events"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

// ---- gates

struct GateFx {
    fx: Fx,
    worktree: PathBuf,
    session: String,
    ws_toml: PathBuf,
}

fn gate_fixture(tag: &str) -> GateFx {
    let fx = fixture(tag);
    let home = &fx.home;
    let added = xqua(
        home,
        &fx.dir,
        &["repo", "add", fx.ws.to_str().unwrap(), "--json"],
    );
    ok(&added, "repo add");
    let repo_id = json(&added)["data"]["repo_id"]
        .as_str()
        .expect("repo id")
        .to_string();
    let wsdir = fx.dir.join("xws");
    ok(
        &xqua(
            home,
            &fx.dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "xws",
            ],
        ),
        "workspace init",
    );
    let ws_toml = wsdir.join("xqua.toml");
    std::fs::write(
        &ws_toml,
        format!(
            "[workspace]\nschema = 1\nname = \"xws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n[sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n"
        ),
    )
    .expect("xqua.toml");
    let created = xqua(
        home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "xws",
            "--repo",
            "ws",
            "--slug",
            "s1",
            "--json",
        ],
    );
    ok(&created, "session new");
    let created = json(&created);
    let session = created["data"]["id"].as_str().expect("id").to_string();
    let worktree = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok(
        &xqua(home, &worktree, &["session", "open", &session]),
        "session open",
    );
    settle();
    GateFx {
        fx,
        worktree,
        session,
        ws_toml,
    }
}

impl GateFx {
    fn declare(&self, name: &str, argv: &[&str]) {
        let mut text = std::fs::read_to_string(&self.ws_toml).expect("toml");
        let rendered: Vec<String> = argv.iter().map(|arg| format!("{arg:?}")).collect();
        text.push_str(&format!(
            "\n[[gates.checks]]\nname = \"{name}\"\nargv = [{}]\n",
            rendered.join(", ")
        ));
        std::fs::write(&self.ws_toml, text).expect("write toml");
    }

    fn gate(&self, name: &str, argv: &[&str], env: &[(&str, &str)]) -> Output {
        let mut args = vec!["run", "--gate", name, "--in", &self.session, "--json", "--"];
        args.extend_from_slice(argv);
        xqua_env(&self.fx.home, &self.worktree, &args, env)
    }

    fn gate_records(&self) -> Vec<Value> {
        let listed = xqua(
            &self.fx.home,
            &self.worktree,
            &[
                "evidence",
                "ls",
                "--session",
                &self.session,
                "--kind",
                "gate",
                "--json",
            ],
        );
        ok(&listed, "evidence ls");
        json(&listed)["data"]["records"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }
}

const ENGINE_GATE: [&str; 2] = ["xqua", "build"];

#[test]
fn test_gate_engine_in_process() {
    let g = gate_fixture("e2d-gate");
    g.declare("build", &ENGINE_GATE);
    // A dev run first: the gate still re-executes every path-package unit.
    let dev = xqua(
        &g.fx.home,
        &g.worktree,
        &["build", "--in", &g.session, "--json"],
    );
    ok(&dev, "dev build");
    let fake = g.fx.dir.join("fake-bin");
    let marker = g.fx.dir.join("child-xqua-ran");
    script(
        &fake.join("xqua"),
        &format!("#!/bin/sh\ntouch {}\nexit 3\n", marker.display()),
    );
    let path = format!(
        "{}:{}",
        fake.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let gate = g.gate("build", &ENGINE_GATE, &[("PATH", &path)]);
    ok(&gate, "gate");
    assert!(!marker.exists(), "the gate spawned a child xqua");
    let records = g.gate_records();
    assert_eq!(records.len(), 1);
    let id = records[0]["id"].as_str().expect("gate evidence id");
    let shown = xqua(&g.fx.home, &g.worktree, &["evidence", "show", id, "--json"]);
    ok(&shown, "evidence show");
    let body = &json(&shown)["data"]["body"];
    assert_eq!(body["body"]["gate_name"], "build");
    assert_eq!(body["body"]["exit"], 0);
    assert_eq!(body["body"]["input_tree"], body["body"]["commit_tree"]);
    let receipts = g.fx.home.join("build/receipts");
    let receipt: Value = dir_names(&receipts)
        .iter()
        .filter(|name| name.starts_with("engine-"))
        .map(|name| {
            serde_json::from_slice::<Value>(&std::fs::read(receipts.join(name)).unwrap()).unwrap()
        })
        .find(|r| r["purpose"] == "gate")
        .expect("a gate receipt");
    for u in receipt["units"].as_array().unwrap() {
        let label = u["unit"].as_str().unwrap();
        if ["util ", "sys ", "pm ", "app "]
            .iter()
            .any(|p| label.starts_with(p))
        {
            assert_eq!(u["fresh"], false, "{label} was fresh in a gate");
        }
    }
}

/// A gate takes no looks: a source that is young by its times is racy, although it
/// stands still and the slot of the dev run before names it.
#[test]
fn test_gate_keeps_one_second() {
    let g = gate_fixture("e2d-gate-second");
    g.declare("build", &ENGINE_GATE);
    let dev = xqua(&g.fx.home, &g.worktree, &["build", "--in", &g.session]);
    ok(&dev, "dev build");
    let source = g.worktree.join("util/src/lib.rs");
    write(&source, &format!("{UTIL_LIB}\n// edited\n"));
    commit_all(&g.worktree, "an edit");
    let ahead = std::time::SystemTime::now() + Duration::from_secs(3600);
    let file = std::fs::File::options().write(true).open(&source);
    file.expect("open").set_modified(ahead).expect("touch");
    ok(&g.gate("build", &ENGINE_GATE, &[]), "gate");
    let receipts = g.fx.home.join("build/receipts");
    let receipt = dir_names(&receipts)
        .iter()
        .filter(|name| name.starts_with("engine-"))
        .map(|name| std::fs::read(receipts.join(name)).expect("receipt"))
        .map(|bytes| serde_json::from_slice::<Value>(&bytes).expect("json"))
        .find(|receipt| receipt["purpose"] == "gate")
        .expect("a gate receipt");
    assert_eq!(
        unit(&serde_json::json!({ "receipt": receipt }), UTIL_LIB_U)["racy"],
        true
    );
}

/// A gate forwards no caller environment to rustc or build
/// scripts. A commit that needs `RUSTC_BOOTSTRAP` builds in a dev run with
/// the caller's value, and its gate still fails and seals no evidence.
#[test]
fn test_gate_engine_fixed_env() {
    let g = gate_fixture("e2d-gate-env");
    write(
        &g.worktree.join("util/src/lib.rs"),
        &format!("{FEATURE_LIB}{UTIL_LIB}\npub fn never() -> Option<!> {{\n    None\n}}\n"),
    );
    commit_all(&g.worktree, "a nightly feature");
    settle();
    let dev = xqua_env(
        &g.fx.home,
        &g.worktree,
        &["build", "--in", &g.session, "--json"],
        &[("RUSTC_BOOTSTRAP", "1")],
    );
    ok(&dev, "dev build with RUSTC_BOOTSTRAP=1");
    g.declare("build", &ENGINE_GATE);
    let gate = g.gate("build", &ENGINE_GATE, &[("RUSTC_BOOTSTRAP", "1")]);
    assert_eq!(gate.status.code(), Some(101), "{}", stderr(&gate));
    assert!(g.gate_records().is_empty(), "gate evidence was sealed");
}

#[test]
fn test_gate_engine_tree_changed() {
    let g = gate_fixture("e2d-gate-tree");
    write(
        &g.worktree.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    std::fs::write(\"stamp.txt\", \"changed\\n\").unwrap();\n",
        ),
    );
    write(&g.worktree.join("util/stamp.txt"), "original\n");
    commit_all(&g.worktree, "stamping script");
    settle();
    g.declare("build", &ENGINE_GATE);
    // The script writes a source file. A sandboxed gate would refuse that write
    // before the tree-change check can see it.
    let mut toml = std::fs::read_to_string(&g.ws_toml).expect("toml");
    toml = toml.replace(
        "name = \"build\"\nargv = [\"xqua\", \"build\"]\n",
        "name = \"build\"\nargv = [\"xqua\", \"build\"]\nsandbox = \"off\"\n",
    );
    std::fs::write(&g.ws_toml, toml).expect("toml");
    let workspace = g.ws_toml.parent().expect("workspace");
    common::allow(&g.fx.home, workspace, "sandbox_off = [\"gate:build\"]");
    let gate = g.gate("build", &ENGINE_GATE, &[]);
    assert!(!gate.status.success());
    assert_eq!(error_code(&gate), "gate.tree_changed", "{}", stderr(&gate));
    assert!(g.gate_records().is_empty(), "gate evidence was sealed");
}

/// Shared store gate rule: after a dev build in another checkout published the
/// registry units, a gate fetches registry compiles from the store but runs every registry
/// script in its checkout (`fallback:gate`), and names whose output it
/// relied on in `shared_from`, in its receipt and its evidence.
#[test]
fn test_shared_gate_rule() {
    let g = gate_fixture("shared-gate-rule");
    g.declare("build", &ENGINE_GATE);
    // The producer is another checkout of the home (the original clone).
    let dev = xqua(&g.fx.home, &g.fx.ws, &["build", "--json"]);
    ok(&dev, "dev build in the other checkout");
    let gate = g.gate("build", &ENGINE_GATE, &[]);
    ok(&gate, "gate");
    let receipts = g.fx.home.join("build/receipts");
    let receipt: Value = dir_names(&receipts)
        .iter()
        .filter(|name| name.starts_with("engine-"))
        .map(|name| {
            serde_json::from_slice::<Value>(&std::fs::read(receipts.join(name)).unwrap()).unwrap()
        })
        .find(|r| r["purpose"] == "gate")
        .expect("a gate receipt");
    let units = receipt["units"].as_array().unwrap();
    let find = |label: &str| {
        units
            .iter()
            .find(|u| u["unit"] == label)
            .unwrap_or_else(|| panic!("no {label}"))
    };
    let run = find("bsreg 0.1.0 (build-script run)");
    assert_eq!(run["placement"], "fallback:gate", "{run}");
    assert!(
        run["action_key"].is_string(),
        "the gate ran the script: {run}"
    );
    let alpha = find("alpha 1.0.0 (lib)");
    assert_eq!(alpha["placement"], "shared", "{alpha}");
    assert_eq!(alpha["shared"], "hit", "{alpha}");
    let from = receipt["shared_from"].as_array().expect("shared_from");
    let named = from
        .iter()
        .find(|f| f["unit"] == "alpha 1.0.0 (lib)")
        .expect("alpha in shared_from");
    assert_eq!(named["purpose"], "dev", "{named}");
    assert!(named["checkout_id"].is_string() && named["session"].is_string());
    let records = g.gate_records();
    assert_eq!(records.len(), 1);
    let id = records[0]["id"].as_str().expect("gate evidence id");
    let shown = xqua(&g.fx.home, &g.worktree, &["evidence", "show", id, "--json"]);
    ok(&shown, "evidence show");
    // The gate record names its action evidence, whose body carries the
    // engine run's `shared_from`.
    let body = &json(&shown)["data"]["body"]["body"];
    let action = body["action_evidence"].as_str().expect("action evidence");
    let shown = xqua(
        &g.fx.home,
        &g.worktree,
        &["evidence", "show", action, "--json"],
    );
    ok(&shown, "evidence show action");
    let action_body = json(&shown)["data"]["body"].clone();
    let sealed = action_body
        .pointer("/body/shared_from")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no shared_from in {action_body}"));
    assert!(
        sealed.iter().any(|f| f["unit"] == "alpha 1.0.0 (lib)"),
        "{action_body}"
    );
}

/// A committed build script emitting
/// `cargo:rustc-env=RUSTC_BOOTSTRAP=1` over a `#![feature]` lib is refused as
/// cargo 1.97.1 refuses it: the dev run exits 101 like plain cargo, the
/// caller escape `RUSTC_BOOTSTRAP=util` lets both pass, and a gate (which
/// forwards no caller env) exits nonzero and seals no evidence.
#[test]
fn test_gate_script_rustc_bootstrap() {
    let g = gate_fixture("e2d-gate-bootstrap");
    // A good build first, for the sources plain cargo replaces with.
    let first = xqua(
        &g.fx.home,
        &g.worktree,
        &["build", "--in", &g.session, "--json"],
    );
    ok(&first, "first build");
    let vendor = common::cargo_source(&g.fx.home, &g.fx.dir.join("cargo-source"));
    write(
        &g.worktree.join("util/src/lib.rs"),
        &format!("{FEATURE_LIB}{UTIL_LIB}\npub fn never() -> Option<!> {{\n    None\n}}\n"),
    );
    write(
        &g.worktree.join("util/build.rs"),
        &UTIL_BUILD.replace(
            "fn main() {\n",
            "fn main() {\n    println!(\"cargo:rustc-env=RUSTC_BOOTSTRAP=1\");\n",
        ),
    );
    commit_all(&g.worktree, "a script that sets RUSTC_BOOTSTRAP");
    settle();
    let cargo = |caller: Option<&str>| {
        let mut command = Command::new("cargo");
        command
            .args(["build", "--locked", "--offline"])
            .args([
                "--config",
                "source.crates-io.replace-with=\"xqua-vendor\"",
                "--config",
                &format!("source.xqua-vendor.directory=\"{}\"", vendor.display()),
            ])
            .current_dir(&g.worktree)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", g.fx.dir.join("plain-home"))
            .env("RUSTUP_HOME", rustup_home())
            .env("CARGO_HOME", g.fx.dir.join("plain-cargo-home"))
            .env("CARGO_TARGET_DIR", g.fx.dir.join("plain-target"));
        if let Some(value) = caller {
            command.env("RUSTC_BOOTSTRAP", value);
        }
        command.output().expect("plain cargo").status.code()
    };
    let dev = |caller: Option<&str>| {
        let mut command = command(&g.fx.home, &g.worktree);
        command.args(["build", "--in", &g.session, "--json"]);
        match caller {
            Some(value) => command.env("RUSTC_BOOTSTRAP", value),
            None => command.env_remove("RUSTC_BOOTSTRAP"),
        };
        command.output().expect("xqua")
    };
    // The refusal is an error that fails the script run itself,
    // so a downgrade to a warning (the lib then fails on `#![feature]`, also
    // 101) fails this test.
    let failed_units = |receipt: &Value| -> Vec<String> {
        receipt["units"]
            .as_array()
            .expect("units")
            .iter()
            .filter(|u| u["state"] == "failed")
            .map(|u| u["unit"].as_str().unwrap_or("").to_string())
            .collect()
    };
    let refused = dev(None);
    assert_eq!(cargo(None), Some(101), "cargo refuses");
    assert_eq!(refused.status.code(), Some(101), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains(
            "error: util@0.1.0: cannot set `RUSTC_BOOTSTRAP=1` from build script of `util"
        ),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        failed_units(&json(&refused)["data"]["receipt"]),
        [UTIL_RUN],
        "{}",
        stderr(&refused)
    );
    // The caller escape names the lib crate, for cargo and the engine.
    assert_eq!(cargo(Some("util")), Some(0), "cargo with the escape");
    ok(&dev(Some("util")), "dev build with RUSTC_BOOTSTRAP=util");
    g.declare("build", &ENGINE_GATE);
    let gate = g.gate("build", &ENGINE_GATE, &[("RUSTC_BOOTSTRAP", "util")]);
    assert!(!gate.status.success(), "{}", stderr(&gate));
    assert!(g.gate_records().is_empty(), "gate evidence was sealed");
    let receipts = g.fx.home.join("build/receipts");
    let gate_receipt: Value = dir_names(&receipts)
        .iter()
        .filter(|name| name.starts_with("engine-"))
        .map(|name| {
            serde_json::from_slice::<Value>(&std::fs::read(receipts.join(name)).unwrap()).unwrap()
        })
        .find(|r| r["purpose"] == "gate")
        .expect("a gate receipt");
    assert_eq!(gate_receipt["outcome"]["exit"], 101, "{gate_receipt}");
    assert_eq!(failed_units(&gate_receipt), [UTIL_RUN], "{}", stderr(&gate));
}

#[test]
fn test_engine_custom_profile_web_and_dot_dot_crate_path() {
    let dir = xqua_test_support::scratch("flow-blockers-engine");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    let dotdot = RegCrate::new(
        "dotdot",
        "1.0.0",
        &[
            ("Cargo.toml", &RegCrate::manifest("dotdot", "1.0.0", "")),
            ("src/lib.rs", "pub fn ok() -> u32 {\n    1\n}\n"),
            (".cargo_vcs_info.json", "{}\n"),
            ("src/a..b.rs", "// ok\n"),
            (
                "tests/rolldown/errors/preserve_modules_dot_dot_name/..y.js",
                "export default 1;\n",
            ),
        ],
    );
    let root_toml = r#"[workspace]
resolver = "2"
members = ["app"]

[profile.dev.package.dotdot]
opt-level = 3

[profile.web]
inherits = "release"
opt-level = "z"
strip = true
panic = "abort"
"#;
    write(&ws.join("Cargo.toml"), root_toml);
    write(
        &ws.join("app/Cargo.toml"),
        &RegCrate::manifest("app", "0.1.0", "[dependencies]\ndotdot = \"=1.0.0\"\n"),
    );
    write(
        &ws.join("app/src/lib.rs"),
        "pub fn val() -> u32 {\n    dotdot::ok()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() {\n        assert_eq!(super::val(), 1);\n    }\n}\n",
    );
    let lock = format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"dotdot\",\n]\n\n[[package]]\nname = \"dotdot\"\nversion = \"1.0.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
        sha256(&dotdot.bytes)
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    let server = registry(&[&dotdot]);
    let fetched = xqua(&home, &ws, &["fetch", "--registry", &server.url()]);
    ok(&fetched, "xqua fetch");
    settle();

    // Native check, build (dev & release), test, clippy, and bridge check all succeed.
    for (label, args) in [
        ("check", &["check", "--json"][..]),
        ("build dev", &["build", "--json"][..]),
        ("build release", &["build", "--release", "--json"][..]),
        ("test", &["test", "--json"][..]),
        ("clippy", &["clippy", "--json"][..]),
        ("bridge check", &["check", "--via", "cargo", "--json"][..]),
    ] {
        let out = xqua(&home, &ws, args);
        ok(&out, label);
        let env = json(&out);
        assert_eq!(env["v"], 1, "{label}: {env}");
        assert_eq!(env["ok"], true, "{label}: {env}");
    }

    // Passing `--profile web` / `--profile=web` now builds natively; combining
    // `--profile` with `--release` remains refused.
    for (label, args) in [
        (
            "build --profile web",
            &["build", "--profile", "web", "--json"][..],
        ),
        (
            "build --profile=web",
            &["build", "--profile=web", "--json"][..],
        ),
    ] {
        let out = xqua(&home, &ws, args);
        ok(&out, label);
        let env = json(&out);
        assert_eq!(env["v"], 1, "{label}: {env}");
        assert_eq!(env["ok"], true, "{label}: {env}");
        assert_eq!(env["data"]["receipt"]["profile"], "web", "{label}: {env}");
    }
    let combo = xqua(
        &home,
        &ws,
        &["build", "--profile", "web", "--release", "--json"],
    );
    assert_eq!(combo.status.code(), Some(2), "{}", stderr(&combo));
    assert_eq!(
        error_code(&combo),
        "conformance.argv_unsupported",
        "{}",
        stderr(&combo)
    );

    // Active `test` inheriting an unknown profile is refused while `check` (`dev`) still passes.
    write(
        &ws.join("Cargo.toml"),
        &format!("{root_toml}\n[profile.test]\ninherits = \"nonexistent_profile\"\n"),
    );
    let test_out = xqua(&home, &ws, &["test", "--json"]);
    assert_eq!(test_out.status.code(), Some(2), "{}", stderr(&test_out));
    assert_eq!(
        error_code(&test_out),
        "conformance.profile_key",
        "{}",
        stderr(&test_out)
    );
    let check_out = xqua(&home, &ws, &["check", "--json"]);
    ok(&check_out, "dev check ignores broken test profile");
}

#[test]
fn test_engine_scoped_target_kind() {
    let dir = xqua_test_support::scratch("scoped-target-kind");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"app_pure\", \"lib_cdylib\", \"pure_cdylib\", \"web_cdylib\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nlib_cdylib = { path = \"../lib_cdylib\" }\nweb_cdylib = { path = \"../web_cdylib\" }\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "pub fn val() -> u32 {\n    web_cdylib::web_val() + lib_cdylib::lib_val()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() {\n        assert_eq!(super::val(), 42);\n    }\n}\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    assert_eq!(app::val(), 42);\n}\n",
    );
    write(
        &ws.join("web_cdylib/Cargo.toml"),
        "[package]\nname = \"web_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n",
    );
    write(
        &ws.join("web_cdylib/src/lib.rs"),
        "pub fn web_val() -> u32 {\n    7\n}\n",
    );
    write(
        &ws.join("lib_cdylib/Cargo.toml"),
        "[package]\nname = \"lib_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"lib\", \"cdylib\"]\n",
    );
    write(
        &ws.join("lib_cdylib/src/lib.rs"),
        "pub fn lib_val() -> u32 {\n    35\n}\n",
    );
    write(
        &ws.join("pure_cdylib/Cargo.toml"),
        "[package]\nname = \"pure_cdylib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    );
    write(
        &ws.join("pure_cdylib/src/lib.rs"),
        "pub fn pure_val() -> u32 {\n    1\n}\n",
    );
    write(
        &ws.join("app_pure/Cargo.toml"),
        "[package]\nname = \"app_pure\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npure_cdylib = { path = \"../pure_cdylib\" }\n",
    );
    write(
        &ws.join("app_pure/src/lib.rs"),
        "pub fn call_pure() -> u32 {\n    pure_cdylib::pure_val()\n}\n",
    );
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"lib_cdylib\",\n \"web_cdylib\",\n]\n\n[[package]]\nname = \"app_pure\"\nversion = \"0.1.0\"\ndependencies = [\n \"pure_cdylib\",\n]\n\n[[package]]\nname = \"lib_cdylib\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pure_cdylib\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"web_cdylib\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    let fetched = xqua(&home, &ws, &["fetch"]);
    ok(&fetched, "xqua fetch");
    settle();

    for (label, args) in [
        ("check -p app", &["check", "--json", "-p", "app"][..]),
        ("build -p app", &["build", "--json", "-p", "app"][..]),
        ("clippy -p app", &["clippy", "--json", "-p", "app"][..]),
        ("test -p app", &["test", "--json", "-p", "app"][..]),
    ] {
        let out = xqua(&home, &ws, args);
        ok(&out, label);
        let env = json(&out);
        assert_eq!(env["v"], 1, "{label}: {env}");
        assert_eq!(env["ok"], true, "{label}: {env}");
    }

    for (label, args) in [
        (
            "check -p web_cdylib",
            &["check", "--json", "-p", "web_cdylib"][..],
        ),
        (
            "check -p lib_cdylib",
            &["check", "--json", "-p", "lib_cdylib"][..],
        ),
        (
            "check -p pure_cdylib",
            &["check", "--json", "-p", "pure_cdylib"][..],
        ),
    ] {
        let out = xqua(&home, &ws, args);
        ok(&out, label);
    }

    for args in [
        &["check", "--json", "-p", "app_pure"][..],
        &["check", "--json", "--workspace"][..],
    ] {
        let out = xqua(&home, &ws, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert_eq!(
            error_code(&out),
            "conformance.target_kind",
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn test_engine_custom_profile_web() {
    let dir = xqua_test_support::scratch("custom-profile-web");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["app"]

[profile.web]
inherits = "release"
opt-level = "z"
lto = true
"#,
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("app/build.rs"),
        r#"fn main() {
    println!("cargo::rustc-env=BUILD_PROFILE={}", std::env::var("PROFILE").unwrap());
    println!("cargo::rustc-env=BUILD_OPT={}", std::env::var("OPT_LEVEL").unwrap());
}
"#,
    );
    write(
        &ws.join("app/src/main.rs"),
        r#"fn main() {
    println!("{} {}", env!("BUILD_PROFILE"), env!("BUILD_OPT"));
}
"#,
    );
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let web_cold = xqua(&home, &ws, &["build", "--profile", "web", "--json"]);
    ok(&web_cold, "build --profile web cold");
    let web_data = json(&web_cold)["data"].clone();
    assert_eq!(web_data["receipt"]["profile"], "web");
    let web_bin = ws.join("target/web/app");
    assert!(web_bin.is_file(), "expected {}", web_bin.display());
    let run_web = Command::new(&web_bin).output().expect("run web bin");
    ok(&run_web, "run web bin");
    assert_eq!(String::from_utf8_lossy(&run_web.stdout).trim(), "release z");

    // Warm re-run of `--profile web` is a zero-exec no-op.
    let web_warm = xqua(&home, &ws, &["build", "--profile", "web", "--json"]);
    ok(&web_warm, "build --profile web warm");
    assert_eq!(json(&web_warm)["data"]["executed"], 0);

    // `dev` and `release` build into separate profile dirs without colliding with `web`.
    ok(&xqua(&home, &ws, &["build", "--json"]), "build dev");
    ok(
        &xqua(&home, &ws, &["build", "--release", "--json"]),
        "build release",
    );
    let run_dev = Command::new(ws.join("target/debug/app"))
        .output()
        .expect("run dev bin");
    ok(&run_dev, "run dev bin");
    assert_eq!(String::from_utf8_lossy(&run_dev.stdout).trim(), "debug 0");
    let run_rel = Command::new(ws.join("target/release/app"))
        .output()
        .expect("run release bin");
    ok(&run_rel, "run release bin");
    assert_eq!(String::from_utf8_lossy(&run_rel.stdout).trim(), "release 3");

    // `web` stays warm after `dev` and `release` builds.
    let web_again = xqua(&home, &ws, &["build", "--profile=web", "--json"]);
    ok(&web_again, "build --profile=web after dev/release");
    assert_eq!(json(&web_again)["data"]["executed"], 0);
}

#[test]
fn test_engine_cdylib_staticlib_and_mixed() {
    let dir = xqua_test_support::scratch("cdylib-staticlib-mixed");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["pure_cdy", "pure_static", "mixed_cdy", "bin_consumer", "bad_consumer"]

[profile.lto_rel]
inherits = "release"
lto = true
"#,
    );
    write(
        &ws.join("pure_cdy/Cargo.toml"),
        "[package]\nname = \"pure_cdy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
    );
    write(
        &ws.join("pure_cdy/build.rs"),
        "fn main() {\n    println!(\"cargo::rustc-cdylib-link-arg=-Wl,--as-needed\");\n}\n",
    );
    write(
        &ws.join("pure_cdy/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn cdy_add(a: u32, b: u32) -> u32 {\n    a + b\n}\n",
    );
    write(
        &ws.join("pure_cdy/src/main.rs"),
        "fn main() {\n    println!(\"pure_cdy_bin_ok\");\n}\n",
    );
    write(
        &ws.join("pure_static/Cargo.toml"),
        "[package]\nname = \"pure_static\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"staticlib\"]\n",
    );
    write(
        &ws.join("pure_static/src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn static_val() -> u32 {\n    99\n}\n",
    );
    write(
        &ws.join("mixed_cdy/Cargo.toml"),
        "[package]\nname = \"mixed_cdy\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n",
    );
    write(
        &ws.join("mixed_cdy/src/lib.rs"),
        "pub fn mixed_val() -> u32 {\n    42\n}\n",
    );
    write(
        &ws.join("bin_consumer/Cargo.toml"),
        "[package]\nname = \"bin_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nmixed_cdy = { path = \"../mixed_cdy\" }\n",
    );
    write(
        &ws.join("bin_consumer/src/main.rs"),
        "fn main() {\n    println!(\"{}\", mixed_cdy::mixed_val());\n}\n",
    );
    write(
        &ws.join("bad_consumer/Cargo.toml"),
        "[package]\nname = \"bad_consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npure_cdy = { path = \"../pure_cdy\" }\n",
    );
    write(
        &ws.join("bad_consumer/src/lib.rs"),
        "pub fn nope() -> u32 {\n    1\n}\n",
    );
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"bad_consumer\"\nversion = \"0.1.0\"\ndependencies = [\n \"pure_cdy\",\n]\n\n[[package]]\nname = \"bin_consumer\"\nversion = \"0.1.0\"\ndependencies = [\n \"mixed_cdy\",\n]\n\n[[package]]\nname = \"mixed_cdy\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pure_cdy\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pure_static\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    // Pure cdylib + bin in same crate + rustc-cdylib-link-arg.
    let cdy = xqua(&home, &ws, &["build", "-p", "pure_cdy", "--json"]);
    ok(&cdy, "build -p pure_cdy");
    let so = ws.join("target/debug/libpure_cdy.so");
    assert!(so.is_file(), "expected {}", so.display());
    assert_eq!(&std::fs::read(&so).unwrap()[..4], b"\x7fELF");
    let bin = ws.join("target/debug/pure_cdy");
    assert!(bin.is_file(), "expected {}", bin.display());
    let cdy_arts = json(&cdy)["data"]["artifacts"]
        .as_array()
        .expect("artifacts array")
        .clone();
    assert_eq!(cdy_arts.len(), 2, "{cdy_arts:?}");
    assert!(
        cdy_arts.iter().any(|a| {
            a["kind"] == "cdylib"
                && a["name"] == "pure_cdy"
                && a["package"] == "pure_cdy"
                && a["profile"] == "debug"
                && a["path"] == so.to_string_lossy().as_ref()
        }),
        "missing cdylib artifact in {cdy_arts:?}"
    );
    assert!(
        cdy_arts.iter().any(|a| {
            a["kind"] == "bin"
                && a["name"] == "pure_cdy"
                && a["package"] == "pure_cdy"
                && a["profile"] == "debug"
                && a["path"] == bin.to_string_lossy().as_ref()
        }),
        "missing bin artifact in {cdy_arts:?}"
    );
    let run_bin = Command::new(&bin).output().expect("run pure_cdy bin");
    ok(&run_bin, "run pure_cdy bin");
    assert_eq!(
        String::from_utf8_lossy(&run_bin.stdout).trim(),
        "pure_cdy_bin_ok"
    );
    let cdy_warm = xqua(&home, &ws, &["build", "-p", "pure_cdy", "--json"]);
    ok(&cdy_warm, "build -p pure_cdy warm");
    assert_eq!(json(&cdy_warm)["data"]["executed"], 0);
    assert_eq!(
        json(&cdy_warm)["data"]["artifacts"],
        serde_json::json!(cdy_arts)
    );

    // Pure root cdylib is LTO-eligible.
    let cdy_lto = xqua(
        &home,
        &ws,
        &["build", "-p", "pure_cdy", "--profile", "lto_rel", "--json"],
    );
    ok(&cdy_lto, "build -p pure_cdy --profile lto_rel");
    assert!(ws.join("target/lto_rel/libpure_cdy.so").is_file());
    assert!(
        json(&cdy_lto)["data"]["artifacts"]
            .as_array()
            .expect("lto artifacts")
            .iter()
            .any(|a| a["kind"] == "cdylib" && a["profile"] == "lto_rel")
    );

    // Pure staticlib uplifts lib*.a.
    let st_out = xqua(&home, &ws, &["build", "-p", "pure_static", "--json"]);
    ok(&st_out, "build -p pure_static");
    let a = ws.join("target/debug/libpure_static.a");
    assert!(a.is_file(), "expected {}", a.display());
    assert_eq!(&std::fs::read(&a).unwrap()[..8], b"!<arch>\n");
    assert_eq!(
        json(&st_out)["data"]["artifacts"],
        serde_json::json!([{
            "kind": "staticlib",
            "name": "pure_static",
            "package": "pure_static",
            "path": a,
            "target": "x86_64-unknown-linux-gnu",
            "profile": "debug",
        }])
    );

    // Mixed cdylib+rlib uplifts .so as root and links as rlib into bin_consumer.
    ok(
        &xqua(&home, &ws, &["build", "-p", "mixed_cdy", "--json"]),
        "build -p mixed_cdy",
    );
    assert!(ws.join("target/debug/libmixed_cdy.so").is_file());
    ok(
        &xqua(&home, &ws, &["build", "-p", "bin_consumer", "--json"]),
        "build -p bin_consumer",
    );
    let run_consumer = Command::new(ws.join("target/debug/bin_consumer"))
        .output()
        .expect("run bin_consumer");
    ok(&run_consumer, "run bin_consumer");
    assert_eq!(String::from_utf8_lossy(&run_consumer.stdout).trim(), "42");

    // Non-root pure cdylib dependency is refused with conformance.target_kind.
    let bad = xqua(&home, &ws, &["build", "-p", "bad_consumer", "--json"]);
    assert_eq!(bad.status.code(), Some(2), "{}", stderr(&bad));
    assert_eq!(error_code(&bad), "conformance.target_kind");

    // Mixed cdylib+rlib with LTO=true succeeds and uplifts libmixed_cdy.so.
    let mixed_lto = xqua(
        &home,
        &ws,
        &["build", "-p", "mixed_cdy", "--profile", "lto_rel", "--json"],
    );
    ok(&mixed_lto, "build -p mixed_cdy --profile lto_rel");
    assert!(ws.join("target/lto_rel/libmixed_cdy.so").is_file());
    assert!(
        json(&mixed_lto)["data"]["artifacts"]
            .as_array()
            .expect("mixed lto artifacts")
            .iter()
            .any(|a| a["kind"] == "cdylib" && a["profile"] == "lto_rel")
    );
}

#[test]
fn test_engine_explicit_target_and_cross_gates() {
    let dir = xqua_test_support::scratch("explicit-target-gates");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    println!(\"explicit_host_ok\");\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        assert_eq!(2 + 2, 4);\n    }\n}\n",
    );
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    // Explicit host target uplifts into target/<triple>/<profile>/.
    let host_target = "x86_64-unknown-linux-gnu";
    let built = xqua(&home, &ws, &["build", "--target", host_target, "--json"]);
    ok(&built, "build --target host");
    assert_eq!(json(&built)["data"]["receipt"]["target"], host_target);
    let bin = ws.join(format!("target/{host_target}/debug/app"));
    assert!(bin.is_file(), "expected {}", bin.display());
    let out = Command::new(&bin).output().expect("run explicit host bin");
    ok(&out, "run explicit host bin");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "explicit_host_ok"
    );
    let warm = xqua(&home, &ws, &["build", "--target", host_target, "--json"]);
    ok(&warm, "build --target host warm");
    assert_eq!(json(&warm)["data"]["executed"], 0);

    // Missing target std returns toolchain.target_missing.
    let missing = xqua(
        &home,
        &ws,
        &["build", "--target", "nonexistent-unknown-target", "--json"],
    );
    assert_eq!(missing.status.code(), Some(2), "{}", stderr(&missing));
    assert_eq!(error_code(&missing), "toolchain.target_missing");

    // Cross `test` without `--no-run` (and cross `--doc --no-run`) is refused.
    for args in [
        &["test", "--target", "wasm32-unknown-unknown", "--json"][..],
        &[
            "test",
            "--doc",
            "--no-run",
            "--target",
            "wasm32-unknown-unknown",
            "--json",
        ][..],
    ] {
        let out = xqua(&home, &ws, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert_eq!(
            error_code(&out),
            "conformance.cross_test_unsupported",
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

fn has_target_std(target: &str) -> bool {
    let Ok(out) = Command::new("rustc")
        .env("RUSTUP_TOOLCHAIN", TOOLCHAIN)
        .arg("--print=sysroot")
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let lib = sysroot.join("lib/rustlib").join(target).join("lib");
    std::fs::read_dir(lib)
        .ok()
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().ends_with(".rlib"))
        })
        .unwrap_or(false)
}

#[test]
fn test_engine_wasm32_cross_cdylib_and_host_tools() {
    let target = "wasm32-unknown-unknown";
    if !has_target_std(target) {
        if std::env::var("CI").as_deref() == Ok("true") {
            panic!("{target} std rlibs missing in CI for toolchain {TOOLCHAIN}");
        }
        eprintln!("skipping wasm32 cross test: {target} std not installed for {TOOLCHAIN}");
        return;
    }

    let dir = xqua_test_support::scratch("wasm32-cross-cdylib");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        r#"[workspace]
resolver = "2"
members = ["wasm_app", "pm", "wasm_dep", "host_only_dep"]

[profile.web]
inherits = "release"
opt-level = "z"
lto = true
panic = "abort"
"#,
    );
    write(
        &ws.join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n",
    );
    write(
        &ws.join("pm/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_: TokenStream) -> TokenStream {\n    \"35\".parse().unwrap()\n}\n",
    );
    write(
        &ws.join("wasm_dep/Cargo.toml"),
        "[package]\nname = \"wasm_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("wasm_dep/src/lib.rs"),
        "pub fn bonus() -> u32 {\n    7\n}\n",
    );
    write(
        &ws.join("host_only_dep/Cargo.toml"),
        "[package]\nname = \"host_only_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("host_only_dep/src/lib.rs"),
        "compile_error!(\"host_only_dep must not compile on wasm32\");\n",
    );
    write(
        &ws.join("wasm_app/Cargo.toml"),
        r#"[package]
name = "wasm_app"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
pm = { path = "../pm" }

[target.'cfg(target_arch = "wasm32")'.dependencies]
wasm_dep = { path = "../wasm_dep" }

[target.'cfg(target_arch = "x86_64")'.dependencies]
host_only_dep = { path = "../host_only_dep" }
"#,
    );
    write(
        &ws.join("wasm_app/build.rs"),
        r#"fn main() {
    assert_eq!(std::env::var("HOST").unwrap(), "x86_64-unknown-linux-gnu");
    assert_eq!(std::env::var("TARGET").unwrap(), "wasm32-unknown-unknown");
    assert_eq!(std::env::var("CARGO_CFG_TARGET_ARCH").unwrap(), "wasm32");
    let opt = std::env::var("OPT_LEVEL").unwrap();
    let profile = std::env::var("PROFILE").unwrap();
    if opt == "z" {
        assert_eq!(profile, "release");
    } else {
        assert_eq!(profile, "debug");
    }
    println!("cargo::rustc-env=WASM_BUILD_OK=1");
}
"#,
    );
    write(
        &ws.join("wasm_app/src/lib.rs"),
        r#"#[no_mangle]
pub extern "C" fn compute() -> u32 {
    let _ = env!("WASM_BUILD_OK");
    let base: u32 = pm::answer!();
    #[cfg(target_arch = "wasm32")]
    let extra = wasm_dep::bonus();
    #[cfg(not(target_arch = "wasm32"))]
    let extra = 0;
    base + extra
}

#[cfg(test)]
mod tests {
    #[test]
    fn compiles_for_wasm() {
        assert_eq!(super::compute(), 42);
    }
}
"#,
    );
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"host_only_dep\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pm\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"wasm_app\"\nversion = \"0.1.0\"\ndependencies = [\n \"host_only_dep\",\n \"pm\",\n \"wasm_dep\",\n]\n\n[[package]]\nname = \"wasm_dep\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let built = xqua(
        &home,
        &ws,
        &[
            "build",
            "-p",
            "wasm_app",
            "--profile",
            "web",
            "--target",
            target,
            "--json",
        ],
    );
    ok(&built, "build wasm32 --profile web");
    let data = json(&built)["data"].clone();
    assert_eq!(data["receipt"]["target"], target);
    assert_eq!(data["receipt"]["profile"], "web");

    let wasm = ws.join("target/wasm32-unknown-unknown/web/wasm_app.wasm");
    assert!(wasm.is_file(), "expected {}", wasm.display());
    assert_eq!(&std::fs::read(&wasm).unwrap()[..4], b"\0asm");

    // Warm re-run is a zero-exec no-op.
    let warm = xqua(
        &home,
        &ws,
        &[
            "build",
            "-p",
            "wasm_app",
            "--profile",
            "web",
            "--target",
            target,
            "--json",
        ],
    );
    ok(&warm, "build wasm32 --profile web warm");
    assert_eq!(json(&warm)["data"]["executed"], 0);

    // Cross `test --no-run` compiles the wasm32 test harness without executing it.
    let no_run = xqua(
        &home,
        &ws,
        &[
            "test", "--no-run", "-p", "wasm_app", "--target", target, "--json",
        ],
    );
    ok(&no_run, "test --no-run wasm32");
    assert_eq!(json(&no_run)["data"]["receipt"]["tests"]["no_run"], true);
}

#[test]
fn test_native_build_and_test_proc_macro_shared_dep_feature_split() {
    let dir = xqua_test_support::scratch("proc-macro-shared-dep-split");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"pm\", \"mid\", \"leaf\"]\n",
    );
    write(
        &ws.join("leaf/Cargo.toml"),
        "[package]\nname = \"leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\nextra = []\n",
    );
    write(
        &ws.join("leaf/src/lib.rs"),
        "pub struct Token(pub u32);\n\n#[cfg(feature = \"extra\")]\npub fn extra_val() -> u32 {\n    10\n}\n",
    );
    write(
        &ws.join("mid/Cargo.toml"),
        "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nleaf = { path = \"../leaf\" }\n",
    );
    write(
        &ws.join("mid/src/lib.rs"),
        "pub fn make_token(v: u32) -> leaf::Token {\n    leaf::Token(v)\n}\n\npub fn read_token(t: leaf::Token) -> u32 {\n    t.0\n}\n",
    );
    write(
        &ws.join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\nproc-macro = true\n\n[dependencies]\nmid = { path = \"../mid\" }\nleaf = { path = \"../leaf\" }\n",
    );
    write(
        &ws.join("pm/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n\n#[proc_macro]\npub fn answer(_: TokenStream) -> TokenStream {\n    let a = mid::read_token(leaf::Token(20));\n    let b: leaf::Token = mid::make_token(12);\n    format!(\"{}\", a + b.0).parse().unwrap()\n}\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\npm = { path = \"../pm\" }\nmid = { path = \"../mid\" }\nleaf = { path = \"../leaf\", features = [\"extra\"] }\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "pub fn compute() -> u32 {\n    let from_pm: u32 = pm::answer!();\n    let from_mid = mid::read_token(leaf::Token(0));\n    let from_mid2: leaf::Token = mid::make_token(0);\n    from_pm + from_mid + from_mid2.0 + leaf::extra_val()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn shared_dep_feature_split_works() {\n        assert_eq!(super::compute(), 42);\n    }\n}\n",
    );
    write(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    assert_eq!(app::compute(), 42);\n}\n",
    );

    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"leaf\",\n \"mid\",\n \"pm\",\n]\n\n[[package]]\nname = \"leaf\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"mid\"\nversion = \"0.1.0\"\ndependencies = [\n \"leaf\",\n]\n\n[[package]]\nname = \"pm\"\nversion = \"0.1.0\"\ndependencies = [\n \"leaf\",\n \"mid\",\n]\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    let built = xqua(&home, &ws, &["build", "-p", "app", "--json"]);
    ok(&built, "xqua build -p app");
    let bin = ws.join("target/debug/app");
    assert!(bin.is_file(), "expected {}", bin.display());
    let run = Command::new(&bin).output().expect("run app");
    ok(&run, "run built app");

    let tested = xqua(&home, &ws, &["test", "-p", "app", "--json"]);
    ok(&tested, "xqua test -p app");
    assert_eq!(json(&tested)["data"]["receipt"]["tests"]["failed"], 0);
}

#[test]
fn test_unstaged_tracked_file_deletion_does_not_fail_tree_missing() {
    let dir = xqua_test_support::scratch("unstaged-deletion-tree");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("src/lib.rs"),
        "pub fn ok_val() -> u32 {\n    7\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() {\n        assert_eq!(super::ok_val(), 7);\n    }\n}\n",
    );
    write(&ws.join("docs/notes.md"), "tracked doc\n");
    symlink("notes.md", ws.join("docs/link.md")).expect("symlink");
    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();
    ok(&xqua(&home, &ws, &["check", "--json"]), "initial check");

    // Delete a tracked file without staging the deletion (leaving docs/link.md dangling too).
    std::fs::remove_file(ws.join("docs/notes.md")).expect("remove tracked doc");

    ok(
        &xqua(&home, &ws, &["check", "--json"]),
        "check after unstaged deletion",
    );
    ok(
        &xqua(&home, &ws, &["clippy", "--json"]),
        "clippy after unstaged deletion",
    );
    let tested = xqua(&home, &ws, &["test", "--json"]);
    ok(&tested, "test after unstaged deletion");
    assert_eq!(json(&tested)["data"]["receipt"]["tests"]["failed"], 0);
    ok(
        &xqua(&home, &ws, &["run", "--json", "--", "true"]),
        "run after unstaged deletion",
    );
}

#[test]
fn test_native_implicit_optional_dep_features_emit_cfg_edition_2024() {
    let dir = xqua_test_support::scratch("implicit-opt-dep-features");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"consumer\", \"hb\", \"der\", \"allocator-api2\", \"pem-dep\", \"zeroize\", \"opt-sub\"]\n",
    );
    write(
        &ws.join("allocator-api2/Cargo.toml"),
        "[package]\nname = \"allocator-api2\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(
        &ws.join("allocator-api2/src/lib.rs"),
        "pub fn marker() -> u32 {\n    11\n}\n",
    );
    write(
        &ws.join("pem-dep/Cargo.toml"),
        "[package]\nname = \"pem-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(
        &ws.join("pem-dep/src/lib.rs"),
        "pub fn marker() -> u32 {\n    13\n}\n",
    );
    write(
        &ws.join("zeroize/Cargo.toml"),
        "[package]\nname = \"zeroize\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(
        &ws.join("zeroize/src/lib.rs"),
        "pub fn marker() -> u32 {\n    17\n}\n",
    );
    write(
        &ws.join("opt-sub/Cargo.toml"),
        "[package]\nname = \"opt-sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[features]\nflag = []\n",
    );
    write(
        &ws.join("opt-sub/src/lib.rs"),
        "#[cfg(feature = \"flag\")]\npub fn marker() -> u32 {\n    19\n}\n",
    );
    write(
        &ws.join("hb/Cargo.toml"),
        "[package]\nname = \"hb\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[features]\ninline-more = []\nvia-sub = [\"opt-sub/flag\"]\n\n[dependencies]\nallocator-api2 = { path = \"../allocator-api2\", optional = true }\nopt-sub = { path = \"../opt-sub\", optional = true }\n",
    );
    write(
        &ws.join("hb/src/lib.rs"),
        "#[cfg(feature = \"allocator-api2\")]\npub fn alloc_val() -> u32 {\n    allocator_api2::marker()\n}\n\n#[cfg(feature = \"opt-sub\")]\npub fn sub_val() -> u32 {\n    opt_sub::marker()\n}\n",
    );
    write(
        &ws.join("der/Cargo.toml"),
        "[package]\nname = \"der\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[features]\nalloc = []\npem = [\"dep:pem-dep\", \"alloc\", \"zeroize\"]\n\n[dependencies]\npem-dep = { path = \"../pem-dep\", optional = true }\nzeroize = { path = \"../zeroize\", optional = true }\n",
    );
    write(
        &ws.join("der/src/lib.rs"),
        "#[cfg(feature = \"zeroize\")]\n#[allow(unexpected_cfgs)]\npub fn secret_val() -> u32 {\n    assert!(!cfg!(feature = \"pem-dep\"));\n    pem_dep::marker() + zeroize::marker()\n}\n",
    );
    write(
        &ws.join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nhb = { path = \"../hb\", default-features = false, features = [\"inline-more\", \"allocator-api2\", \"via-sub\"] }\nder = { path = \"../der\", features = [\"pem\"] }\n",
    );
    write(
        &ws.join("consumer/src/lib.rs"),
        "pub fn total() -> u32 {\n    hb::alloc_val() + hb::sub_val() + der::secret_val()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn implicit_optional_features_work() {\n        assert_eq!(super::total(), 60);\n    }\n}\n",
    );

    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"allocator-api2\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\ndependencies = [\n \"der\",\n \"hb\",\n]\n\n[[package]]\nname = \"der\"\nversion = \"0.1.0\"\ndependencies = [\n \"pem-dep\",\n \"zeroize\",\n]\n\n[[package]]\nname = \"hb\"\nversion = \"0.1.0\"\ndependencies = [\n \"allocator-api2\",\n \"opt-sub\",\n]\n\n[[package]]\nname = \"opt-sub\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"pem-dep\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"zeroize\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    ok(
        &xqua(&home, &ws, &["check", "-p", "consumer", "--json"]),
        "xqua check -p consumer",
    );
    let tested = xqua(&home, &ws, &["test", "-p", "consumer", "--json"]);
    ok(&tested, "xqua test -p consumer");
    assert_eq!(json(&tested)["data"]["receipt"]["tests"]["failed"], 0);

    // Suppressed optional dep (`dep:pem-dep`) must be rejected if requested as a feature.
    let bad = xqua(
        &home,
        &ws,
        &["check", "-p", "der", "--features", "pem-dep", "--json"],
    );
    assert_ne!(
        bad.status.code(),
        Some(0),
        "dep:pem-dep must suppress feature"
    );
    assert_eq!(json(&bad)["error"]["code"], "build.feature_unknown");
}

#[test]
fn test_engine_exclude_and_build_artifacts() {
    let dir = xqua_test_support::scratch("engine-exclude-artifacts");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"good_lib\", \"good_bin\", \"broken\"]\n",
    );
    write(
        &ws.join("good_lib/Cargo.toml"),
        "[package]\nname = \"good_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("good_lib/src/lib.rs"),
        "pub fn value() -> i32 { 42 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn lib_ok() { assert_eq!(super::value(), 42); }\n}\n",
    );
    write(
        &ws.join("good_bin/Cargo.toml"),
        "[package]\nname = \"good_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ngood_lib = { path = \"../good_lib\" }\n",
    );
    write(
        &ws.join("good_bin/src/main.rs"),
        "fn main() { println!(\"val={}\", good_lib::value()); }\n",
    );
    write(
        &ws.join("broken/Cargo.toml"),
        "[package]\nname = \"broken\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("broken/src/lib.rs"), "pub fn broken( {}\n");

    let lock = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
        [[package]]\nname = \"broken\"\nversion = \"0.1.0\"\n\n\
        [[package]]\nname = \"good_bin\"\nversion = \"0.1.0\"\ndependencies = [\n \"good_lib\",\n]\n\n\
        [[package]]\nname = \"good_lib\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    ok(&xqua(&home, &ws, &["fetch"]), "xqua fetch");
    settle();

    // 1. Build with --workspace --exclude broken succeeds and reports uplifted bin artifact.
    let built = xqua(
        &home,
        &ws,
        &["build", "--workspace", "--exclude", "broken", "--json"],
    );
    ok(&built, "build --workspace --exclude broken");
    let built_data = &json(&built)["data"];
    let expected_bin = ws.join("target/debug/good_bin");
    assert!(expected_bin.is_file());
    let arts = built_data["artifacts"].as_array().expect("artifacts");
    assert_eq!(arts.len(), 1, "{arts:?}");
    assert_eq!(arts[0]["kind"], "bin");
    assert_eq!(arts[0]["name"], "good_bin");
    assert_eq!(arts[0]["package"], "good_bin");
    assert_eq!(arts[0]["profile"], "debug");
    assert_eq!(arts[0]["target"], "x86_64-unknown-linux-gnu");
    assert_eq!(arts[0]["path"], expected_bin.to_string_lossy().as_ref());

    // Warm repeat hits 2-fsync budget and returns identical artifacts.
    settle();
    let warm1 = xqua(
        &home,
        &ws,
        &["build", "--workspace", "--exclude", "broken", "--json"],
    );
    ok(&warm1, "build warm settle");
    let warm2 = xqua(
        &home,
        &ws,
        &["build", "--workspace", "--exclude", "broken", "--json"],
    );
    ok(&warm2, "build warm repeat");
    let w2_data = &json(&warm2)["data"];
    assert_eq!(w2_data["executed"], 0, "{w2_data}");
    assert!(
        w2_data["io"]["fsyncs"].as_u64().unwrap_or(u64::MAX) <= 2,
        "{w2_data}"
    );
    assert_eq!(w2_data["artifacts"], built_data["artifacts"]);

    // 2. Release profile build reports profile == "release" and target/release/good_bin.
    let rel = xqua(
        &home,
        &ws,
        &["build", "-p", "good_bin", "--release", "--json"],
    );
    ok(&rel, "build --release");
    let rel_arts = json(&rel)["data"]["artifacts"]
        .as_array()
        .expect("release artifacts")
        .clone();
    assert_eq!(rel_arts.len(), 1);
    assert_eq!(rel_arts[0]["profile"], "release");
    assert_eq!(
        rel_arts[0]["path"],
        ws.join("target/release/good_bin")
            .to_string_lossy()
            .as_ref()
    );

    // 3. Check, test, and lint all accept --workspace --exclude; non-build omits artifacts.
    let chk = xqua(
        &home,
        &ws,
        &["check", "--workspace", "--exclude=broken", "--json"],
    );
    ok(&chk, "check --workspace --exclude=broken");
    assert!(json(&chk)["data"].get("artifacts").is_none());

    let tst = xqua(
        &home,
        &ws,
        &["test", "--workspace", "--exclude", "broken", "--json"],
    );
    ok(&tst, "test --workspace --exclude broken");
    assert!(json(&tst)["data"]["tests"]["passed"].as_u64().unwrap_or(0) >= 1);
    assert!(json(&tst)["data"].get("artifacts").is_none());

    let lnt = xqua(
        &home,
        &ws,
        &["lint", "--workspace", "--exclude", "broken", "--json"],
    );
    ok(&lnt, "lint --workspace --exclude broken");

    // 4. Failed build emits empty artifacts array.
    let fail = xqua(&home, &ws, &["build", "-p", "broken", "--json"]);
    assert_eq!(fail.status.code(), Some(101), "{}", stderr(&fail));
    assert_eq!(json(&fail)["data"]["artifacts"], serde_json::json!([]));

    // 5. Validation & conformance errors for --exclude.
    let no_ws = xqua(&home, &ws, &["check", "--exclude", "broken", "--json"]);
    assert_eq!(no_ws.status.code(), Some(1), "{}", stderr(&no_ws));
    assert_eq!(error_code(&no_ws), "build.exclude_requires_workspace");

    let empty = xqua(
        &home,
        &ws,
        &[
            "check",
            "--workspace",
            "--exclude",
            "good_lib",
            "--exclude",
            "good_bin",
            "--exclude",
            "broken",
            "--json",
        ],
    );
    assert_eq!(empty.status.code(), Some(1), "{}", stderr(&empty));
    assert_eq!(error_code(&empty), "build.no_packages_selected");

    let glob = xqua(
        &home,
        &ws,
        &["check", "--workspace", "--exclude", "good*", "--json"],
    );
    assert_eq!(glob.status.code(), Some(2), "{}", stderr(&glob));
    assert_eq!(error_code(&glob), "conformance.argv_unsupported");

    // 6. --affected combined with --workspace --exclude broken skips when only broken changed.
    write(
        &ws.join("broken/src/lib.rs"),
        "pub fn broken() -> i32 { 1 }\n",
    );
    commit_all(&ws, "fix broken");
    settle();
    write(
        &ws.join("broken/src/lib.rs"),
        "pub fn broken() -> i32 { 2 }\n",
    );
    let aff = xqua(
        &home,
        &ws,
        &[
            "test",
            "--affected",
            "--workspace",
            "--exclude",
            "broken",
            "--json",
        ],
    );
    ok(&aff, "test --affected --workspace --exclude broken");
    let aff_data = &json(&aff)["data"];
    assert_eq!(aff_data["units"], 0, "{aff_data}");
    assert_eq!(aff_data["affected"]["skipped_all"], true, "{aff_data}");
}

#[test]
fn patch_crates_io_path_lock_test_and_metadata() {
    let dir = xqua_test_support::scratch("patch-e2e-ws");
    let home = dir.join("home");
    home_config(&home, "");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n\n[patch.crates-io]\nfoo = { path = \"local-foo\" }\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nfoo = \"0.1\"\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn uses_patched_foo() {\n        assert_eq!(foo::patched_value(), 42);\n    }\n}\n",
    );
    write(
        &ws.join("local-foo/Cargo.toml"),
        "[package]\nname = \"foo\"\nversion = \"0.1.7\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("local-foo/src/lib.rs"),
        "pub fn patched_value() -> u32 { 42 }\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );

    let generated = xqua(&home, &ws, &["lock", "--generate", "--json"]);
    ok(&generated, "lock --generate");
    let chk = xqua(&home, &ws, &["lock", "--check", "--json"]);
    ok(&chk, "lock --check");
    let test_out = xqua(
        &home,
        &ws,
        &[
            "test",
            "-p",
            "app",
            "--sandbox",
            "trace",
            "--read-patch",
            "off",
            "--json",
        ],
    );
    ok(&test_out, "test -p app with patch");
    let meta = xqua(&home, &ws, &["metadata", "--format-version", "1", "--json"]);
    ok(&meta, "metadata with patch");
}

#[test]
fn test_engine_resolver_v1_and_virtual_workspace() {
    let fx = fixture("e2d-resolver-v1");
    let root = fx.ws.join("Cargo.toml");
    let text = std::fs::read_to_string(&root).expect("root manifest");
    assert!(text.contains("resolver = \"2\""));

    std::fs::write(
        &root,
        text.replacen("resolver = \"2\"", "resolver = \"1\"", 1),
    )
    .expect("write resolver 1");
    ok(
        &xqua(&fx.home, &fx.ws, &["build", "--json"]),
        "resolver 1 native build",
    );

    std::fs::write(&root, text.replacen("resolver = \"2\"\n", "", 1))
        .expect("write virtual workspace");
    ok(
        &xqua(&fx.home, &fx.ws, &["build", "--json"]),
        "virtual workspace without resolver defaults to v1",
    );
}

#[test]
fn test_outline_rmeta_cutoff_and_lazy_promotion() {
    let dir = xqua_test_support::scratch("outline-cutoff");
    let home = dir.join("home");
    write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\"]\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n\
         [[package]]\nname = \"c\"\nversion = \"0.1.0\"\ndependencies = [\n \"b\",\n]\n",
    );
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"outline\"\nmembers = []\n\n\
         [[gates.checks]]\nname = \"chk\"\nargv = [\"xqua\", \"check\", \"--workspace\"]\n",
    );
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("a/src/lib.rs"), "pub fn val_a() -> i32 { 1 }\n");
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn val_b() -> i32 { a::val_a() + 1 }\n",
    );
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nb = { path = \"../b\" }\n",
    );
    write(
        &ws.join("c/src/main.rs"),
        "fn main() { println!(\"{}\", b::val_b()); }\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    settle();

    // 1. Cold check executes all 3 units.
    let cold = xqua(&home, &ws, &["check", "--workspace", "--json"]);
    ok(&cold, "cold check");
    let cold_data = json(&cold)["data"].clone();
    assert_eq!(cold_data["executed"], 3, "{cold_data}");

    // 2. Body-only edit in a -> executes ONLY a (1 unit); b and c hit outline_cutoff.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val_a() -> i32 { let x = 2; x }\n",
    );
    settle();
    let body_edit = xqua(&home, &ws, &["check", "--workspace", "--json"]);
    ok(&body_edit, "body-only edit check");
    let body_data = json(&body_edit)["data"].clone();
    assert_eq!(body_data["executed"], 1, "{body_data}");
    let body_receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(body_data["receipt_path"].as_str().expect("receipt path")).expect("receipt"),
    )
    .expect("receipt json");
    let units = body_receipt["units"].as_array().expect("units");
    let b_unit = units
        .iter()
        .find(|u| u["unit"].as_str().is_some_and(|s| s.starts_with("b ")))
        .expect("b unit");
    let c_unit = units
        .iter()
        .find(|u| u["unit"].as_str().is_some_and(|s| s.starts_with("c ")))
        .expect("c unit");
    assert_eq!(b_unit["outline_cutoff"], true, "{b_unit}");
    assert_eq!(c_unit["outline_cutoff"], true, "{c_unit}");

    // 3. Edit c while a's body edit is in place -> lazy promotion compiles b and c cleanly (zero E0460).
    write(
        &ws.join("c/src/main.rs"),
        "fn main() { let v = b::val_b(); println!(\"{v}\"); }\n",
    );
    settle();
    let lazy = xqua(&home, &ws, &["check", "--workspace", "--json"]);
    ok(&lazy, "lazy promotion check");
    let lazy_data = json(&lazy)["data"].clone();
    assert_eq!(lazy_data["executed"], 2, "{lazy_data}");

    // 4. Signature edit in a -> recompiles a, b, and c (no false cutoff).
    write(&ws.join("a/src/lib.rs"), "pub fn val_a() -> i64 { 2 }\n");
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn val_b() -> i64 { a::val_a() + 1 }\n",
    );
    settle();
    let sig = xqua(&home, &ws, &["check", "--workspace", "--json"]);
    ok(&sig, "signature edit check");
    assert_eq!(json(&sig)["data"]["executed"], 3);

    // 5. Gate mode never uses outline_cutoff.
    commit_all(&ws, "update");
    let before_receipts: std::collections::BTreeSet<std::path::PathBuf> =
        std::fs::read_dir(home.join("build/receipts"))
            .expect("receipts dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("engine-") && n.ends_with(".json"))
            })
            .collect();
    let gate = xqua(&home, &ws, &["run", "--gate", "chk", "--json"]);
    ok(&gate, "gate check");
    let new_receipts: Vec<std::path::PathBuf> = std::fs::read_dir(home.join("build/receipts"))
        .expect("receipts dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("engine-") && n.ends_with(".json"))
                && !before_receipts.contains(p)
        })
        .collect();
    assert_eq!(
        new_receipts.len(),
        1,
        "expected one new gate receipt: {new_receipts:?}"
    );
    let latest = &new_receipts[0];
    let gate_receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(latest).expect("receipt")).expect("receipt json");
    assert_eq!(gate_receipt["purpose"], "gate", "{gate_receipt}");
    let gate_units = gate_receipt["units"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        gate_units.iter().all(|u| u["outline_cutoff"] != true),
        "gate must never use outline_cutoff"
    );
}

#[test]
fn test_xqua_cc_caches_c_objects_under_sandbox() {
    let has_cc = ["cc", "gcc", "clang"].iter().any(|name| {
        std::process::Command::new(name)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if !has_cc {
        return;
    }

    let fx = fixture("e2d-cc-shim");
    let home = &fx.home;
    let ws = &fx.ws;
    std::fs::create_dir_all(ws.join("src")).unwrap();
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"ccapp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(
        &ws.join("src/helper.c"),
        "int helper_val(void) { return 42; }\n",
    );
    write(
        &ws.join("build.rs"),
        r#"use std::{env, path::PathBuf, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=src/helper.c");
    println!("cargo:rerun-if-env-changed=TEST_BUMP");
    let cc = env::var("CC").expect("CC injected by xqua");
    assert!(cc.contains("xqua-cc"), "expected xqua-cc, got {cc}");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out.join("helper.o");
    let lib = out.join("libhelper.a");
    let st = Command::new(&cc)
        .args(["-c", "src/helper.c", "-o"])
        .arg(&obj)
        .status()
        .expect("run cc");
    assert!(st.success(), "cc failed");
    let ar = Command::new("ar")
        .args(["rcs"])
        .arg(&lib)
        .arg(&obj)
        .status()
        .expect("run ar");
    assert!(ar.success(), "ar failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=helper");
}
"#,
    );
    write(
        &ws.join("src/main.rs"),
        "unsafe extern \"C\" { fn helper_val() -> i32; }\nfn main() { assert_eq!(unsafe { helper_val() }, 42); }\n",
    );
    let lock = xqua(home, ws, &["lock", "--update"]);
    ok(&lock, "cc-shim lock update");
    commit_all(ws, "init");

    let first = xqua(
        home,
        ws,
        &[
            "build",
            "--sandbox",
            "auto",
            "--read-patch",
            "auto",
            "--json",
        ],
    );
    ok(&first, "first cc-shim build");

    let engine_dir = PathBuf::from(
        json(&first)["data"]["receipt"]["engine_dir"]
            .as_str()
            .unwrap(),
    );
    let cc_cache = engine_dir.join("debug/cc-cache");
    let mut xqcc_count = 0usize;
    if let Ok(dirs) = std::fs::read_dir(&cc_cache) {
        for d in dirs.flatten() {
            if let Ok(files) = std::fs::read_dir(d.path()) {
                xqcc_count += files
                    .flatten()
                    .filter(|f| f.path().extension().and_then(|s| s.to_str()) == Some("xqcc"))
                    .count();
            }
        }
    }
    assert!(
        xqcc_count >= 1,
        "expected .xqcc entry in {}",
        cc_cache.display()
    );

    let bin = ws.join("target/debug/ccapp");
    let run_out = std::process::Command::new(&bin)
        .status()
        .expect("run ccapp");
    assert!(run_out.success());
}

#[test]
fn test_dev_codegen_cranelift_enforcement_and_missing_backend() {
    let fx = fixture("e2d-dev-codegen");
    let ws = &fx.ws;
    let home = &fx.home;

    // 1. --dev-codegen cranelift --release fails with build.dev_codegen_forbidden.
    let rel = xqua(
        home,
        ws,
        &["build", "--release", "--dev-codegen", "cranelift", "--json"],
    );
    assert!(!rel.status.success());
    assert_eq!(
        json(&rel)["error"]["code"].as_str(),
        Some("build.dev_codegen_forbidden")
    );

    // 2. --dev-codegen cranelift on stable toolchain fails with build.codegen_backend_missing.
    let missing = xqua(home, ws, &["build", "--dev-codegen", "cranelift", "--json"]);
    assert!(!missing.status.success());
    assert_eq!(
        json(&missing)["error"]["code"].as_str(),
        Some("build.codegen_backend_missing")
    );

    // 3. --dev-codegen llvm succeeds and records dev_codegen in receipt.
    let llvm = xqua(home, ws, &["build", "--dev-codegen", "llvm", "--json"]);
    ok(&llvm, "dev-codegen llvm");
    assert_eq!(
        json(&llvm)["data"]["receipt"]["dev_codegen"]["active"].as_str(),
        Some("llvm")
    );

    // 4. Gate with --dev-codegen cranelift is forbidden.
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"e2d-dev-codegen\"\nmembers = []\n\n\
         [gates]\nrequired = [\"chk\"]\n\n[[gates.checks]]\nname = \"chk\"\n\
         argv = [\"xqua\", \"build\", \"--dev-codegen\", \"cranelift\"]\n",
    );
    commit_all(ws, "gate");
    let gate = xqua(home, ws, &["run", "--gate", "chk", "--json"]);
    assert!(!gate.status.success());
}
