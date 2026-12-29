//! Cross-platform integration tests for the native build and test engine
//! across Linux, macOS, and Windows.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

enum HostToolchain {
    Channel(String),
    Path(PathBuf),
}

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_home_config(home: &Path, sandbox: &str) {
    fs::create_dir_all(home).expect("home");
    fs::write(
        home.join("config.toml"),
        format!(
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
             [daemon]\nenabled = false\n\n\
             [build]\nsandbox = \"{sandbox}\"\n"
        ),
    )
    .expect("config");
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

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
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_WARNINGS");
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

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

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

fn adopt_toolchain(home: &Path, ws: &Path) {
    match discover_host_toolchain() {
        HostToolchain::Channel(channel) => {
            let out = xqua(
                home,
                ws,
                &["toolchain", "resolve", "--channel", &channel, "--json"],
            );
            ok(&out, "xqua toolchain resolve --channel");
        }
        HostToolchain::Path(sysroot) => {
            let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref())
                .expect("escape sysroot path");
            write_file(
                &ws.join("rust-toolchain.toml"),
                &format!("[toolchain]\npath = {escaped}\n"),
            );
            let out = xqua(home, ws, &["toolchain", "resolve", "--json"]);
            ok(&out, "xqua toolchain resolve (path)");
        }
    }
    assert!(ws.join("xqua.lock").is_file(), "xqua.lock must be created");
}

fn setup_portable_workspace(ws: &Path) {
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"macros\", \"corelib\", \"app\"]\n",
    );

    write_file(
        &ws.join("macros/Cargo.toml"),
        "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.join("macros/src/lib.rs"),
        "extern crate proc_macro;\n\n\
         use proc_macro::TokenStream;\n\n\
         #[proc_macro]\n\
         pub fn answer(_input: TokenStream) -> TokenStream {\n    \
             \"42u32\".parse().unwrap()\n\
         }\n",
    );

    write_file(
        &ws.join("corelib/Cargo.toml"),
        "[package]\nname = \"corelib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nmacros = { path = \"../macros\" }\n",
    );
    write_file(
        &ws.join("corelib/build.rs"),
        "use std::{env, fs, path::Path};\n\n\
         fn main() {\n    \
             let out_dir = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n    \
             let generated = Path::new(&out_dir).join(\"generated.rs\");\n    \
             fs::write(&generated, \"pub const GREETING: &str = \\\"hello-portable\\\";\\n\")\n        \
                 .expect(\"write generated.rs\");\n    \
             println!(\"cargo:rustc-env=PORTABLE_BUILD_TAG=built-by-script\");\n    \
             println!(\"cargo:rerun-if-changed=build.rs\");\n\
         }\n",
    );
    write_file(
        &ws.join("corelib/src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n\n\
         pub fn value() -> u32 {\n    \
             macros::answer!()\n\
         }\n\n\
         pub fn banner() -> String {\n    \
             format!(\"{}:{}:{}\", GREETING, env!(\"PORTABLE_BUILD_TAG\"), value())\n\
         }\n\n\
         #[cfg(test)]\n\
         mod tests {\n    \
             use super::*;\n\n    \
             #[test]\n    \
             fn test_corelib_combines_macro_and_build_script() {\n        \
                 assert_eq!(value(), 42);\n        \
                 assert_eq!(banner(), \"hello-portable:built-by-script:42\");\n    \
             }\n\
         }\n",
    );

    write_file(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ncorelib = { path = \"../corelib\" }\n",
    );
    write_file(
        &ws.join("app/src/main.rs"),
        "fn main() {\n    \
             println!(\"PORTABLE_OUT={}\", corelib::banner());\n\
         }\n\n\
         #[cfg(test)]\n\
         mod tests {\n    \
             #[test]\n    \
             fn test_app_banner() {\n        \
                 assert_eq!(corelib::banner(), \"hello-portable:built-by-script:42\");\n    \
             }\n\
         }\n",
    );

    write_file(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"corelib\",\n]\n\n\
         [[package]]\nname = \"corelib\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"macros\",\n]\n\n\
         [[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n",
    );
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1200));
}

fn expected_jobserver() -> &'static str {
    if cfg!(windows) { "semaphore" } else { "fifo" }
}

#[test]
fn test_portable_engine_build_test_and_warm_noop() {
    let dir = unique("engine-portable");
    let home = dir.join("home");
    write_home_config(&home, "auto");
    let ws = dir.join("ws");
    setup_portable_workspace(&ws);
    adopt_toolchain(&home, &ws);
    settle();

    // 1. Cold build compiles proc-macro, build.rs, lib, and bin, and uplifts binary.
    let build1 = xqua(&home, &ws, &["build", "--json"]);
    ok(&build1, "cold xqua build --json");
    let body1 = json_stdout(&build1);
    assert_eq!(body1["v"], 1);
    assert_eq!(body1["ok"], true);
    assert_eq!(body1["data"]["engine"], "native");
    assert_eq!(body1["data"]["exit"], 0);
    assert!(
        body1["data"]["executed"].as_u64().unwrap_or(0) > 0,
        "expected cold build to execute units: {body1}"
    );
    assert_eq!(body1["data"]["racy"], 0, "unexpected racy units: {body1}");
    assert_eq!(
        body1["data"]["receipt"]["jobserver"],
        expected_jobserver(),
        "{body1}"
    );
    let receipt_sandbox = body1["data"]["receipt"]["sandbox"]
        .as_str()
        .unwrap_or_else(|| panic!("receipt missing sandbox string: {body1}"));
    if cfg!(target_os = "linux") {
        assert!(
            receipt_sandbox == "unsupported" || receipt_sandbox.starts_with("landlock-v"),
            "unexpected Linux receipt sandbox: {body1}"
        );
    } else if cfg!(target_os = "macos") {
        assert_eq!(receipt_sandbox, "seatbelt-v1", "{body1}");
    } else if cfg!(target_os = "windows") {
        assert_eq!(receipt_sandbox, xqua_os::WINDOWS_FALLBACK_LABEL, "{body1}");
    } else {
        assert_eq!(receipt_sandbox, "unsupported", "{body1}");
    }

    // The receipt tells where the time went.
    let receipt = &body1["data"]["receipt"];
    let ms = |name: &str| {
        receipt[name]
            .as_u64()
            .unwrap_or_else(|| panic!("no {name}: {body1}"))
    };
    let crates = ms("crates_write_ms") + ms("crates_wait_ms") + ms("crates_check_ms");
    assert_eq!(crates, ms("vendor_verify_ms"), "{body1}");
    assert!(ms("coordinator_ms") <= ms("noop_ms"), "{body1}");
    let io = |name: &str| receipt["io"][name].as_u64().expect(name);
    assert!(
        io("flushes") > 0 && io("flushes") <= io("fsyncs"),
        "{body1}"
    );
    assert!(receipt["io"]["flush_ms"].is_u64(), "{body1}");
    let setup = receipt["units"]
        .as_array()
        .expect("units")
        .iter()
        .filter_map(|unit| unit["setup_ms"].as_u64())
        .sum::<u64>();
    assert!(setup > 0, "{body1}");

    // 2. Execute the uplifted binary and verify stdout.
    let bin_name = format!("app{}", std::env::consts::EXE_SUFFIX);
    let bin_path = ws.join("target").join("debug").join(&bin_name);
    assert!(
        bin_path.is_file(),
        "uplifted binary missing at {}",
        bin_path.display()
    );
    let ran = Command::new(&bin_path)
        .output()
        .expect("execute uplifted binary");
    assert!(
        ran.status.success(),
        "uplifted binary failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "PORTABLE_OUT=hello-portable:built-by-script:42"
    );

    // 3. Warm repeat build achieves executed == 0 and reports platform jobserver.
    let build2 = xqua(&home, &ws, &["build", "--json"]);
    ok(&build2, "warm xqua build --json");
    let body2 = json_stdout(&build2);
    assert_eq!(body2["ok"], true);
    assert_eq!(body2["data"]["exit"], 0);
    assert_eq!(
        body2["data"]["executed"], 0,
        "warm build must not re-execute units: {body2}"
    );
    assert!(
        body2["data"]["fresh"].as_u64().unwrap_or(0) > 0,
        "expected fresh units on warm build: {body2}"
    );
    assert_eq!(
        body2["data"]["receipt"]["jobserver"],
        expected_jobserver(),
        "{body2}"
    );

    // 4. Native `xqua test --json` compiles and runs workspace unit tests.
    let tested = xqua(&home, &ws, &["test", "--json"]);
    ok(&tested, "xqua test --json");
    let tbody = json_stdout(&tested);
    assert_eq!(tbody["ok"], true);
    assert_eq!(tbody["data"]["engine"], "native");
    assert_eq!(tbody["data"]["exit"], 0);
    let tests = &tbody["data"]["tests"];
    assert_eq!(tests["failed"], 0, "{tbody}");
    assert_eq!(tests["doctests_failed"], 0, "{tbody}");
    assert_eq!(tests["no_run"], false, "{tbody}");
    assert!(
        tests["passed"].as_u64().unwrap_or(0) >= 2,
        "expected corelib and app unit tests to pass: {tbody}"
    );
}

/// A library this large takes a while to store and to publish.
#[test]
fn test_receipt_times_the_storing_of_a_result() {
    let dir = unique("engine-large-output");
    let home = dir.join("home");
    write_home_config(&home, "auto");
    let ws = dir.join("ws");
    let app = "name = \"app\"\nversion = \"0.1.0\"\n";
    write_file(
        &ws.join("Cargo.toml"),
        &format!("[package]\n{app}edition = \"2021\"\n"),
    );
    write_file(
        &ws.join("Cargo.lock"),
        &format!("version = 4\n\n[[package]]\n{app}"),
    );
    write_file(
        &ws.join("src/lib.rs"),
        "pub static DATA: [u8; 32 << 20] = [7; 32 << 20];\n",
    );
    adopt_toolchain(&home, &ws);
    settle();
    let build = xqua(&home, &ws, &["build", "--json"]);
    ok(&build, "xqua build");
    let body = json_stdout(&build);
    let receipt = &body["data"]["receipt"];
    let units = receipt["units"].as_array().expect("units");
    assert_eq!(units.len(), 1, "{body}");
    let finish = units[0]["finish_ms"].as_u64().expect("finish_ms");
    assert!(finish > 0, "{body}");
    assert!(units[0]["publish_ms"].as_u64() > Some(0), "{body}");
    // Only the first of them keeps the coordinator busy.
    assert!(Some(finish) <= receipt["coordinator_ms"].as_u64(), "{body}");
}

/// A `.crate` of `<name> 0.1.0` with `fn value() -> 7`.
fn crate_file(name: &str) -> Vec<u8> {
    let manifest =
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    let gzip = GzEncoder::new(Vec::new(), Compression::default());
    let mut archive = tar::Builder::new(gzip);
    for (path, body) in [
        ("Cargo.toml", manifest.as_str()),
        ("src/lib.rs", "pub fn value() -> u32 {\n    7\n}\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, format!("{name}-0.1.0/{path}"), body.as_bytes())
            .expect("append");
    }
    let gzip = archive.into_inner().expect("tar");
    gzip.finish().expect("gzip")
}

/// A registry with `names`, and a program in `ws` that uses all of them.
fn setup_registry_workspace(ws: &Path, names: &[&str]) -> RegistryServer {
    let source = "registry+https://github.com/rust-lang/crates.io-index";
    let head = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let mut entries = Vec::new();
    let mut manifest = format!("{head}edition = \"2021\"\n[dependencies]\n");
    let mut locked = String::new();
    for name in names {
        let krate = crate_file(name);
        let sum = hex::encode(Sha256::digest(&krate));
        entries.push(RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path(name)),
            format!(
                "{{\"name\":\"{name}\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{sum}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ));
        entries.push(RegistryEntry::new(
            format!("/crates/{name}/0.1.0/download"),
            krate,
        ));
        manifest += &format!("{name} = \"=0.1.0\"\n");
        locked += &format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\nsource = \"{source}\"\nchecksum = \"{sum}\"\n"
        );
    }
    let depends: String = names.iter().map(|name| format!(" \"{name}\",\n")).collect();
    let sum: Vec<String> = names
        .iter()
        .map(|name| format!("{name}::value()"))
        .collect();
    write_file(&ws.join("Cargo.toml"), &manifest);
    write_file(
        &ws.join("src/main.rs"),
        &format!(
            "fn main() {{\n    println!(\"{{}}\", {});\n}}\n",
            sum.join(" + ")
        ),
    );
    write_file(
        &ws.join("Cargo.lock"),
        &format!(
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n{depends}]\n{locked}"
        ),
    );
    let server = RegistryServer::start(entries).expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));
    server
}

/// `build/vendor/c/<id>/<name>-<version>` of every crate in the home.
fn crate_folders(home: &Path) -> Vec<PathBuf> {
    let read = |dir: &Path| -> Vec<PathBuf> {
        let entries = fs::read_dir(dir).into_iter().flatten().flatten();
        entries.map(|entry| entry.path()).collect()
    };
    let ids = read(&home.join("build/vendor/c"));
    let mut folders: Vec<PathBuf> = ids.iter().flat_map(|id| read(id)).collect();
    folders.retain(|path| path.is_dir());
    folders.sort_by_key(|path| path.file_name().map(ToOwned::to_owned));
    folders
}

/// `fetch` writes the crate folders, so the first build a second later neither
/// writes them nor waits for them.
#[test]
fn test_fetch_writes_crates() {
    let dir = unique("fetch-writes-crates");
    let home = dir.join("home");
    write_home_config(&home, "auto");
    let ws = dir.join("ws");
    let server = setup_registry_workspace(&ws, &["one", "three", "two"]);
    adopt_toolchain(&home, &ws);
    let url = server.url();
    let fetch = |more: &[&str]| {
        let args = [&["fetch", "--json", "--registry", url.as_str()], more].concat();
        let output = xqua(&home, &ws, &args);
        ok(&output, "xqua fetch");
        let warnings = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!warnings.contains("warning"), "{warnings}");
    };
    let build = || {
        let output = xqua(&home, &ws, &["build", "--json"]);
        ok(&output, "xqua build");
        json_stdout(&output)["data"].clone()
    };
    // It leaves no root, so it leaves no folders either.
    fetch(&["--no-retain"]);
    assert!(crate_folders(&home).is_empty());

    fetch(&[]);
    let folders = crate_folders(&home);
    assert_eq!(folders.len(), 3, "{folders:?}");
    settle();
    // One is torn, one is gone. The fetch finds both and records all.
    fs::write(folders[0].join("src/lib.rs"), "pub fn").expect("torn");
    let id = folders[1].parent().expect("crate");
    fs::remove_dir_all(id).expect("remove");
    settle();
    fetch(&[]);
    settle();
    fetch(&[]);
    assert_eq!(crate_folders(&home), folders);

    let first = build();
    let receipt = &first["receipt"];
    assert_eq!(receipt["vendor_verify"], "stat", "{first}");
    assert_eq!(receipt["crates_write_ms"], 0, "{first}");
    assert_eq!(receipt["crates_wait_ms"], 0, "{first}");
    let app = format!("target/debug/app{}", std::env::consts::EXE_SUFFIX);
    let ran = Command::new(ws.join(app)).output().expect("run app");
    assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "21");

    // Changed after the check of the fetch: the build repairs it.
    fs::write(folders[2].join("src/lib.rs"), "pub fn").expect("torn");
    let again = build();
    assert_eq!(again["receipt"]["vendor_verify"], "full", "{again}");
    let text = fs::read_to_string(folders[2].join("src/lib.rs")).expect("read");
    assert!(text.contains("value"), "{text}");
}

/// On APFS a compiled crate costs at most three flushes of the drive, with its
/// publication: every durable step has one.
#[cfg(target_os = "macos")]
#[test]
fn test_flushes_per_unit() {
    let flushes = |names: &[&str]| {
        let dir = unique("flushes-per-unit");
        let home = dir.join("home");
        write_home_config(&home, "auto");
        let ws = dir.join("ws");
        let server = setup_registry_workspace(&ws, names);
        adopt_toolchain(&home, &ws);
        let url = server.url();
        ok(
            &xqua(&home, &ws, &["fetch", "--registry", &url]),
            "xqua fetch",
        );
        settle();
        let output = xqua(&home, &ws, &["build", "--json"]);
        ok(&output, "xqua build");
        let receipt = &json_stdout(&output)["data"]["receipt"];
        receipt["io"]["flushes"].as_u64().expect("io.flushes")
    };
    // The difference leaves out what a build costs with any number of crates.
    let one = flushes(&["one"]);
    let five = flushes(&["one", "three", "two", "four", "five"]);
    assert!(five <= one + 4 * 3, "1 crate: {one}, 5 crates: {five}");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn test_portable_sandbox_auto_and_require_degradation() {
    let dir = unique("engine-portable-sandbox");
    let home = dir.join("home");
    write_home_config(&home, "auto");
    let ws = dir.join("ws");
    setup_portable_workspace(&ws);
    adopt_toolchain(&home, &ws);
    settle();

    // 1. `[build] sandbox = "auto"` reports platform-appropriate sandbox status and succeeds.
    let expected_auto = if cfg!(target_os = "macos") {
        "seatbelt-v1"
    } else if cfg!(target_os = "windows") {
        xqua_os::WINDOWS_FALLBACK_LABEL
    } else {
        "unsupported"
    };
    let auto_build = xqua(&home, &ws, &["build", "--json"]);
    ok(&auto_build, "xqua build --json with sandbox=auto");
    let build_body = json_stdout(&auto_build);
    assert_eq!(
        build_body["data"]["receipt"]["sandbox"], expected_auto,
        "{build_body}"
    );

    let auto_exec = xqua(&home, &ws, &["exec", "-p", "app", "--bin", "app", "--json"]);
    ok(&auto_exec, "xqua exec with sandbox=auto");
    let exec_body = json_stdout(&auto_exec);
    assert_eq!(exec_body["ok"], true);
    assert_eq!(exec_body["data"]["sandbox"], expected_auto, "{exec_body}");
    assert_eq!(
        exec_body["data"]["stdout"].as_str().unwrap_or("").trim(),
        "PORTABLE_OUT=hello-portable:built-by-script:42"
    );

    // 2. `xqua exec --sandbox require` succeeds with `"seatbelt-v1"` on macOS
    // and fails closed with exit 2 and `sandbox.unsupported` elsewhere.
    let req_exec = xqua(
        &home,
        &ws,
        &[
            "exec",
            "--sandbox",
            "require",
            "-p",
            "app",
            "--bin",
            "app",
            "--json",
        ],
    );
    if cfg!(target_os = "macos") {
        ok(&req_exec, "xqua exec --sandbox require");
        let req_exec_body = json_stdout(&req_exec);
        assert_eq!(req_exec_body["ok"], true);
        assert_eq!(
            req_exec_body["data"]["sandbox"], "seatbelt-v1",
            "{req_exec_body}"
        );
        assert_eq!(
            req_exec_body["data"]["stdout"]
                .as_str()
                .unwrap_or("")
                .trim(),
            "PORTABLE_OUT=hello-portable:built-by-script:42"
        );
    } else {
        assert_eq!(req_exec.status.code(), Some(2), "{req_exec:?}");
        let req_exec_body = json_stdout(&req_exec);
        assert_eq!(req_exec_body["ok"], false);
        assert_eq!(
            req_exec_body["error"]["code"], "sandbox.unsupported",
            "{req_exec_body}"
        );
    }

    // 3. `[build] sandbox = "require"` succeeds with `"seatbelt-v1"` on macOS
    // and fails closed on `xqua build` with exit 2 and `sandbox.unsupported` elsewhere.
    write_home_config(&home, "require");
    let req_build = xqua(&home, &ws, &["build", "--json"]);
    if cfg!(target_os = "macos") {
        ok(&req_build, "xqua build --json with sandbox=require");
        let req_build_body = json_stdout(&req_build);
        assert_eq!(req_build_body["ok"], true);
        assert_eq!(
            req_build_body["data"]["receipt"]["sandbox"], "seatbelt-v1",
            "{req_build_body}"
        );
    } else {
        assert_eq!(req_build.status.code(), Some(2), "{req_build:?}");
        let req_build_body = json_stdout(&req_build);
        assert_eq!(req_build_body["ok"], false);
        assert_eq!(
            req_build_body["error"]["code"], "sandbox.unsupported",
            "{req_build_body}"
        );
    }

    // An explicit `--sandbox require` does the same over `sandbox = "off"`.
    write_home_config(&home, "off");
    for sub in ["build", "check", "test"] {
        let run = xqua(&home, &ws, &[sub, "--sandbox", "require", "--json"]);
        let body = json_stdout(&run);
        if cfg!(target_os = "macos") {
            assert_eq!(body["data"]["receipt"]["sandbox"], "seatbelt-v1", "{body}");
        } else {
            assert_eq!(run.status.code(), Some(2), "{sub}: {body}");
            assert_eq!(body["error"]["code"], "sandbox.unsupported", "{body}");
        }
    }
    write_home_config(&home, "require");

    // 4. Explicit `--sandbox off` reports `"off"` and succeeds.
    let off_exec = xqua(
        &home,
        &ws,
        &[
            "exec",
            "--sandbox",
            "off",
            "-p",
            "app",
            "--bin",
            "app",
            "--json",
        ],
    );
    ok(&off_exec, "xqua exec --sandbox off");
    let off_body = json_stdout(&off_exec);
    assert_eq!(off_body["data"]["sandbox"], "off", "{off_body}");
}
