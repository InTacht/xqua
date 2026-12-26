//! Integration and paired Cargo-oracle tests for native `xqua metadata`.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, text).expect("write file");
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn base_cmd(home: &Path, cwd: &Path, clean_cargo_home: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("CARGO_HOME", clean_cargo_home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS");
    cmd
}

fn xqua(home: &Path, cwd: &Path, clean_cargo_home: &Path, args: &[&str]) -> Output {
    base_cmd(home, cwd, clean_cargo_home)
        .args(args)
        .output()
        .expect("run xqua")
}

fn rustup_has_rustc(channel: &str) -> bool {
    let Ok(out) = Command::new("rustup")
        .env_remove("RUSTUP_TOOLCHAIN")
        .args(["which", "--toolchain", channel, "rustc"])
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

fn discover_host_toolchain_toml() -> String {
    for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && rustup_has_rustc(trimmed) {
                return format!("[toolchain]\nchannel = \"{trimmed}\"\n");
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
            return format!("[toolchain]\nchannel = \"{name}\"\n");
        }
    }
    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if Path::new(&sysroot).is_dir() {
            let escaped = serde_json::to_string(&sysroot).expect("escape sysroot");
            return format!("[toolchain]\npath = {escaped}\n");
        }
    }
    panic!("could not discover an installed host Rust toolchain");
}

fn cargo_oracle(cwd: &Path, clean_cargo_home: &Path, args: &[&str]) -> Option<Value> {
    let out = Command::new("cargo")
        .current_dir(cwd)
        .args(args)
        .env("CARGO_HOME", clean_cargo_home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn make_crate_tgz(name: &str, version: &str, files: &[(&str, &str)]) -> Vec<u8> {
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
    encoder.finish().expect("gzip")
}

fn git_init_commit(ws: &Path) {
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .current_dir(ws)
            .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null())
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?}");
    }
}

fn assert_cargo_metadata_parity(xqua_meta: &Value, oracle: &Value, compare_resolve: bool) {
    assert_eq!(xqua_meta["version"], oracle["version"]);
    assert_eq!(xqua_meta["workspace_root"], oracle["workspace_root"]);
    assert_eq!(xqua_meta["target_directory"], oracle["target_directory"]);
    assert_eq!(xqua_meta["metadata"], oracle["metadata"]);

    let mut x_members = xqua_meta["workspace_members"].as_array().unwrap().clone();
    let mut o_members = oracle["workspace_members"].as_array().unwrap().clone();
    x_members.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    o_members.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    assert_eq!(x_members, o_members, "workspace_members");

    let mut x_defaults = xqua_meta["workspace_default_members"]
        .as_array()
        .unwrap()
        .clone();
    let mut o_defaults = oracle["workspace_default_members"]
        .as_array()
        .unwrap()
        .clone();
    x_defaults.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    o_defaults.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    assert_eq!(x_defaults, o_defaults, "workspace_default_members");

    let x_pkgs: BTreeMap<&str, &Value> = xqua_meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap(), p))
        .collect();
    let o_pkgs: BTreeMap<&str, &Value> = oracle["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap(), p))
        .collect();
    assert_eq!(
        x_pkgs.keys().collect::<Vec<_>>(),
        o_pkgs.keys().collect::<Vec<_>>(),
        "package ids"
    );
    for (id, xp) in &x_pkgs {
        let op = o_pkgs[id];
        for field in [
            "name",
            "version",
            "source",
            "features",
            "manifest_path",
            "metadata",
            "publish",
            "authors",
            "categories",
            "keywords",
            "readme",
            "edition",
            "links",
            "default_run",
            "rust_version",
        ] {
            assert_eq!(xp[field], op[field], "pkg {id} field {field}");
        }
        let mut x_targets = xp["targets"].as_array().unwrap().clone();
        let mut o_targets = op["targets"].as_array().unwrap().clone();
        let target_key = |t: &Value| {
            format!(
                "{}:{}:{}",
                t["name"].as_str().unwrap_or(""),
                t["kind"][0].as_str().unwrap_or(""),
                t["src_path"].as_str().unwrap_or("")
            )
        };
        x_targets.sort_by_key(|a| target_key(a));
        o_targets.sort_by_key(|a| target_key(a));
        assert_eq!(x_targets, o_targets, "pkg {id} targets");
    }

    if compare_resolve {
        let xr = &xqua_meta["resolve"];
        let or = &oracle["resolve"];
        assert_eq!(xr["root"], or["root"], "resolve.root");
        let x_nodes: BTreeMap<&str, &Value> = xr["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| (n["id"].as_str().unwrap(), n))
            .collect();
        let o_nodes: BTreeMap<&str, &Value> = or["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| (n["id"].as_str().unwrap(), n))
            .collect();
        assert_eq!(
            x_nodes.keys().collect::<Vec<_>>(),
            o_nodes.keys().collect::<Vec<_>>(),
            "resolve.nodes ids"
        );
        for (id, xn) in &x_nodes {
            let on = o_nodes[id];
            assert_eq!(xn["features"], on["features"], "node {id} features");
            assert_eq!(
                xn["dependencies"], on["dependencies"],
                "node {id} dependencies"
            );
            assert_eq!(xn["deps"], on["deps"], "node {id} deps");
        }
    }
}

#[test]
fn test_metadata_nodeps_zero_home_writes_and_flags() {
    let dir = unique("meta-nodeps-zero");
    let absent_home = dir.join("never-created-home");
    let clean_cargo = dir.join("clean-cargo");
    std::fs::create_dir_all(&clean_cargo).unwrap();

    let ws = dir.join("ws");
    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"solo-app\"\nversion = \"0.2.0\"\nedition = \"2021\"\n\
         [package.metadata.flow]\nrole = \"node\"\n",
    );
    write_file(&ws.join("src/main.rs"), "fn main() {}\n");

    // 1. `--no-deps` on a non-existent XQUA_HOME must create ZERO files/dirs,
    //    even when `XQUA_IN_ACTION=1` is set and extra `--features`/`--filter-platform`
    //    no-op flags are passed.
    let out = base_cmd(&absent_home, &ws, &clean_cargo)
        .env("XQUA_IN_ACTION", "1")
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--features",
            "unused",
            "--all-features",
            "--no-default-features",
            "--filter-platform",
            "aarch64-apple-darwin",
            "--offline",
            "--locked",
            "--frozen",
        ])
        .output()
        .expect("run xqua metadata");
    assert!(
        out.status.success(),
        "no-deps failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !absent_home.exists(),
        "xqua metadata --no-deps created XQUA_HOME at {}",
        absent_home.display()
    );
    let meta: Value = serde_json::from_slice(&out.stdout).expect("raw metadata json");
    assert_eq!(meta["version"], 1);
    assert_eq!(meta["resolve"], Value::Null);
    assert_eq!(meta["packages"][0]["name"], "solo-app");
    assert_eq!(meta["packages"][0]["metadata"]["flow"]["role"], "node");
    assert_eq!(meta["build_directory"], meta["target_directory"]);

    // 2. Omitted `--format-version` defaults to 1 and warns on stderr (when --json is false).
    let warn_out = xqua(&absent_home, &ws, &clean_cargo, &["metadata", "--no-deps"]);
    assert!(warn_out.status.success());
    let stderr = String::from_utf8_lossy(&warn_out.stderr);
    assert!(
        stderr.contains(
            "warning: please specify `--format-version` flag explicitly to avoid compatibility problems"
        ),
        "expected format-version warning, got: {stderr}"
    );
    let warn_meta: Value = serde_json::from_slice(&warn_out.stdout).expect("raw json");
    assert_eq!(warn_meta["version"], 1);
    assert!(!absent_home.exists());

    // 3. `--json` wraps output in the standard v1 envelope and suppresses the stderr warning.
    let json_out = xqua(
        &absent_home,
        &ws,
        &clean_cargo,
        &["metadata", "--no-deps", "--json"],
    );
    assert!(json_out.status.success());
    assert!(
        String::from_utf8_lossy(&json_out.stderr).trim().is_empty(),
        "expected empty stderr on --json"
    );
    let env: Value = serde_json::from_slice(&json_out.stdout).expect("envelope");
    assert_eq!(env["v"], 1);
    assert_eq!(env["ok"], true);
    assert_eq!(env["command"], "metadata");
    assert_eq!(env["data"]["version"], 1);
    assert!(!absent_home.exists());

    // 4. Unsupported `--format-version` exits 1 with `metadata.bad_format_version`.
    let bad_ver = xqua(
        &absent_home,
        &ws,
        &clean_cargo,
        &["metadata", "--no-deps", "--format-version", "2", "--json"],
    );
    assert_eq!(bad_ver.status.code(), Some(1));
    let bad_env: Value = serde_json::from_slice(&bad_ver.stdout).expect("bad envelope");
    assert_eq!(bad_env["error"]["code"], "metadata.bad_format_version");

    let bad_ver_raw = xqua(
        &absent_home,
        &ws,
        &clean_cargo,
        &["metadata", "--no-deps", "--format-version", "2"],
    );
    assert_eq!(bad_ver_raw.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_ver_raw.stderr).contains("metadata.bad_format_version"),
        "expected error code on stderr"
    );
}

#[test]
fn test_metadata_targets_default_members_and_oracle_parity() {
    let dir = unique("meta-targets-oracle");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    std::fs::create_dir_all(&clean_cargo).unwrap();
    let ws = dir.join("ws");

    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\n\
         resolver = \"2\"\n\
         members = [\"crates/app-dir\", \"crates/my-lib\"]\n\
         default-members = [\"crates/my-lib\"]\n\n\
         [workspace.metadata.flow]\n\
         tier = \"core\"\n",
    );
    write_file(
        &ws.join("crates/my-lib/Cargo.toml"),
        "[package]\n\
         name = \"my-lib\"\n\
         version = \"0.3.1\"\n\
         edition = \"2021\"\n\
         publish = false\n\
         readme = true\n\n\
         [package.metadata.flow]\n\
         kind = \"library\"\n\n\
         [[bin]]\n\
         name = \"my-cli\"\n\
         path = \"src/bin/my_cli.rs\"\n\n\
         [[example]]\n\
         name = \"ex-one\"\n\
         path = \"examples/ex_one.rs\"\n\n\
         [[test]]\n\
         name = \"int-test\"\n\
         path = \"tests/int_test.rs\"\n\n\
         [[bench]]\n\
         name = \"bench-one\"\n\
         path = \"benches/bench_one.rs\"\n",
    );
    write_file(&ws.join("crates/my-lib/README.md"), "# my-lib\n");
    write_file(
        &ws.join("crates/my-lib/src/lib.rs"),
        "pub fn v() -> i32 { 1 }\n",
    );
    write_file(
        &ws.join("crates/my-lib/src/bin/my_cli.rs"),
        "fn main() {}\n",
    );
    write_file(
        &ws.join("crates/my-lib/examples/ex_one.rs"),
        "fn main() {}\n",
    );
    write_file(
        &ws.join("crates/my-lib/tests/int_test.rs"),
        "#[test] fn t() {}\n",
    );
    write_file(
        &ws.join("crates/my-lib/benches/bench_one.rs"),
        "fn main() {}\n",
    );
    write_file(&ws.join("crates/my-lib/build.rs"), "fn main() {}\n");

    write_file(
        &ws.join("crates/app-dir/Cargo.toml"),
        "[package]\n\
         name = \"my-app\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n\n\
         [dependencies]\n\
         alias = { package = \"my-lib\", path = \"../my-lib\" }\n",
    );
    write_file(&ws.join("crates/app-dir/src/main.rs"), "fn main() {}\n");

    let root_out = xqua(
        &home,
        &ws,
        &clean_cargo,
        &["metadata", "--no-deps", "--format-version", "1"],
    );
    assert!(
        root_out.status.success(),
        "{}",
        String::from_utf8_lossy(&root_out.stderr)
    );
    let root_meta: Value = serde_json::from_slice(&root_out.stdout).expect("root meta");
    let lib_pkg = root_meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "my-lib")
        .expect("my-lib");
    let app_pkg = root_meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "my-app")
        .expect("my-app");

    // PackageId: dir basename `my-lib` matches name -> `#0.3.1`; `app-dir` differs -> `#my-app@0.1.0`.
    assert!(lib_pkg["id"].as_str().unwrap().ends_with("#0.3.1"));
    assert!(app_pkg["id"].as_str().unwrap().ends_with("#my-app@0.1.0"));
    assert_eq!(lib_pkg["publish"], serde_json::json!([]));
    assert_eq!(lib_pkg["readme"], "README.md");
    assert_eq!(
        root_meta["workspace_default_members"],
        serde_json::json!([lib_pkg["id"]])
    );
    assert_eq!(root_meta["metadata"]["flow"]["tier"], "core");
    assert_eq!(lib_pkg["metadata"]["flow"]["kind"], "library");

    // `[lib]` target name uses underscore (`my_lib`); bin/example/test/bench preserve `-`.
    let targets = lib_pkg["targets"].as_array().unwrap();
    let find_target = |kind: &str| {
        targets
            .iter()
            .find(|t| t["kind"][0] == kind)
            .unwrap_or_else(|| panic!("missing target kind {kind}: {targets:?}"))
    };
    assert_eq!(find_target("lib")["name"], "my_lib");
    assert_eq!(find_target("lib")["doctest"], true);
    assert_eq!(find_target("bin")["name"], "my-cli");
    assert_eq!(find_target("bin")["doctest"], false);
    assert_eq!(find_target("example")["name"], "ex-one");
    assert_eq!(find_target("example")["doc"], false);
    assert_eq!(find_target("example")["doctest"], false);
    assert_eq!(find_target("example")["test"], false);
    assert_eq!(find_target("test")["name"], "int-test");
    assert_eq!(find_target("bench")["name"], "bench-one");
    let cb = find_target("custom-build");
    assert_eq!(cb["name"], "build-script-build");
    assert_eq!(cb["crate_types"], serde_json::json!(["bin"]));
    assert_eq!(cb["doc"], false);
    assert_eq!(cb["doctest"], false);
    assert_eq!(cb["test"], false);

    // Member `--manifest-path` overrides `workspace_default_members` to `[my-app]`.
    let member_out = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            "crates/app-dir/Cargo.toml",
        ],
    );
    assert!(member_out.status.success());
    let member_meta: Value = serde_json::from_slice(&member_out.stdout).expect("member meta");
    assert_eq!(
        member_meta["workspace_default_members"],
        serde_json::json!([app_pkg["id"]])
    );

    // Paired Cargo oracle (when `cargo` is available on host).
    if let Some(oracle) = cargo_oracle(
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
        ],
    ) {
        assert_cargo_metadata_parity(&root_meta, &oracle, false);
    }
    if let Some(member_oracle) = cargo_oracle(
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--offline",
            "--manifest-path",
            "crates/app-dir/Cargo.toml",
        ],
    ) {
        assert_cargo_metadata_parity(&member_meta, &member_oracle, false);
    }
}

/// Members and default members of workspaces with a root package, against
/// `cargo metadata` when cargo is on the host.
#[test]
fn test_metadata_root_package_members_and_oracle_parity() {
    let dir = unique("meta-root-package");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    std::fs::create_dir_all(&clean_cargo).unwrap();
    let args = [
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--offline",
    ];
    let cases: &[(&str, &str, &[&str], &[&str])] = &[
        (
            "unlisted",
            "members = [\"a\"]\n",
            &["a", "b", "root"],
            &["root"],
        ),
        (
            "defaults",
            "members = [\".\", \"a\", \"b\"]\ndefault-members = [\"[ab]\"]\n",
            &["a", "b", "root"],
            &["a", "b"],
        ),
        ("excluded", "exclude = [\"a\"]\n", &["root"], &["root"]),
    ];
    for (tag, workspace, members, defaults) in cases {
        let ws = dir.join(tag);
        let package = |name: &str, dep: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{dep}")
        };
        write_file(
            &ws.join("Cargo.toml"),
            &format!(
                "{}[workspace]\n{workspace}",
                package("root", "[dependencies]\na = { path = \"a\" }\n")
            ),
        );
        write_file(
            &ws.join("a/Cargo.toml"),
            &package("a", "[dev-dependencies]\nb = { path = \"../b\" }\n"),
        );
        // No version: cargo reports 0.0.0 and `publish = []`.
        write_file(
            &ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nedition = \"2021\"\n",
        );
        for lib in ["src/lib.rs", "a/src/lib.rs", "b/src/lib.rs"] {
            write_file(&ws.join(lib), "");
        }
        let out = xqua(&home, &ws, &clean_cargo, &args);
        assert!(
            out.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let meta: Value = serde_json::from_slice(&out.stdout).expect("metadata");
        let names = |key: &str| -> Vec<&str> {
            let ids = meta[key].as_array().unwrap();
            meta["packages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|pkg| ids.contains(&pkg["id"]))
                .map(|pkg| pkg["name"].as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        assert_eq!(&names("workspace_members"), members, "{tag}");
        assert_eq!(&names("workspace_default_members"), defaults, "{tag}");
        if let Some(oracle) = cargo_oracle(&ws, &clean_cargo, &args) {
            assert_cargo_metadata_parity(&meta, &oracle, false);
        }
    }
}

#[test]
fn test_metadata_resolved_vendored_platform_filter_and_v1_features() {
    let dir = unique("meta-resolved");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    std::fs::create_dir_all(&clean_cargo).unwrap();
    write_file(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );

    // Local registry fixture simulating vendored crates.io dependencies (`two-face`, `mac-only`).
    let two_face = make_crate_tgz(
        "two-face",
        "0.4.0",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"two-face\"\nversion = \"0.4.0\"\nedition = \"2021\"\n\
                 [package.metadata.theme]\nflavor = \"dark\"\n\
                 [features]\ndefault = []\nextra = []\n",
            ),
            (
                "src/lib.rs",
                "pub fn palette() -> &'static str { \"dark\" }\n",
            ),
        ],
    );
    let two_face_sha = sha256(&two_face);

    let mac_only = make_crate_tgz(
        "mac-only",
        "0.1.0",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"mac-only\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub fn mac() -> u8 { 1 }\n"),
        ],
    );
    let mac_only_sha = sha256(&mac_only);

    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("two-face")),
            format!(
                "{{\"name\":\"two-face\",\"vers\":\"0.4.0\",\"deps\":[],\"cksum\":\"{two_face_sha}\",\"features\":{{\"default\":[],\"extra\":[]}},\"yanked\":false}}\n"
            ),
        ),
        RegistryEntry::new("/crates/two-face/0.4.0/download", two_face),
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("mac-only")),
            format!(
                "{{\"name\":\"mac-only\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{mac_only_sha}\",\"features\":{{}},\"yanked\":false}}\n"
            ),
        ),
        RegistryEntry::new("/crates/mac-only/0.1.0/download", mac_only),
    ])
    .expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));

    let ws = dir.join("ws");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/shared-dep\", \"crates/mac-bridge\", \"crates/build-helper\", \"crates/proc-mac\"]\n",
    );
    write_file(
        &ws.join("crates/build-helper/Cargo.toml"),
        "[package]\nname = \"build-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("crates/build-helper/src/lib.rs"),
        "pub fn gen() {}\n",
    );

    write_file(
        &ws.join("crates/proc-mac/Cargo.toml"),
        "[package]\nname = \"proc-mac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.join("crates/proc-mac/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\npub fn id(ts: TokenStream) -> TokenStream { ts }\n",
    );

    write_file(
        &ws.join("crates/shared-dep/Cargo.toml"),
        "[package]\nname = \"shared-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = []\nfrom_mac_bridge = []\nopt_feat = []\n",
    );
    write_file(&ws.join("crates/shared-dep/src/lib.rs"), "pub fn s() {}\n");

    write_file(
        &ws.join("crates/mac-bridge/Cargo.toml"),
        "[package]\nname = \"mac-bridge\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\nshared-dep = { path = \"../shared-dep\", features = [\"from_mac_bridge\"] }\n",
    );
    write_file(&ws.join("crates/mac-bridge/src/lib.rs"), "pub fn m() {}\n");

    write_file(
        &ws.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = [\"opt_on\"]\nopt_on = [\"shared-dep?/opt_feat\"]\n\n\
         [dependencies]\n\
         two-face = \"=0.4.0\"\n\
         shared-dep = { path = \"../shared-dep\", optional = true }\n\
         proc-mac = { path = \"../proc-mac\" }\n\n\
         [build-dependencies]\n\
         build-helper = { path = \"../build-helper\" }\n\n\
         [target.'cfg(target_os = \"macos\")'.dependencies]\n\
         mac-only = \"=0.1.0\"\n\
         mac-bridge = { path = \"../mac-bridge\" }\n",
    );
    write_file(&ws.join("crates/app/src/main.rs"), "fn main() {}\n");
    write_file(&ws.join("crates/app/build.rs"), "fn main() {}\n");

    let lock = format!(
        "version = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"build-helper\",\n \"mac-bridge\",\n \"mac-only\",\n \"proc-mac\",\n \"shared-dep\",\n \"two-face\",\n]\n\n\
         [[package]]\nname = \"build-helper\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"mac-bridge\"\nversion = \"0.1.0\"\ndependencies = [\n \"shared-dep\",\n]\n\n\
         [[package]]\nname = \"mac-only\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{mac_only_sha}\"\n\n\
         [[package]]\nname = \"proc-mac\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"shared-dep\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"two-face\"\nversion = \"0.4.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{two_face_sha}\"\n"
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    git_init_commit(&ws);

    let fetch = xqua(
        &home,
        &ws,
        &clean_cargo,
        &["fetch", "--registry", &server.url(), "--json"],
    );
    assert!(
        fetch.status.success(),
        "fetch failed: {}",
        String::from_utf8_lossy(&fetch.stdout)
    );

    // 1. Resolved metadata: `two-face` manifest_path points to real readable on-disk crate files,
    //    `resolve.root` is null for virtual root, `default` appears in features even when `default = []`.
    let full_out = xqua(
        &home,
        &ws,
        &clean_cargo,
        &["metadata", "--format-version", "1"],
    );
    assert!(
        full_out.status.success(),
        "full metadata failed: {}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full: Value = serde_json::from_slice(&full_out.stdout).expect("full json");
    assert_eq!(full["resolve"]["root"], Value::Null);
    let tf = full["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "two-face")
        .expect("two-face");
    assert_eq!(tf["id"], format!("{CRATES_IO}#two-face@0.4.0"));
    assert_eq!(tf["metadata"]["theme"]["flavor"], "dark");
    let tf_manifest = PathBuf::from(tf["manifest_path"].as_str().expect("manifest_path"));
    assert!(
        tf_manifest.is_file(),
        "expected vendored Cargo.toml on disk"
    );
    let tf_src = std::fs::read_to_string(tf_manifest.parent().unwrap().join("src/lib.rs"))
        .expect("read vendored two-face source");
    assert!(tf_src.contains("palette"));
    let tf_node = full["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == tf["id"])
        .expect("two-face node");
    assert_eq!(tf_node["features"], serde_json::json!(["default"]));

    // 2. Repeatable `--filter-platform` including `aarch64-apple-ios` (no rust-std required)
    //    plus cross-OS build-dep / proc-macro retention.
    let ios_mac_out = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            "aarch64-apple-ios",
            "--filter-platform",
            "x86_64-apple-darwin",
        ],
    );
    assert!(
        ios_mac_out.status.success(),
        "filter-platform ios/macos failed: {}",
        String::from_utf8_lossy(&ios_mac_out.stderr)
    );
    let ios_mac: Value = serde_json::from_slice(&ios_mac_out.stdout).expect("ios_mac json");
    let pkg_names: Vec<&str> = ios_mac["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for expected in [
        "app",
        "two-face",
        "mac-only",
        "mac-bridge",
        "build-helper",
        "proc-mac",
        "shared-dep",
    ] {
        assert!(
            pkg_names.contains(&expected),
            "missing {expected} in {pkg_names:?}"
        );
    }

    // 3. Linux `--filter-platform x86_64-unknown-linux-gnu`:
    //    `mac-only` and `mac-bridge` are pruned from `packages[]`, yet V1 feature unification
    //    runs BEFORE pruning so `shared-dep` retains `from_mac_bridge` (activated by `mac-bridge`)
    //    AND `build-helper` + `proc-mac` are retained!
    let linux_out = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            "x86_64-unknown-linux-gnu",
        ],
    );
    assert!(
        linux_out.status.success(),
        "linux filter failed: {}",
        String::from_utf8_lossy(&linux_out.stderr)
    );
    let linux: Value = serde_json::from_slice(&linux_out.stdout).expect("linux json");
    let linux_names: Vec<&str> = linux["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(!linux_names.contains(&"mac-only"));
    assert!(linux_names.contains(&"build-helper"));
    assert!(linux_names.contains(&"proc-mac"));
    let app_linux_node = linux["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"].as_str().unwrap().contains("crates/app#"))
        .expect("app node");
    let app_linux_deps: Vec<&str> = app_linux_node["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!app_linux_deps.iter().any(|d| d.contains("mac-only")));
    assert!(!app_linux_deps.iter().any(|d| d.contains("mac-bridge")));
    let shared_node = linux["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"].as_str().unwrap().contains("shared-dep"))
        .expect("shared-dep node");
    let shared_feats: Vec<&str> = shared_node["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        shared_feats.contains(&"from_mac_bridge"),
        "expected V1 pre-prune feature activation on shared-dep: {shared_feats:?}"
    );
    assert!(
        shared_feats.contains(&"opt_feat"),
        "expected weak dep feature `opt_feat` on shared-dep: {shared_feats:?}"
    );

    // 4. Nested action guard on resolved metadata (`conformance.nested_metadata`, exit 2).
    let nested = base_cmd(&home, &ws, &clean_cargo)
        .env("XQUA_IN_ACTION", "1")
        .args(["metadata", "--format-version", "1", "--json"])
        .output()
        .expect("nested");
    assert_eq!(nested.status.code(), Some(2));
    let nested_env: Value = serde_json::from_slice(&nested.stdout).expect("nested env");
    assert_eq!(nested_env["error"]["code"], "conformance.nested_metadata");

    // 5. Invalid `--filter-platform` (exit 1) and unknown `--features` (exit 2).
    let bad_plat = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            "../bad.json",
            "--json",
        ],
    );
    assert_eq!(bad_plat.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_plat.stdout).unwrap()["error"]["code"],
        "metadata.bad_platform"
    );

    let bad_feat = xqua(
        &home,
        &ws,
        &clean_cargo,
        &[
            "metadata",
            "--format-version",
            "1",
            "--features",
            "no_such_feature",
            "--json",
        ],
    );
    assert_eq!(bad_feat.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_feat.stdout).unwrap()["error"]["code"],
        "build.feature_unknown"
    );

    drop(server);
}

#[test]
fn test_metadata_resolved_offline_paired_cargo_oracle() {
    let dir = unique("meta-oracle-resolved");
    let home = dir.join("home");
    let clean_cargo = dir.join("clean-cargo");
    std::fs::create_dir_all(&clean_cargo).unwrap();
    write_file(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n",
    );

    let ws = dir.join("ws");
    write_file(
        &ws.join("rust-toolchain.toml"),
        &discover_host_toolchain_toml(),
    );
    write_file(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/core-lib\", \"crates/mac-dep\", \"crates/helper\", \"crates/pmac\"]\n",
    );
    write_file(
        &ws.join("crates/core-lib/Cargo.toml"),
        "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = [\"base\"]\nbase = []\nweak_f = []\npruned_f = []\n",
    );
    write_file(&ws.join("crates/core-lib/src/lib.rs"), "pub fn c() {}\n");

    write_file(
        &ws.join("crates/mac-dep/Cargo.toml"),
        "[package]\nname = \"mac-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [dependencies]\ncore-lib = { path = \"../core-lib\", features = [\"pruned_f\"] }\n",
    );
    write_file(&ws.join("crates/mac-dep/src/lib.rs"), "pub fn m() {}\n");

    write_file(
        &ws.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&ws.join("crates/helper/src/lib.rs"), "pub fn h() {}\n");

    write_file(
        &ws.join("crates/pmac/Cargo.toml"),
        "[package]\nname = \"pmac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    write_file(
        &ws.join("crates/pmac/src/lib.rs"),
        "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\npub fn m(ts: TokenStream) -> TokenStream { ts }\n",
    );

    write_file(
        &ws.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
         [features]\ndefault = [\"enable_weak\"]\nenable_weak = [\"core-lib?/weak_f\"]\nextra = [\"core-lib\"]\n\n\
         [dependencies]\n\
         core-lib = { path = \"../core-lib\", optional = true }\n\
         pmac = { path = \"../pmac\" }\n\n\
         [build-dependencies]\n\
         helper = { path = \"../helper\" }\n\n\
         [target.'cfg(target_os = \"macos\")'.dependencies]\n\
         mac-dep = { path = \"../mac-dep\" }\n",
    );
    write_file(&ws.join("crates/app/src/main.rs"), "fn main() {}\n");
    write_file(&ws.join("crates/app/build.rs"), "fn main() {}\n");

    let lock = "version = 4\n\n\
        [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"core-lib\",\n \"helper\",\n \"mac-dep\",\n \"pmac\",\n]\n\n\
        [[package]]\nname = \"core-lib\"\nversion = \"0.1.0\"\n\n\
        [[package]]\nname = \"helper\"\nversion = \"0.1.0\"\n\n\
        [[package]]\nname = \"mac-dep\"\nversion = \"0.1.0\"\ndependencies = [\n \"core-lib\",\n]\n\n\
        [[package]]\nname = \"pmac\"\nversion = \"0.1.0\"\n";
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("write lock");
    git_init_commit(&ws);

    let cases: &[&[&str]] = &[
        &["metadata", "--format-version", "1"],
        &[
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            "x86_64-unknown-linux-gnu",
        ],
        &[
            "metadata",
            "--format-version",
            "1",
            "--filter-platform",
            "aarch64-apple-darwin",
            "--filter-platform",
            "x86_64-apple-darwin",
        ],
        &[
            "metadata",
            "--format-version",
            "1",
            "--no-default-features",
            "--features",
            "extra",
            "--manifest-path",
            "crates/app/Cargo.toml",
        ],
        &["metadata", "--format-version", "1", "--all-features"],
    ];

    for case in cases {
        let x_out = xqua(&home, &ws, &clean_cargo, case);
        assert!(
            x_out.status.success(),
            "case {case:?} failed: {}",
            String::from_utf8_lossy(&x_out.stderr)
        );
        let x_meta: Value = serde_json::from_slice(&x_out.stdout).expect("x_meta");
        let mut oracle_args = case.to_vec();
        oracle_args.push("--offline");
        if let Some(oracle) = cargo_oracle(&ws, &clean_cargo, &oracle_args) {
            assert_cargo_metadata_parity(&x_meta, &oracle, true);
        }
    }
}
