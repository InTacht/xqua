//! A result that is local, or that was built on a local one, never gets into the shared
//! store, a remote, a gate, or another checkout. And what makes one: the incremental
//! compile, and the repeat after a failure that it may have caused.
//!
//! The hook `XQUA_TEST_LOCAL_UNITS` marks crates as local. It compiles them with a `--cfg`
//! that is in no key, as `-C incremental` is not: under one key, `base::who()` says
//! `clean`, or the word that the test gave.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
// Most of the helpers are for the tests that need the hooks.
#![cfg_attr(not(feature = "test-hooks"), allow(dead_code))]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

mod common;
#[cfg(feature = "test-hooks")]
#[path = "incremental/compile.rs"]
mod compile;
#[cfg(feature = "test-hooks")]
#[path = "incremental/edits.rs"]
mod edits;
use common::{command, commit_all, git, ok_json, write};

const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const BASE: &str = "base 0.1.0 (lib)";
const MID: &str = "mid 0.1.0 (lib)";
const APP: &str = "app 0.1.0 (bin app)";
/// What `xqua_daemon::is_ci` looks at.
const CI: [&str; 7] = [
    "CI",
    "GITHUB_ACTIONS",
    "BUILDKITE",
    "GITLAB_CI",
    "CIRCLECI",
    "JENKINS_URL",
    "TF_BUILD",
];
/// Stands in for the id of this boot, which a suite must not read.
const BOOT: &str = "11111111-2222-4333-8444-555555555555";
const OTHER: &str = "other 0.1.0 (lib)";

/// One home with a remote, and one checkout of a workspace.
struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    /// The remote is a folder.
    remote: PathBuf,
}

fn manifest(name: &str, extra: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{extra}")
}

fn lock(packages: &[(&str, &[&str])]) -> String {
    let mut text = String::from("version = 4\n");
    for (name, deps) in packages {
        text.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
        if !deps.is_empty() {
            let deps: Vec<String> = deps.iter().map(|dep| format!(" \"{dep}\",\n")).collect();
            text.push_str(&format!("dependencies = [\n{}]\n", deps.concat()));
        }
    }
    text
}

/// `base`, `mid` on it, the program `app` on that with an integration test, and `other`
/// beside them.
fn workspace(ws: &Path) {
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"app\", \"base\", \"mid\", \"other\"]\n"
                .to_string(),
        ),
        (
            "Cargo.lock",
            lock(&[
                ("app", &["mid"]),
                ("base", &[]),
                ("mid", &["base"]),
                ("other", &[]),
            ]),
        ),
        ("base/Cargo.toml", manifest("base", "")),
        (
            "base/src/lib.rs",
            "#![allow(unexpected_cfgs)]\n\
             /// ```\n/// assert_ne!(base::who(), \"two\");\n/// ```\n\
             pub fn who() -> &'static str {\n    if cfg!(xqua_local = \"one\") {\n        \"one\"\n    } else if cfg!(xqua_local = \"two\") {\n        \"two\"\n    } else {\n        \"clean\"\n    }\n}\n\
             #[test]\nfn says() {\n    assert!(!who().is_empty());\n}\n"
                .to_string(),
        ),
        (
            "mid/Cargo.toml",
            manifest("mid", "[dependencies]\nbase = { path = \"../base\" }\n"),
        ),
        (
            "mid/src/lib.rs",
            "/// ```\n/// assert_ne!(mid::who(), \"two\");\n/// ```\n\
             pub fn who() -> &'static str {\n    base::who()\n}\n"
                .to_string(),
        ),
        (
            "app/Cargo.toml",
            manifest("app", "[dependencies]\nmid = { path = \"../mid\" }\n"),
        ),
        (
            "app/src/main.rs",
            "fn main() {\n    println!(\"{}\", mid::who());\n}\n".to_string(),
        ),
        (
            "app/tests/it.rs",
            "#[test]\nfn runs() {\n    let out = std::process::Command::new(env!(\"CARGO_BIN_EXE_app\")).output().unwrap();\n    assert!(out.status.success());\n}\n"
                .to_string(),
        ),
        ("other/Cargo.toml", manifest("other", "")),
        (
            "other/src/lib.rs",
            "pub fn n() -> u32 {\n    1\n}\n#[test]\nfn one() {\n    assert_eq!(n(), 1);\n}\n"
                .to_string(),
        ),
    ];
    commit_workspace(ws, &files);
}

fn commit_workspace(ws: &Path, files: &[(&str, String)]) {
    for (name, text) in files {
        write(&ws.join(name), text);
    }
    // By its path, so that `rustup` need not be on `PATH`.
    let rustc = Command::new("rustup")
        .args(["which", "rustc", "--toolchain", TOOLCHAIN])
        .output()
        .expect("rustup which");
    let rustc = PathBuf::from(String::from_utf8_lossy(&rustc.stdout).trim());
    let toolchain = rustc.ancestors().nth(2).expect("toolchain").display();
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{toolchain}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    git(ws, &["init", "-q", "-b", "main"]);
    commit_all(ws, "init");
    // The sources of a gate and of tests have to be a second old.
    std::thread::sleep(std::time::Duration::from_millis(1100));
}

impl Fx {
    fn new(tag: &str) -> Self {
        let fx = Self::empty(tag);
        workspace(&fx.ws);
        fx
    }

    fn empty(tag: &str) -> Self {
        let dir = common::canonical(&xqua_test_support::scratch(tag));
        let (home, remote) = (dir.join("home"), dir.join("remote"));
        std::fs::create_dir_all(&remote).expect("remote");
        // Test results are portable with these settings, so a remote gets them.
        write(
            &home.join("config.toml"),
            &format!(
                "[daemon]\nenabled = false\n[gc]\ngrace_secs = 0\n\
                 [remote]\nurl = \"file://{}\"\nmode = \"read-write\"\n\
                 [test]\nsandbox = \"auto\"\nnetwork = false\nenv_isolation = \"strict\"\n",
                remote.display()
            ),
        );
        let ws = dir.join("ws");
        Self {
            dir,
            home,
            ws,
            remote,
        }
    }

    /// Add `text` to the settings of the home.
    fn configure(&self, text: &str) {
        let path = self.home.join("config.toml");
        let old = std::fs::read_to_string(&path).expect("config");
        write(&path, &format!("{old}{text}"));
    }

    /// `xqua` in `cwd`. A doctest looks its linker up in every folder of `PATH`, and its
    /// result is kept only if these all belong to the system. `PATH` is also in the keys.
    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = command(&self.home, cwd);
        cmd.args(args)
            .env("PATH", "/usr/bin:/bin")
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("CARGO_INCREMENTAL");
        // In CI nothing is compiled incrementally.
        for name in CI {
            cmd.env_remove(name);
        }
        cmd
    }

    /// `xqua` with units marked as local and barriers taken out. With a mark, also one of
    /// no crate, the run is incremental.
    fn hooked_command(&self, args: &[&str], local: &str, no_barrier: &str) -> Command {
        let mut args = args.to_vec();
        let on = !local.is_empty() && matches!(args[0], "build" | "test");
        if on {
            args.splice(1..1, ["--incremental", "auto"]);
        }
        let mut cmd = self.command(&self.ws, &args);
        if on {
            cmd.env("XQUA_TEST_BOOT_ID", BOOT);
        }
        cmd.env("XQUA_TEST_HOOKS", "1")
            .env("XQUA_TEST_LOCAL_UNITS", local)
            .env("XQUA_TEST_NO_BARRIER", no_barrier);
        cmd
    }

    fn hooked(&self, args: &[&str], local: &str, no_barrier: &str) -> Output {
        let mut cmd = self.hooked_command(args, local, no_barrier);
        cmd.output().expect("run xqua")
    }

    fn run(&self, args: &[&str], local: &str, no_barrier: &str) -> Value {
        let out = self.hooked(args, local, no_barrier);
        ok_json(&out, &format!("{args:?} {local} {no_barrier}"))["data"].clone()
    }

    /// Run the tests, with programs that are a second old: the result of a suite that
    /// starts a younger one is not kept.
    fn test(&self, local: &str, no_barrier: &str) -> Value {
        let args = ["test", "--workspace", "--json", "--no-run"];
        self.run(&args, local, no_barrier);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        self.run(&args[..3], local, no_barrier)
    }

    fn program(&self, ws: &Path) -> String {
        let out = Command::new(ws.join("target/debug/app"))
            .output()
            .expect("run app");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// True when a file of the shared store or of the remote holds `text`.
    fn left(&self, text: &str) -> (bool, bool) {
        let store = self.home.join("build/shared");
        (holds(&store, text), holds(&self.remote, text))
    }

    /// True when the store, and the remote, have an entry or test result of `unit`.
    fn has(&self, unit: &str) -> (bool, bool) {
        self.left(&format!("\"unit\":\"{unit}\""))
    }
}

fn holds(dir: &Path, text: &str) -> bool {
    std::fs::read_dir(dir).expect("dir").any(|entry| {
        let entry = entry.expect("entry");
        if entry.file_type().expect("type").is_dir() {
            return holds(&entry.path(), text);
        }
        let bytes = std::fs::read(entry.path()).expect("file");
        bytes
            .windows(text.len())
            .any(|part| part == text.as_bytes())
    })
}

fn unit(data: &Value, label: &str) -> Value {
    let units = data["receipt"]["units"].as_array().expect("units");
    let found = units.iter().find(|unit| unit["unit"] == label);
    found
        .unwrap_or_else(|| panic!("no {label} in {data}"))
        .clone()
}

fn origin(data: &Value, label: &str) -> String {
    unit(data, label)["origin"]
        .as_str()
        .expect("origin")
        .to_string()
}

fn suite(data: &Value, name: &str) -> Value {
    let suites = data["tests"]["suite_reports"].as_array().expect("suites");
    let found = suites.iter().find(|suite| suite["suite"] == name);
    found
        .unwrap_or_else(|| panic!("no {name} in {data}"))
        .clone()
}

/// In a build without the feature the hooks do nothing, and every unit is clean.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn test_every_unit_is_clean_without_the_feature() {
    let fx = Fx::new("incr-no-hooks");
    let data = fx.run(&["build", "--workspace", "--json"], "base=one", "both");
    for label in [BASE, MID, APP, OTHER] {
        assert_eq!(origin(&data, label), "clean", "{data}");
        assert_eq!(unit(&data, label)["shared"], "published", "{data}");
    }
    assert_eq!(fx.program(&fx.ws), "clean");
    let again = fx.run(&["build", "--workspace", "--json"], "base=one", "both");
    assert_eq!(again["executed"], 0, "{again}");
    assert_eq!(origin(&again, BASE), "clean", "{again}");
}

#[cfg(feature = "test-hooks")]
mod hooked {
    use common::ok;

    use super::*;

    /// The suites whose results a remote can get.
    const SUITES: [(&str, &str); 4] = [
        ("base::lib", "base 0.1.0 (lib test)"),
        ("base::doctest", "base 0.1.0 (doctest)"),
        ("mid::doctest", "mid 0.1.0 (doctest)"),
        ("app::test:it", "app 0.1.0 (test it)"),
    ];

    /// Build, test, and push everything, with `base` as `local` says.
    fn build_test_push(fx: &Fx, local: &str, no_barrier: &str) -> (Value, Value) {
        let built = fx.run(&["build", "--workspace", "--json"], local, no_barrier);
        let tested = fx.test(local, no_barrier);
        ok(
            &fx.hooked(&["remote", "push", "--all", "--json"], local, no_barrier),
            "push --all",
        );
        (built, tested)
    }

    /// The remote also takes the record of each successful process, which has its
    /// arguments.
    const APP_RECORD: &str = "\"--crate-name\",\"app\"";

    fn nothing_local_is_shared(tag: &str, no_barrier: &str, shared: &str) {
        let fx = Fx::new(tag);
        let (built, tested) = build_test_push(&fx, "base=one", no_barrier);
        assert_eq!(fx.program(&fx.ws), "one");
        for label in [BASE, MID, APP] {
            assert_eq!(origin(&built, label), "local", "{built}");
            let how = [
                &unit(&built, label)["placement"],
                &unit(&built, label)["shared"],
            ];
            assert!(how.iter().any(|how| *how == shared), "{label}: {built}");
            assert_eq!(fx.has(label), (false, false), "{label}");
        }
        for (name, label) in SUITES {
            assert_eq!(suite(&tested, name)["cache_status"], "cached", "{tested}");
            assert_eq!(fx.has(label), (false, false), "{label}");
        }
        assert_eq!(fx.left(APP_RECORD), (false, false));
        assert_eq!(fx.left("xqua_local"), (false, false));
        // What does not touch `base` is shared as always.
        assert_eq!(origin(&built, OTHER), "clean", "{built}");
        assert_eq!(fx.has(OTHER), (true, true));
        assert!(fx.has("other 0.1.0 (lib test)").1);
    }

    #[test]
    fn test_local_never_published_by_place() {
        nothing_local_is_shared("incr-place", "finish", "fallback:local_input");
    }

    #[test]
    fn test_local_never_published_by_finish() {
        nothing_local_is_shared("incr-finish", "place", "withheld:incremental");
    }

    /// Shows that the two tests above can fail, for each thing they look for.
    #[test]
    fn test_barrier_control() {
        let fx = Fx::new("incr-control");
        let (built, _) = build_test_push(&fx, "base=one", "both");
        for label in [BASE, MID, APP] {
            assert_eq!(unit(&built, label)["shared"], "published", "{built}");
            assert_eq!(fx.has(label), (true, true), "{label}");
        }

        // Test results and the records of processes have barriers of their own.
        let fx = Fx::new("incr-control-clean");
        build_test_push(&fx, "", "");
        for (_, label) in SUITES {
            assert!(fx.has(label).1, "{label}");
        }
        assert!(fx.left(APP_RECORD).1);
    }

    /// Build with a local `base`, then a gate of another checkout with the same
    /// sources. Returns what the program of the gate says.
    fn gate_after_local(tag: &str, no_barrier: &str) -> (String, Value) {
        let fx = Fx::new(tag);
        fx.configure("[build]\nincremental = \"auto\"\n");
        let built = fx.run(&["build", "--workspace", "--json"], "base=one", no_barrier);
        assert_eq!(origin(&built, APP), "local", "{built}");
        let origin_repo = fx.dir.join("origin");
        workspace(&origin_repo);
        let (tree, session) = session(&fx, &origin_repo);
        gate(&fx, &tree, &session, "base=two")
    }

    /// A worktree of `origin_repo` in a workspace whose one gate builds it.
    fn session(fx: &Fx, origin_repo: &Path) -> (PathBuf, String) {
        let xqua = |cwd: &Path, args: &[&str]| {
            let out = fx.command(cwd, args).output().expect("run xqua");
            ok(&out, &format!("{args:?}"));
            out
        };
        let name = origin_repo.file_name().expect("name").to_str();
        let path = origin_repo.to_str().expect("path");
        let added = xqua(&fx.dir, &["repo", "add", path, "--json"]);
        let repo = common::json_out(&added)["data"]["repo_id"]
            .as_str()
            .expect("repo id")
            .to_string();
        let space = fx.dir.join("space");
        let path = space.to_str().expect("path");
        xqua(&fx.dir, &["workspace", "init", path, "--name", "space"]);
        write(
            &space.join("xqua.toml"),
            &format!(
                "[workspace]\nschema = 1\nname = \"space\"\nmembers = [{{ repo = \"{repo}\", pin = \"main\" }}]\n\n\
                 [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n\n\
                 [[gates.checks]]\nname = \"build\"\nargv = [\"xqua\", \"build\", \"--workspace\"]\n"
            ),
        );
        let new = [
            "session",
            "new",
            "--workspace",
            "space",
            "--repo",
            name.expect("name"),
            "--slug",
            "s1",
            "--json",
        ];
        let created = common::json_out(&xqua(&space, &new));
        let session = created["data"]["id"].as_str().expect("session");
        let tree = created["data"]["repos"][0]["worktree"].as_str();
        let tree = PathBuf::from(tree.expect("worktree"));
        xqua(&tree, &["session", "open", session]);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        (tree, session.to_string())
    }

    /// Run the gate, and say what its program says. It sees the hooks, too, and makes
    /// nothing local all the same.
    fn gate(fx: &Fx, tree: &Path, session: &str, local: &str) -> (String, Value) {
        let gate = fx
            .command(tree, &["run", "--gate", "build", "--in", session])
            .arg("--json")
            .arg("--")
            .args(["xqua", "build", "--workspace"])
            .env("XQUA_TEST_HOOKS", "1")
            .env("XQUA_TEST_LOCAL_UNITS", local)
            .output()
            .expect("gate");
        ok(&gate, "gate");
        let receipts = std::fs::read_dir(fx.home.join("build/receipts")).expect("receipts");
        let receipt = receipts
            .map(|entry| std::fs::read(entry.expect("entry").path()).expect("receipt"))
            .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .find(|receipt| receipt["purpose"] == "gate" && receipt["engine"] == "native")
            .expect("gate receipt");
        (fx.program(tree), serde_json::json!({"receipt": receipt}))
    }

    #[test]
    fn test_gate_after_local_is_clean() {
        for (tag, no_barrier) in [("incr-gate-p", "place"), ("incr-gate-f", "finish")] {
            let (says, data) = gate_after_local(tag, no_barrier);
            assert_eq!(says, "clean", "{no_barrier}: {data}");
            let incremental = &data["receipt"]["incremental"];
            assert_eq!(incremental["on"], false, "{data}");
            assert_eq!(incremental["why"], "gate", "{data}");
            for label in [BASE, MID, APP] {
                assert_eq!(origin(&data, label), "clean", "{data}");
                assert_eq!(unit(&data, label)["shared"], "published", "{data}");
            }
        }
        // Control: without a barrier the gate takes the local bytes.
        assert_eq!(gate_after_local("incr-gate-both", "both").0, "one");
    }

    /// Two registry crates: the build script of `scripted` uses `tool`. Only the crates
    /// of a registry share their script runs.
    fn registry(fx: &Fx) -> xqua_test_support::registry::RegistryServer {
        use flate2::{Compression, write::GzEncoder};
        use sha2::{Digest, Sha256};
        use xqua_test_support::registry::{RegistryEntry, RegistryServer};

        let pack = |name: &str, files: &[(&str, String)]| {
            let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
            for (path, text) in files {
                let mut header = tar::Header::new_gnu();
                header
                    .set_path(format!("{name}-0.1.0/{path}"))
                    .expect("path");
                header.set_size(text.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append(&header, text.as_bytes()).expect("append");
            }
            tar.into_inner().expect("tar").finish().expect("gzip")
        };
        let who = "#![allow(unexpected_cfgs)]\npub fn who() -> &'static str {\n    if cfg!(xqua_local = \"one\") { \"one\" } else { \"clean\" }\n}\n";
        let tool = pack(
            "tool",
            &[
                ("Cargo.toml", manifest("tool", "")),
                ("src/lib.rs", who.to_string()),
            ],
        );
        let scripted = pack(
            "scripted",
            &[
                (
                    "Cargo.toml",
                    manifest("scripted", "[build-dependencies]\ntool = \"0.1.0\"\n"),
                ),
                (
                    "build.rs",
                    "fn main() {\n    println!(\"cargo::rerun-if-changed=build.rs\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    std::fs::write(std::path::Path::new(&out).join(\"who\"), tool::who()).unwrap();\n}\n"
                        .to_string(),
                ),
                (
                    "src/lib.rs",
                    "pub const WHO: &str = include_str!(concat!(env!(\"OUT_DIR\"), \"/who\"));\n"
                        .to_string(),
                ),
            ],
        );
        let sum = |bytes: &[u8]| {
            let digest = Sha256::digest(bytes);
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let index = |name: &str, bytes: &[u8], deps: &str| {
            RegistryEntry::new(
                format!("/{}", xqua_fetch::index::index_path(name)),
                format!(
                    "{{\"name\":\"{name}\",\"vers\":\"0.1.0\",\"deps\":[{deps}],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                    sum(bytes)
                ),
            )
        };
        let on_tool = "{\"name\":\"tool\",\"req\":\"^0.1.0\",\"features\":[],\"optional\":false,\"default_features\":true,\"target\":null,\"kind\":\"build\"}";
        let server = RegistryServer::start(vec![
            index("tool", &tool, ""),
            index("scripted", &scripted, on_tool),
            RegistryEntry::new("/crates/tool/0.1.0/download", tool.clone()),
            RegistryEntry::new("/crates/scripted/0.1.0/download", scripted.clone()),
        ])
        .expect("registry");
        server.set_entry(RegistryEntry::new(
            "/config.json",
            format!("{{\"dl\":\"http://127.0.0.1:{}/crates\"}}", server.port()),
        ));
        let locked = |name: &str, bytes: &[u8], deps: &str| {
            format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n{deps}",
                sum(bytes)
            )
        };
        commit_workspace(
            &fx.ws,
            &[
                (
                    "Cargo.toml",
                    manifest("app", "[dependencies]\nscripted = \"0.1.0\"\n"),
                ),
                (
                    "Cargo.lock",
                    lock(&[("app", &["scripted"])])
                        + &locked("scripted", &scripted, "dependencies = [\n \"tool\",\n]\n")
                        + &locked("tool", &tool, ""),
                ),
                (
                    "src/main.rs",
                    "fn main() {\n    println!(\"{}\", scripted::WHO);\n}\n".to_string(),
                ),
            ],
        );
        ok(
            &fx.hooked(&["fetch", "--registry", &server.url()], "", ""),
            "fetch",
        );
        server
    }

    /// The run of a build script has an edge to its program that `closure` leaves out.
    /// Everything above the run is local with it. In the control the same run is shared.
    #[test]
    fn test_local_through_script_run() {
        let labels = [
            "tool 0.1.0 (lib)",
            "scripted 0.1.0 (build-script)",
            "scripted 0.1.0 (build-script run)",
            "scripted 0.1.0 (lib)",
            APP,
        ];
        for no_barrier in ["place", "finish", "both"] {
            let fx = Fx::empty(&format!("incr-script-{no_barrier}"));
            let _registry = registry(&fx);
            let built = fx.run(&["build", "--json"], "tool=one", no_barrier);
            assert_eq!(fx.program(&fx.ws), "one");
            for label in labels {
                assert_eq!(origin(&built, label), "local", "{label}: {built}");
                let shared = no_barrier == "both";
                assert_eq!(fx.has(label), (shared, shared), "{no_barrier} {label}");
            }
        }
    }

    /// A gate takes the units of the registry from their slots in its own checkout, but
    /// not those that a dev run made there with local results.
    #[test]
    fn test_gate_skips_local_slots_of_the_registry() {
        let fx = Fx::empty("incr-gate-registry");
        fx.configure("[build]\nincremental = \"auto\"\n");
        let _registry = registry(&fx);
        let (tree, session) = session(&fx, &fx.ws);
        let build = |local: &str| {
            let mut cmd = fx.hooked_command(&["build", "--json"], local, "");
            ok_json(&cmd.current_dir(&tree).output().expect("run xqua"), local)["data"].clone()
        };
        let built = build("tool=one");
        assert_eq!(origin(&built, "tool 0.1.0 (lib)"), "local", "{built}");
        assert_eq!(fx.program(&tree), "one");
        let (says, data) = gate(&fx, &tree, &session, "tool=one");
        assert_eq!(says, "clean", "{data}");
        assert_eq!(origin(&data, "tool 0.1.0 (lib)"), "clean", "{data}");
    }

    /// A suite can start the program by its path, and nothing in the graph says so.
    #[test]
    fn test_local_through_a_path() {
        let by_path = |tag: &str| {
            let fx = Fx::new(tag);
            write(
                &fx.ws.join("other/tests/path.rs"),
                "#[test]\nfn runs() {\n    let app = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../target/debug/app\");\n    assert!(std::process::Command::new(app).output().unwrap().status.success());\n}\n",
            );
            fx
        };
        let label = "other 0.1.0 (test path)";
        for (tag, local) in [("incr-path", "base=one"), ("incr-path-clean", "")] {
            let fx = by_path(tag);
            fx.run(&["build", "--workspace", "--json"], local, "");
            let tested = fx.test(local, "");
            assert_eq!(origin(&tested, label), "clean", "{tested}");
            let status = &suite(&tested, "other::test:path")["cache_status"];
            assert_eq!(*status, "cached", "{tested}");
            ok(
                &fx.hooked(&["remote", "push", "--all", "--json"], "", ""),
                "push --all",
            );
            assert_eq!(fx.has(label).1, local.is_empty(), "{local}");
            // A suite that touches nothing local is shared in both.
            assert!(fx.has("other 0.1.0 (lib test)").1);
            // The record serves this checkout again.
            let again = fx.run(&["test", "--workspace", "--json"], local, "");
            assert_eq!(again["tests"]["suites_executed"], 0, "{again}");
        }
    }

    /// The library is clean, and only a dev-dependency of its doctest is not.
    #[test]
    fn test_local_through_dev_dependency() {
        // The edges and the reads say it, each enough by itself. This is about the edges.
        for local in ["base=one", ""] {
            let fx = Fx::new(&format!("incr-dev-{}", local.len()));
            write(
                &fx.ws.join("other/Cargo.toml"),
                &manifest(
                    "other",
                    "[dev-dependencies]\nbase = { path = \"../base\" }\n",
                ),
            );
            write(
                &fx.ws.join("other/src/lib.rs"),
                "/// ```\n/// assert_eq!(other::n(), base::who().len().min(1) as u32);\n/// ```\npub fn n() -> u32 {\n    1\n}\n",
            );
            let packages: [(&str, &[&str]); 4] = [
                ("app", &["mid"]),
                ("base", &[]),
                ("mid", &["base"]),
                ("other", &["base"]),
            ];
            write(&fx.ws.join("Cargo.lock"), &lock(&packages));
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let tested = fx.test(local, "reads");
            assert_eq!(origin(&tested, OTHER), "clean", "{tested}");
            let doctest = suite(&tested, "other::doctest");
            assert_eq!(doctest["cache_status"], "cached", "{tested}");
            let shared = fx.has("other 0.1.0 (doctest)").1;
            assert_eq!(shared, local.is_empty(), "{local}");
        }
    }

    /// An integration test is linked with the library of its package, but it starts the
    /// programs, and only the program is local here.
    #[test]
    fn test_local_through_test_program() {
        let fx = Fx::new("incr-program");
        let tested = fx.test("app", "");
        assert_eq!(origin(&tested, "app 0.1.0 (test it)"), "local", "{tested}");
        assert_eq!(origin(&tested, BASE), "clean", "{tested}");
        assert_eq!(origin(&tested, MID), "clean", "{tested}");
        let suite = suite(&tested, "app::test:it");
        assert_eq!(suite["cache_status"], "cached", "{tested}");
        assert_eq!(fx.has("app 0.1.0 (test it)"), (false, false));
        assert!(fx.has("mid 0.1.0 (doctest)").1);
    }

    #[test]
    fn test_local_through_macro() {
        let fx = Fx::empty("incr-macro");
        let user = "mac::who!();\nfn main() {\n    println!(\"{}\", WHO);\n}\n";
        commit_workspace(
            &fx.ws,
            &[
                (
                    "Cargo.toml",
                    manifest(
                        "app",
                        "[dependencies]\nmac = { path = \"mac\" }\n[workspace]\n",
                    ),
                ),
                ("Cargo.lock", lock(&[("app", &["mac"]), ("mac", &[])])),
                ("src/main.rs", user.to_string()),
                (
                    "mac/Cargo.toml",
                    manifest("mac", "[lib]\nproc-macro = true\n"),
                ),
                (
                    "mac/src/lib.rs",
                    "#![allow(unexpected_cfgs)]\n#[proc_macro]\npub fn who(_: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    let who = if cfg!(xqua_local = \"one\") { \"one\" } else { \"clean\" };\n    format!(\"const WHO: &str = {who:?};\").parse().unwrap()\n}\n"
                        .to_string(),
                ),
            ],
        );
        let built = fx.run(&["build", "--json"], "mac=one", "");
        assert_eq!(fx.program(&fx.ws), "one");
        for label in ["mac 0.1.0 (lib)", APP] {
            assert_eq!(origin(&built, label), "local", "{built}");
            assert_eq!(fx.has(label), (false, false), "{label}");
        }
    }

    /// The stored result of a suite or doctest that ran local code is `local`.
    #[test]
    fn test_local_suite_scope() {
        let fx = Fx::new("incr-scope");
        let push = |data: &Value, name: &str| {
            let suite = suite(data, name);
            let key = suite["test_key"].as_str().expect("key").to_string();
            fx.hooked(&["remote", "push", "--key", &key, "--json"], "", "")
        };
        let clean = fx.test("", "");
        let local = fx.test("base=one", "");
        for (name, _) in SUITES {
            ok(&push(&clean, name), name);
            let refused = push(&local, name);
            let refused = common::json_out(&refused);
            assert_eq!(
                refused["error"]["code"], "remote.push_non_portable",
                "{name}: {refused}"
            );
        }
        // It serves this checkout again.
        let again = fx.run(&["test", "--workspace", "--json"], "base=one", "");
        assert_eq!(again["tests"]["suites_executed"], 0, "{again}");
    }

    /// The key of `base` stays the same while its bytes change. A doctest that ran with
    /// the first bytes says nothing about the second.
    #[test]
    fn test_doctest_key_has_output_bytes() {
        let fx = Fx::new("incr-doctest");
        let args = ["test", "--workspace", "--doc", "--json"];
        let first = fx.run(&args, "base=one", "");
        assert_eq!(suite(&first, "base::doctest")["status"], "executed");
        let warm = fx.run(&args, "base=one", "");
        assert_eq!(warm["tests"]["suites_executed"], 0, "{warm}");
        assert_eq!(unit(&warm, BASE)["fresh"], true, "{warm}");
        assert_eq!(
            unit(&warm, BASE)["key"],
            unit(&first, BASE)["key"],
            "fresh and compiled results have one key"
        );

        assert!(remove_library(&fx.home.join("build/engine"), "libbase-"));
        let out = fx.hooked(&args, "base=two", "");
        assert_eq!(out.status.code(), Some(101), "the doctest did not run");
        // The output of a failing test leaves the keys out.
        let path = common::first_json(&out)["data"]["receipt_path"].clone();
        let receipt = std::fs::read(path.as_str().expect("receipt path")).expect("receipt");
        let receipt: Value = serde_json::from_slice(&receipt).expect("receipt JSON");
        let second = serde_json::json!({ "receipt": receipt });
        assert_eq!(
            unit(&first, BASE)["pre"],
            unit(&second, BASE)["pre"],
            "the inputs did not change"
        );
        assert_ne!(unit(&first, BASE)["key"], unit(&second, BASE)["key"]);
    }

    fn remove_library(dir: &Path, prefix: &str) -> bool {
        let mut found = false;
        for entry in std::fs::read_dir(dir).expect("dir") {
            let path = entry.expect("entry").path();
            let name = path.file_name().expect("name").to_string_lossy();
            if path.is_dir() {
                found |= remove_library(&path, prefix);
            } else if name.starts_with(prefix) && name.ends_with(".rlib") {
                std::fs::remove_file(&path).expect("remove");
                found = true;
            }
        }
        found
    }

    /// A run that may not use local results compiles again what a slot has from one.
    #[test]
    fn test_local_slot_skipped_when_off() {
        let fx = Fx::new("incr-slot");
        let args = [
            "test",
            "--workspace",
            "--no-run",
            "--why-rerun",
            "--read-patch",
            "off",
            "--json",
        ];
        let labels = [BASE, MID, APP, "base 0.1.0 (lib test)"];
        fx.run(&args, "base=one", "");
        let warm = fx.run(&args, "base=one", "");
        assert_eq!(warm["executed"], 0, "{warm}");
        for label in labels {
            assert_eq!(origin(&warm, label), "local", "{warm}");
        }
        // The slot says so, also when nothing else does.
        let marked = fx.run(&args, "nothing", "");
        let label = "base 0.1.0 (lib test)";
        assert_eq!(unit(&marked, label)["fresh"], true, "{marked}");
        assert_eq!(origin(&marked, label), "local", "{marked}");

        let fx = Fx::new("incr-slot-off");
        fx.run(&args, "base=one", "");
        let off = fx.run(&args, "", "");
        for label in labels {
            let unit = unit(&off, label);
            assert_eq!(unit["origin"], "clean", "{off}");
            assert_eq!(unit["fresh"], false, "{off}");
            assert_eq!(unit["rerun_reason"]["code"], "local_off", "{off}");
        }
        assert_eq!(origin(&off, OTHER), "clean", "{off}");
        assert_eq!(unit(&off, OTHER)["fresh"], true, "{off}");
        let warm = fx.run(&args, "", "");
        assert_eq!(warm["executed"], 0, "{warm}");
        fx.run(&["build", "--workspace", "--json"], "", "");
        assert_eq!(fx.program(&fx.ws), "clean");
    }
}
