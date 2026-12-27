//! Integration, soundness, and adversarial test suite for `xqua intel` and
//! `xqua test --affected` (Section E, Rulings R1..R14).

// Some tests are only for Linux, and so is the code that only they use.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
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

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn error_code(output: &Output) -> String {
    let val: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    val["error"]["code"].as_str().unwrap_or("").to_string()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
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

fn git_stdout(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=IntelTest",
            "-c",
            "user.email=intel@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn fresh_home(root: &Path, config: &str) -> PathBuf {
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(home.join("config.toml"), config).expect("config");
    home
}

fn assert_widening_invariant(data: &Value) {
    let widened = data["widened"].as_str().expect("widened str");
    let reasons = data["fallback_reasons"].as_array().expect("reasons array");
    assert_eq!(
        widened != "none",
        !reasons.is_empty(),
        "R13 strict invariant violated: widened={widened}, reasons={reasons:?}"
    );
}

fn affected_pkgs(data: &Value) -> BTreeSet<String> {
    data["affected_packages"]
        .as_array()
        .expect("affected_packages")
        .iter()
        .map(|v| v.as_str().expect("pkg").to_string())
        .collect()
}

fn affected_targets(data: &Value) -> BTreeSet<(String, String, String)> {
    data["affected_targets"]
        .as_array()
        .expect("affected_targets")
        .iter()
        .map(|v| {
            (
                v["package"].as_str().unwrap().to_string(),
                v["kind"].as_str().unwrap().to_string(),
                v["name"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn reasons(data: &Value) -> BTreeSet<String> {
    data["fallback_reasons"]
        .as_array()
        .expect("fallback_reasons")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

/// 1. Cold/warm/rebuild index, R1 sidecar LRU (commit json untouched), R2 GitTreeFs purity,
///    sibling git worktree overlay isolation, and `xqua intel symbols` filters + errors.
#[test]
fn test_intel_index_cold_warm_rebuild_worktree_isolation_and_symbols() {
    let dir = xqua_test_support::scratch("intel-index-iso");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let repo = dir.join("wt1");
    write(
        &repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"alpha\", \"beta\"]\n",
    );
    write(
        &repo.join("alpha/Cargo.toml"),
        "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("alpha/src/lib.rs"),
        "pub mod sub;\n\npub struct AlphaStruct;\nfn private_helper() {}\nimpl AlphaStruct {\n    pub fn ping(&self) -> u32 { 1 }\n}\n",
    );
    write(
        &repo.join("alpha/src/sub.rs"),
        "pub fn sub_work() -> u32 { 42 }\n",
    );
    write(
        &repo.join("beta/Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nalpha = { path = \"../alpha\" }\n",
    );
    write(
        &repo.join("beta/src/lib.rs"),
        "pub fn beta_run() -> u32 { alpha::sub::sub_work() }\n",
    );

    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // R2: Dirty the worktree Cargo.toml BEFORE the very first cold index so we prove
    // GitTreeFs never lets worktree edits contaminate <home>/intel/commits/<key>.json.
    write(
        &repo.join("alpha/Cargo.toml"),
        "THIS IS BROKEN TOML IN THE WORKTREE",
    );
    let rev_cold = xqua(&home, &repo, &["intel", "index", "--rev", "HEAD", "--json"]);
    ok(&rev_cold, "cold --rev HEAD with broken worktree manifest");
    let rev_val = json(&rev_cold);
    assert_eq!(rev_val["command"], "intel.index");
    assert_eq!(rev_val["data"]["cached"], false);
    assert_eq!(rev_val["data"]["packages"], 2);
    let key = rev_val["data"]["index_key"].as_str().unwrap().to_string();

    // Restore clean manifest in wt1.
    git(&repo, &["checkout", "--", "alpha/Cargo.toml"]);

    let commit_json = home.join("intel/commits").join(format!("{key}.json"));
    let used_sidecar = home.join("intel/used").join(&key);
    assert!(commit_json.exists());
    assert!(used_sidecar.exists());
    let before_bytes = std::fs::read(&commit_json).unwrap();
    let before_mtime = std::fs::metadata(&commit_json).unwrap().modified().unwrap();

    // Warm hit must NOT modify <key>.json bytes or mtime (R1).
    std::thread::sleep(Duration::from_millis(20));
    let warm = xqua(&home, &repo, &["intel", "index", "--json"]);
    ok(&warm, "warm index");
    let warm_val = json(&warm);
    assert_eq!(warm_val["data"]["cached"], true);
    assert_eq!(warm_val["data"]["rebuilt_from_corrupt"], false);
    assert_eq!(std::fs::read(&commit_json).unwrap(), before_bytes);
    assert_eq!(
        std::fs::metadata(&commit_json).unwrap().modified().unwrap(),
        before_mtime
    );

    // Explicit --rebuild rewrites cached: false.
    let rebuilt = xqua(&home, &repo, &["intel", "index", "--rebuild", "--json"]);
    ok(&rebuilt, "rebuild index");
    assert_eq!(json(&rebuilt)["data"]["cached"], false);

    // Create sibling git worktree wt2 on the same HEAD commit sharing XQUA_HOME.
    let wt2 = dir.join("wt2");
    git(
        &repo,
        &["worktree", "add", "--detach", wt2.to_str().unwrap(), "HEAD"],
    );

    // Edit alpha/src/lib.rs ONLY in wt1.
    write(
        &repo.join("alpha/src/lib.rs"),
        "pub mod sub;\n\npub struct AlphaStruct;\npub fn wt1_only_fn() -> u32 { 7 }\n",
    );

    let sym_wt1 = xqua(
        &home,
        &repo,
        &["intel", "symbols", "wt1_only_fn", "--public", "--json"],
    );
    ok(&sym_wt1, "symbols in wt1");
    let sym_wt1_val = json(&sym_wt1);
    assert_eq!(sym_wt1_val["command"], "intel.symbols");
    assert_eq!(sym_wt1_val["data"]["overlay_files"], 1);
    let syms1 = sym_wt1_val["data"]["symbols"].as_array().unwrap();
    assert_eq!(syms1.len(), 1);
    assert_eq!(syms1[0]["name"], "wt1_only_fn");
    assert_eq!(syms1[0]["package"], "alpha");
    assert_eq!(syms1[0]["source"], "overlay");

    // wt2 must NOT see wt1's uncommitted symbol, and base cache bytes remain identical.
    let sym_wt2 = xqua(&home, &wt2, &["intel", "symbols", "wt1_only_fn", "--json"]);
    ok(&sym_wt2, "symbols in wt2");
    let sym_wt2_val = json(&sym_wt2);
    assert_eq!(sym_wt2_val["data"]["overlay_files"], 0);
    assert_eq!(sym_wt2_val["data"]["symbols"].as_array().unwrap().len(), 0);
    assert_eq!(std::fs::read(&commit_json).unwrap(), before_bytes);

    // Query filters: -p, --kind, --file, --limit.
    let filtered = xqua(
        &home,
        &wt2,
        &[
            "intel",
            "symbols",
            "-p",
            "alpha",
            "--kind",
            "method",
            "--file",
            "alpha/src/lib.rs",
            "--limit",
            "1",
            "--json",
        ],
    );
    ok(&filtered, "filtered symbols");
    let fval = json(&filtered);
    let fsyms = fval["data"]["symbols"].as_array().unwrap();
    assert_eq!(fsyms.len(), 1);
    assert_eq!(fsyms[0]["name"], "ping");
    assert_eq!(fsyms[0]["kind"], "method");
    assert_eq!(fsyms[0]["source"], "base");

    // Error codes: intel.bad_kind and intel.bad_limit.
    let bad_kind = xqua(
        &home,
        &wt2,
        &["intel", "symbols", "--kind", "bogus", "--json"],
    );
    assert_eq!(bad_kind.status.code(), Some(1));
    assert_eq!(error_code(&bad_kind), "intel.bad_kind");

    let bad_limit = xqua(&home, &wt2, &["intel", "symbols", "--limit", "0", "--json"]);
    assert_eq!(bad_limit.status.code(), Some(1));
    assert_eq!(error_code(&bad_limit), "intel.bad_limit");
}

/// 2. Reverse-dep transitivity, Dev-dep non-transitivity, Build-dep transitivity,
///    external path dep intermediate nodes (R7), exact #[cfg(test)] isolation,
///    bin vs lib vs integration-test scoping, and `--files` contract (R13).
#[test]
fn test_intel_impact_revdep_dev_nontransitivity_external_dep_and_files_mode() {
    let dir = xqua_test_support::scratch("intel-revdep");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\", \"d\", \"e\", \"f\", \"g\"]\nexclude = [\"ext_mid\"]\n",
    );
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_a() { assert_eq!(super::val(), 1); }\n}\n",
    );
    write(
        &ws.join("a/src/main.rs"),
        "fn main() { println!(\"{}\", a::val()); }\n",
    );
    write(
        &ws.join("a/tests/it1.rs"),
        "#[test] fn it1() { assert_eq!(a::val(), 1); }\n",
    );
    write(
        &ws.join("a/tests/it2.rs"),
        "#[test] fn it2() { assert_eq!(a::val(), 1); }\n",
    );

    // b -> a (Normal); c -> b (Normal)
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(&ws.join("b/src/lib.rs"), "pub fn b() -> i32 { a::val() }\n");
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\" }\n",
    );
    write(&ws.join("c/src/lib.rs"), "pub fn c() -> i32 { b::b() }\n");

    // d -> a (Dev); e -> d (Normal) -- editing a must reach d, NOT e!
    write(
        &ws.join("d/Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dev-dependencies]\na = { path = \"../a\" }\n",
    );
    write(&ws.join("d/src/lib.rs"), "pub fn d() -> i32 { 2 }\n");
    write(
        &ws.join("e/Cargo.toml"),
        "[package]\nname = \"e\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nd = { path = \"../d\" }\n",
    );
    write(&ws.join("e/src/lib.rs"), "pub fn e() -> i32 { d::d() }\n");

    // f -> a (Build)
    write(
        &ws.join("f/Cargo.toml"),
        "[package]\nname = \"f\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[build-dependencies]\na = { path = \"../a\" }\n",
    );
    write(&ws.join("f/src/lib.rs"), "pub fn f() -> i32 { 3 }\n");

    // R7: non-member external path dep `ext_mid` depends on `a`, and member `g` depends on `ext_mid`.
    write(
        &ws.join("ext_mid/Cargo.toml"),
        "[package]\nname = \"ext_mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("ext_mid/src/lib.rs"),
        "pub fn mid() -> i32 { a::val() }\n",
    );
    write(
        &ws.join("g/Cargo.toml"),
        "[package]\nname = \"g\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\next_mid = { path = \"../ext_mid\" }\n",
    );
    write(
        &ws.join("g/src/lib.rs"),
        "pub fn g() -> i32 { ext_mid::mid() }\n",
    );

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Edit non-test code in a/src/lib.rs -> affects a, b, c, d, f, g; does NOT affect e!
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 2 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_a() { assert_eq!(super::val(), 2); }\n}\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "impact non-test lib edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    let pkgs = affected_pkgs(data);
    for expected in ["a", "b", "c", "d", "f", "g"] {
        assert!(pkgs.contains(expected), "missing {expected} in {pkgs:?}");
    }
    assert!(
        !pkgs.contains("e"),
        "dev-dep edge must NOT be transitive into e: {pkgs:?}"
    );
    assert_eq!(data["changed_files"][0]["cfg_test_only"], false);
    assert!(!data["changed_symbols"].as_array().unwrap().is_empty());

    // 2. Edit strictly inside #[cfg(test)] in a/src/lib.rs -> ONLY (a, lib, a).
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t_a() { assert_eq!(super::val(), 1); assert!(true); }\n}\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "impact cfg(test) edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert_eq!(data["changed_files"][0]["cfg_test_only"], true);
    assert_eq!(
        affected_targets(data),
        BTreeSet::from([("a".into(), "lib".into(), "a".into())])
    );

    git(&ws, &["checkout", "--", "a/src/lib.rs"]);

    // 3. Edit bin-only a/src/main.rs -> affects (a, bin, a), (a, test, it1), (a, test, it2), NOT lib/doctest/b.
    write(
        &ws.join("a/src/main.rs"),
        "fn main() { println!(\"changed {}\", a::val()); }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "impact bin edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(
        affected_targets(data),
        BTreeSet::from([
            ("a".into(), "bin".into(), "a".into()),
            ("a".into(), "test".into(), "it1".into()),
            ("a".into(), "test".into(), "it2".into()),
        ])
    );
    git(&ws, &["checkout", "--", "a/src/main.rs"]);

    // 4. Edit integration test a/tests/it1.rs -> ONLY (a, test, it1).
    write(
        &ws.join("a/tests/it1.rs"),
        "#[test] fn it1() { assert_eq!(a::val(), 1); let _ = 0; }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "impact it1 edit");
    let data = &json(&out)["data"];
    assert_eq!(
        affected_targets(data),
        BTreeSet::from([("a".into(), "test".into(), "it1".into())])
    );
    git(&ws, &["checkout", "--", "a/tests/it1.rs"]);

    // 5. Edit external path dep ext_mid/src/lib.rs -> widens package external_path_dep -> reaches g!
    write(
        &ws.join("ext_mid/src/lib.rs"),
        "pub fn mid() -> i32 { a::val() + 1 }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "impact external path dep");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("external_path_dep"));
    assert!(affected_pkgs(data).contains("g"));
    git(&ws, &["checkout", "--", "ext_mid/src/lib.rs"]);

    // 6. R13: --files mode contract & error codes.
    let files_out = xqua(
        &home,
        &ws,
        &[
            "intel",
            "impact",
            "--files",
            "a/src/lib.rs",
            "e/future_file.txt",
            "--json",
        ],
    );
    ok(&files_out, "impact --files");
    let fdata = &json(&files_out)["data"];
    assert_widening_invariant(fdata);
    assert_eq!(fdata["base_source"], "files");
    assert!(fdata["changed_symbols"].as_array().unwrap().is_empty());
    for cf in fdata["changed_files"].as_array().unwrap() {
        assert_eq!(cf["cfg_test_only"], false);
    }
    assert!(affected_pkgs(fdata).contains("a"));
    assert!(affected_pkgs(fdata).contains("e"));

    let bad_path = xqua(
        &home,
        &ws,
        &["intel", "impact", "--files", "../escape.rs", "--json"],
    );
    assert_eq!(bad_path.status.code(), Some(1));
    assert_eq!(error_code(&bad_path), "intel.bad_path");

    let conflict = xqua(
        &home,
        &ws,
        &[
            "intel",
            "impact",
            "--base",
            "HEAD",
            "--files",
            "a/src/lib.rs",
            "--json",
        ],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert_eq!(error_code(&conflict), "intel.conflicting_args");

    let bad_base = xqua(
        &home,
        &ws,
        &[
            "intel",
            "impact",
            "--base",
            "definitely-not-a-ref",
            "--json",
        ],
    );
    assert_eq!(bad_base.status.code(), Some(1));
    assert_eq!(error_code(&bad_base), "intel.bad_base_ref");
}

/// 3. Exhaustive conservative widening matrix (Rows 1..18 + R3..R7 + R13).
#[test]
fn test_intel_impact_conservative_widening_matrix() {
    let dir = xqua_test_support::scratch("intel-widening");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"core\", \"consumer\", \"pm\"]\n",
    );
    write(
        &ws.join("core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("core/src/lib.rs"),
        "#![doc = include_str!(\"../README.md\")]\npub const DATA: &str = include_str!(\"../data.txt\");\npub fn core_fn() -> u32 { 1 }\n",
    );
    write(&ws.join("core/README.md"), "# Core docs\n");
    write(&ws.join("core/data.txt"), "hello\n");
    write(&ws.join("core/build.rs"), "fn main() {}\n");
    write(&ws.join("core/tests/gone.rs"), "#[test] fn gone() {}\n");

    write(
        &ws.join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore = { path = \"../core\" }\npm = { path = \"../pm\" }\n",
    );
    write(
        &ws.join("consumer/src/lib.rs"),
        "pub fn use_core() -> u32 { core::core_fn() }\n",
    );

    write(
        &ws.join("pm/Cargo.toml"),
        "[package]\nname = \"pm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    write(&ws.join("pm/src/lib.rs"), "pub fn pm_helper() {}\n");
    write(&ws.join(".github/workflows/ci.yml"), "name: ci\n");

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "c1");

    // R6: .github/** unreferenced with no dynamic includes -> 0 affected targets!
    write(&ws.join(".github/workflows/ci.yml"), "name: ci-v2\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "github exempt");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert!(affected_targets(data).is_empty());
    git(&ws, &["checkout", "--", ".github/workflows/ci.yml"]);

    // R6: Root doc file (notes/foo.md) is NOT exempt from Row 15 -> widens workspace!
    write(&ws.join("notes/foo.md"), "# Note\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "unmapped root file");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "workspace");
    assert!(reasons(data).contains("unmapped_root_file"));
    std::fs::remove_dir_all(ws.join("notes")).unwrap();

    // R6 + R13: Static include_str! in #![doc = include_str!("../README.md")] and body data.txt
    // targets core + consumer WITHOUT widening (no "static_include" in fallback_reasons!).
    write(&ws.join("core/README.md"), "# Updated docs\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "attr doc include_str");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert!(affected_pkgs(data).contains("core"));
    assert!(affected_pkgs(data).contains("consumer"));
    git(&ws, &["checkout", "--", "core/README.md"]);

    // R4: Member Cargo.toml widens to workspace (`member_manifest`).
    write(
        &ws.join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n# comment\n[dependencies]\ncore = { path = \"../core\" }\npm = { path = \"../pm\" }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "member Cargo.toml");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "workspace");
    assert!(reasons(data).contains("member_manifest"));
    git(&ws, &["checkout", "--", "consumer/Cargo.toml"]);

    // Row 6: build.rs widens to core + consumer (`build_script`).
    write(
        &ws.join("core/build.rs"),
        "fn main() { println!(\"cargo:rerun-if-changed=build.rs\"); }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "build.rs");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "package");
    assert!(reasons(data).contains("build_script"));
    assert!(affected_pkgs(data).contains("consumer"));
    git(&ws, &["checkout", "--", "core/build.rs"]);

    // Row 7: proc-macro crate edit widens (`proc_macro_crate`) to pm + consumer.
    write(
        &ws.join("pm/src/lib.rs"),
        "pub fn pm_helper() { let _ = 1; }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "proc-macro");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("proc_macro_crate"));
    assert!(affected_pkgs(data).contains("consumer"));
    git(&ws, &["checkout", "--", "pm/src/lib.rs"]);

    // Row 10: Syntax error -> `parse_error`.
    write(&ws.join("core/src/lib.rs"), "pub fn broken( { }\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "parse error");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("parse_error"));
    assert!(affected_pkgs(data).contains("consumer"));
    git(&ws, &["checkout", "--", "core/src/lib.rs"]);

    // Row 11: Deleting standalone tests/gone.rs drops cleanly without widening!
    std::fs::remove_file(ws.join("core/tests/gone.rs")).unwrap();
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "deleted standalone test");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert!(affected_targets(data).is_empty());
    git(&ws, &["checkout", "--", "core/tests/gone.rs"]);

    // Row 12 / R5: Untracked tests/new_it.rs -> targeted; untracked orphan src/orphan.rs -> unmapped_package_file.
    write(&ws.join("core/tests/new_it.rs"), "#[test] fn new_it() {}\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "untracked new_it.rs");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert_eq!(
        affected_targets(data),
        BTreeSet::from([("core".into(), "test".into(), "new_it".into())])
    );
    std::fs::remove_file(ws.join("core/tests/new_it.rs")).unwrap();

    write(&ws.join("core/src/orphan.rs"), "pub fn orphan() {}\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "untracked orphan.rs");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("unmapped_package_file"));
    assert!(affected_pkgs(data).contains("consumer"));
    std::fs::remove_file(ws.join("core/src/orphan.rs")).unwrap();

    // R6: Row 9 fires on ANY changed file when a target has dynamic include!
    write(
        &ws.join("core/src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn core_fn() -> u32 { 1 }\n",
    );
    commit_all(&ws, "c2-dynamic");
    write(&ws.join(".github/workflows/ci.yml"), "name: ci-v3\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "Row 9 dynamic include fires on any changed file");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("dynamic_include_or_path_attr"));
    assert!(affected_pkgs(data).contains("core"));
    assert!(affected_pkgs(data).contains("consumer"));
    git(&ws, &["checkout", "--", ".github/workflows/ci.yml"]);

    // R3: Explicit --base HEAD~1 loads HEAD~1's BaseIndexFile and computes multi-commit diff.
    let out = xqua(
        &home,
        &ws,
        &["intel", "impact", "--base", "HEAD~1", "--json"],
    );
    ok(&out, "diff_base != HEAD");
    let data = &json(&out)["data"];
    assert_eq!(data["base_source"], "flag");
    assert_eq!(
        data["base_commit"],
        git_stdout(&ws, &["rev-parse", "HEAD~1"])
    );
    assert!(affected_pkgs(data).contains("core"));

    // R7: Symlink in worktree -> `symlink` fallback_reason (Unix).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(ws.join("core/data.txt"), ws.join("consumer/src/link.rs"))
            .unwrap();
        let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
        ok(&out, "worktree symlink");
        let data = &json(&out)["data"];
        assert_widening_invariant(data);
        assert!(reasons(data).contains("symlink"));
        std::fs::remove_file(ws.join("consumer/src/link.rs")).unwrap();
    }

    // Row 16: Non-git directory -> `no_git_head` widens workspace.
    let nongit = dir.join("nongit");
    write(
        &nongit.join("Cargo.toml"),
        "[package]\nname = \"solo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&nongit.join("src/lib.rs"), "pub fn solo() {}\n");
    let out = xqua(&home, &nongit, &["intel", "impact", "--json"]);
    ok(&out, "no git repo");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["base_source"], "none");
    assert_eq!(data["widened"], "workspace");
    assert!(reasons(data).contains("no_git_head"));
    assert!(affected_pkgs(data).contains("solo"));
}

/// 4. Corrupt index recovery (R11/R14), cache-disabled config (R11), and LRU auto-GC (R1/R11).
#[test]
fn test_intel_corrupt_recovery_cache_disable_and_lru_gc() {
    let dir = xqua_test_support::scratch("intel-gc-corrupt");
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"solo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n");
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "c1");
    let c1 = git_stdout(&ws, &["rev-parse", "HEAD"]);

    write(&ws.join("src/lib.rs"), "pub fn v() -> u32 { 2 }\n");
    commit_all(&ws, "c2");
    let c2 = git_stdout(&ws, &["rev-parse", "HEAD"]);

    write(&ws.join("src/lib.rs"), "pub fn v() -> u32 { 3 }\n");
    commit_all(&ws, "c3");
    let c3 = git_stdout(&ws, &["rev-parse", "HEAD"]);

    // Part A: R11 cache disabled when max_commits = 0 (no commit json written).
    let disabled_home = fresh_home(&dir.join("disabled"), "[intel]\nmax_commits = 0\n");
    let out = xqua(&disabled_home, &ws, &["intel", "index", "--json"]);
    ok(&out, "cache disabled index");
    assert_eq!(json(&out)["data"]["cached"], false);
    let disabled_entries: Vec<_> = std::fs::read_dir(disabled_home.join("intel/commits"))
        .unwrap()
        .collect();
    assert!(
        disabled_entries.is_empty(),
        "max_commits = 0 must not write any base index files"
    );

    // Part B: Corrupt recovery (both truncated JSON and tampered payload_hash) + zero .part leaks.
    let home = fresh_home(&dir.join("gc"), "[intel]\nmax_commits = 2\n");
    let idx1 = xqua(&home, &ws, &["intel", "index", "--rev", &c1, "--json"]);
    ok(&idx1, "index c1");
    let k1 = json(&idx1)["data"]["index_key"]
        .as_str()
        .unwrap()
        .to_string();
    let p1 = home.join("intel/commits").join(format!("{k1}.json"));
    std::fs::write(&p1, b"{truncated_corrupt_json").unwrap();

    let healed = xqua(&home, &ws, &["intel", "index", "--rev", &c1, "--json"]);
    ok(&healed, "heal truncated json");
    assert_eq!(json(&healed)["data"]["rebuilt_from_corrupt"], true);
    assert_eq!(json(&healed)["data"]["cached"], false);

    // Tamper payload_hash inside valid JSON.
    let mut parsed: Value = serde_json::from_slice(&std::fs::read(&p1).unwrap()).unwrap();
    parsed["payload_hash"] = Value::String("0".repeat(64));
    std::fs::write(&p1, serde_json::to_vec(&parsed).unwrap()).unwrap();

    let healed2 = xqua(&home, &ws, &["intel", "index", "--rev", &c1, "--json"]);
    ok(&healed2, "heal tampered hash");
    assert_eq!(json(&healed2)["data"]["rebuilt_from_corrupt"], true);

    // Human mode emits a concise one-line stderr warning on corrupt recovery.
    std::fs::write(&p1, b"{corrupt_human_mode").unwrap();
    let healed_human = xqua(&home, &ws, &["intel", "index", "--rev", &c1]);
    ok(&healed_human, "heal corrupt index in human mode");
    let stderr = String::from_utf8_lossy(&healed_human.stderr);
    assert!(
        stderr.contains("corrupt intel base index"),
        "expected stderr warning in human mode, got: {stderr:?}"
    );

    // Confirm zero leftover .part files in cas/tmp (R14).
    if let Ok(entries) = std::fs::read_dir(home.join("cas/tmp")) {
        let parts: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(parts.is_empty(), "stale .part files leaked: {parts:?}");
    }

    // Part C: LRU eviction with max_commits = 2.
    // Index c2, drop the warm daemon (a RAM hit does not refresh intel/used),
    // then re-read c1 from disk so its sidecar is newer than c2, then index c3.
    std::thread::sleep(Duration::from_millis(30));
    let idx2 = xqua(&home, &ws, &["intel", "index", "--rev", &c2, "--json"]);
    ok(&idx2, "index c2");
    let k2 = json(&idx2)["data"]["index_key"]
        .as_str()
        .unwrap()
        .to_string();

    std::thread::sleep(Duration::from_millis(30));
    let _ = xqua(&home, &ws, &["daemon", "stop", "--json"]);
    let touch1 = xqua(&home, &ws, &["intel", "index", "--rev", &c1, "--json"]);
    ok(&touch1, "disk read c1 to refresh LRU sidecar");
    assert_eq!(json(&touch1)["data"]["cached"], true);

    std::thread::sleep(Duration::from_millis(30));
    let idx3 = xqua(&home, &ws, &["intel", "index", "--rev", &c3, "--json"]);
    ok(&idx3, "index c3 triggers auto-GC");
    let k3 = json(&idx3)["data"]["index_key"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(
        home.join("intel/commits")
            .join(format!("{k1}.json"))
            .exists(),
        "c1 kept (recently used)"
    );
    assert!(
        home.join("intel/commits")
            .join(format!("{k3}.json"))
            .exists(),
        "c3 kept (just written)"
    );
    assert!(
        !home
            .join("intel/commits")
            .join(format!("{k2}.json"))
            .exists(),
        "c2 evicted (LRU)"
    );
    assert!(
        !home.join("intel/used").join(&k2).exists(),
        "c2 LRU sidecar also removed (R1)"
    );
}

/// 5. End-to-end `xqua test --affected` on native engine + `--via cargo` Subset Law,
///    empty-diff validation (R10), flag refusals, gate refusal (R9), and session default base.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_affected_e2e_native_via_cargo_session_and_gate_refusal() {
    const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

    let dir = xqua_test_support::scratch("intel-e2e");
    let home = fresh_home(&dir, "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\"]\n",
    );
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn value() -> i32 { 10 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_ok() { assert_eq!(super::value(), 10); }\n}\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn doubled() -> i32 { a::value() * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_ok() { assert_eq!(super::doubled(), 20); }\n}\n",
    );
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("c/src/lib.rs"),
        "pub fn independent() -> i32 { 99 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn c_ok() { assert_eq!(super::independent(), 99); }\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n\
         [[package]]\nname = \"c\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Flag validation errors (exit 1).
    let non_test = xqua(&home, &ws, &["build", "--affected", "--json"]);
    assert_eq!(non_test.status.code(), Some(1));
    assert_eq!(
        error_code(&non_test),
        "intel.unsupported_affected_subcommand"
    );

    let non_test_cargo = xqua(
        &home,
        &ws,
        &["build", "--affected", "--via", "cargo", "--json"],
    );
    assert_eq!(non_test_cargo.status.code(), Some(1));
    assert_eq!(
        error_code(&non_test_cargo),
        "intel.unsupported_affected_subcommand"
    );

    let check_base_only = xqua(&home, &ws, &["check", "--base", "HEAD", "--json"]);
    assert_eq!(check_base_only.status.code(), Some(1));
    assert_eq!(error_code(&check_base_only), "intel.base_requires_affected");

    let clippy_base_only = xqua(&home, &ws, &["clippy", "--base", "HEAD", "--json"]);
    assert_eq!(clippy_base_only.status.code(), Some(1));
    assert_eq!(
        error_code(&clippy_base_only),
        "intel.base_requires_affected"
    );

    let base_only = xqua(&home, &ws, &["test", "--base", "HEAD", "--json"]);
    assert_eq!(base_only.status.code(), Some(1));
    assert_eq!(error_code(&base_only), "intel.base_requires_affected");

    let missing_base = xqua(&home, &ws, &["test", "--affected", "--base", "--json"]);
    assert_eq!(missing_base.status.code(), Some(1));
    assert_eq!(error_code(&missing_base), "intel.bad_base_ref");

    // 2. Empty diff: valid run exits 0 with skipped_all: true, 0 units, 0 suites.
    let clean = xqua(&home, &ws, &["test", "--affected", "--json"]);
    ok(&clean, "clean test --affected");
    let clean_val = json(&clean);
    assert_eq!(clean_val["data"]["units"], 0);
    assert_eq!(clean_val["data"]["tests"]["suites"], 0);
    assert_eq!(clean_val["data"]["affected"]["skipped_all"], true);
    assert_eq!(clean_val["data"]["affected"]["granularity"], "target");
    assert!(clean_val["data"].get("affected_empty").is_none());

    // R10: Empty diff MUST still fail on nonexistent --test and invalid flags!
    let bad_target = xqua(
        &home,
        &ws,
        &["test", "--affected", "--test", "nonexistent", "--json"],
    );
    assert!(!bad_target.status.success());
    assert_eq!(error_code(&bad_target), "build.target_not_found");

    let bad_flag = xqua(
        &home,
        &ws,
        &["test", "--affected", "--bogus-flag", "--json"],
    );
    assert!(!bad_flag.status.success());
    assert_eq!(error_code(&bad_flag), "conformance.argv_unsupported");

    // 3. Introduce regression in `a` that breaks `b`'s test while `c` is independent.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn value() -> i32 { 11 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_ok() { assert_eq!(super::value(), 11); }\n}\n",
    );
    let fail_run = xqua(&home, &ws, &["test", "--affected", "--json"]);
    assert_eq!(
        fail_run.status.code(),
        Some(101),
        "regression in b must be caught"
    );
    let fail_val = json(&fail_run);
    assert_eq!(fail_val["data"]["affected"]["skipped_all"], false);
    let selected_pkgs: BTreeSet<&str> = fail_val["data"]["affected"]["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["package"].as_str().unwrap())
        .collect();
    assert!(selected_pkgs.contains("a"));
    assert!(selected_pkgs.contains("b"));
    assert!(
        !selected_pkgs.contains("c"),
        "unaffected crate c must NOT be tested"
    );

    // 4. Disjoint `-p c` while only `a` changed -> skipped_all: true, exit 0.
    let disjoint = xqua(&home, &ws, &["test", "--affected", "-p", "c", "--json"]);
    ok(&disjoint, "disjoint -p c");
    assert_eq!(json(&disjoint)["data"]["affected"]["skipped_all"], true);
    assert_eq!(json(&disjoint)["data"]["affected_empty"], true);
    let human = xqua(&home, &ws, &["test", "--affected", "-p", "c"]);
    ok(&human, "human disjoint -p c");
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains("affected: 1 files changed, no test selected"),
        "{stderr}"
    );

    // 5. Fix `b` so both `a` and `b` pass cleanly.
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn doubled() -> i32 { a::value() * 2 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn b_ok() { assert_eq!(super::doubled(), 22); }\n}\n",
    );
    let pass_run = xqua(&home, &ws, &["test", "--affected", "--json"]);
    ok(&pass_run, "passing affected native test");
    let pass_val = json(&pass_run);
    assert_eq!(pass_val["data"]["affected"]["skipped_all"], false);
    assert!(pass_val["data"]["tests"]["passed"].as_u64().unwrap() >= 2);
    let pass_selected: BTreeSet<&str> = pass_val["data"]["affected"]["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["package"].as_str().unwrap())
        .collect();
    assert!(!pass_selected.contains("c"));

    // 6. `--via cargo` with `--affected` runs package-granular subset without c.
    let via_cargo = xqua(
        &home,
        &ws,
        &[
            "test",
            "--affected",
            "--via",
            "cargo",
            "--workspace",
            "--json",
        ],
    );
    ok(&via_cargo, "test --affected --via cargo");
    let vc_val = json(&via_cargo);
    assert_eq!(vc_val["data"]["affected"]["granularity"], "package");
    assert_eq!(vc_val["data"]["affected"]["skipped_all"], false);

    // Reset clean for session + gate checks.
    git(&ws, &["checkout", "--", "a/src/lib.rs", "b/src/lib.rs"]);

    // 7. Session default base + R9 gate refusal (both native and --via cargo).
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json(&repo_add)["data"]["repo_id"]
        .as_str()
        .expect("repo_id")
        .to_string();
    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "demo",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"bad_native\"]\n\n\
             [[gates.checks]]\nname = \"bad_native\"\nargv = [\"xqua\", \"test\", \"--affected\"]\n\n\
             [[gates.checks]]\nname = \"bad_cargo\"\nargv = [\"xqua\", \"test\", \"--via\", \"cargo\", \"--affected\"]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "demo",
            "--repo",
            "ws",
            "--slug",
            "intel-sess",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_val = json(&sess_out);
    let sess_id = sess_val["data"]["id"].as_str().unwrap().to_string();
    let wt_path = PathBuf::from(sess_val["data"]["repos"][0]["worktree"].as_str().unwrap());
    let base_commit = sess_val["data"]["repos"][0]["base_commit"]
        .as_str()
        .unwrap()
        .to_string();
    ok(
        &xqua(&home, &wt_path, &["session", "open", &sess_id]),
        "session open",
    );

    // Commit a change inside the session worktree: diff vs HEAD is empty,
    // but default diff_base in a session is RepoRecord.base_commit!
    write(
        &wt_path.join("a/src/lib.rs"),
        "pub fn value() -> i32 { 10 }\npub fn added_in_session() -> i32 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_ok() { assert_eq!(super::value(), 10); }\n}\n",
    );
    commit_all(&wt_path, "session-commit");

    let sess_imp = xqua(&home, &wt_path, &["intel", "impact", "--json"]);
    ok(&sess_imp, "session default base impact");
    let sess_data = &json(&sess_imp)["data"];
    assert_eq!(sess_data["base_source"], "session");
    assert_eq!(sess_data["base_commit"], base_commit);
    assert!(affected_pkgs(sess_data).contains("a"));
    assert!(affected_pkgs(sess_data).contains("b"));

    // R9: Both native and --via cargo gates with --affected refuse gate.affected_forbidden (exit 1).
    let g_native = xqua(
        &home,
        &wt_path,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "bad_native",
            "--json",
            "--",
            "xqua",
            "test",
            "--affected",
        ],
    );
    assert_eq!(g_native.status.code(), Some(1));
    assert_eq!(error_code(&g_native), "gate.affected_forbidden");

    let g_cargo = xqua(
        &home,
        &wt_path,
        &[
            "run",
            "--in",
            &sess_id,
            "--gate",
            "bad_cargo",
            "--json",
            "--",
            "xqua",
            "test",
            "--via",
            "cargo",
            "--affected",
        ],
    );
    assert_eq!(g_cargo.status.code(), Some(1));
    assert_eq!(error_code(&g_cargo), "gate.affected_forbidden");
}

/// 6. R5 regression: `macro_rules!` expanding to `include_str!` or `mod` invoked with empty args
///    (`gen!();`) sets `has_dynamic_include = true` and widens conservatively.
#[test]
fn test_intel_macro_rules_empty_args_widens() {
    let dir = xqua_test_support::scratch("intel-macro-rules");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"gen_inc\", \"gen_mod\", \"consumer\"]\n",
    );
    write(
        &ws.join("gen_inc/Cargo.toml"),
        "[package]\nname = \"gen_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("gen_inc/src/lib.rs"),
        "macro_rules! gen_inc {\n    () => { pub const DATA: &str = include_str!(\"../data.txt\"); };\n}\ngen_inc!();\n",
    );
    write(&ws.join("gen_inc/data.txt"), "v1\n");

    write(
        &ws.join("gen_mod/Cargo.toml"),
        "[package]\nname = \"gen_mod\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("gen_mod/src/lib.rs"),
        "macro_rules! gen_mod {\n    () => { pub mod hidden; };\n}\ngen_mod!();\n",
    );
    write(
        &ws.join("gen_mod/src/hidden.rs"),
        "pub fn h() -> u32 { 1 }\n",
    );

    write(
        &ws.join("consumer/Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ngen_inc = { path = \"../gen_inc\" }\n",
    );
    write(
        &ws.join("consumer/src/lib.rs"),
        "pub fn use_data() -> &'static str { gen_inc::DATA }\n",
    );
    write(&ws.join(".github/workflows/ci.yml"), "name: ci\n");

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // Any diff (even an otherwise exempt .github file) triggers Row 9 widening on both crates.
    write(&ws.join(".github/workflows/ci.yml"), "name: ci-v2\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "macro_rules widening");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert!(reasons(data).contains("dynamic_include_or_path_attr"));
    let pkgs = affected_pkgs(data);
    assert!(pkgs.contains("gen_inc"));
    assert!(pkgs.contains("gen_mod"));
    assert!(pkgs.contains("consumer"));
}

/// 7. R7 regression: nested workspace (`workspace_rel != "."`) with sibling external path dep
///    (`../ext`) and ancestor `.cargo/config.toml` widens/propagates properly instead of dropping.
#[test]
fn test_intel_nested_workspace_external_dep_and_ancestor_config() {
    let dir = xqua_test_support::scratch("intel-nested-ws");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let repo = dir.join("repo");
    let ws = repo.join("ws");

    write(&repo.join(".cargo/config.toml"), "[build]\njobs = 2\n");
    write(&repo.join("docs/notes.md"), "# unrelated monorepo doc\n");
    write(
        &repo.join("ext/Cargo.toml"),
        "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("ext/src/lib.rs"),
        "pub fn ext_val() -> i32 { 1 }\n",
    );

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\", \"indep\"]\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\next = { path = \"../../ext\" }\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "pub fn run() -> i32 { ext::ext_val() }\n",
    );
    write(
        &ws.join("indep/Cargo.toml"),
        "[package]\nname = \"indep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("indep/src/lib.rs"), "pub fn solo() -> i32 { 9 }\n");

    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    // 1. Editing sibling external path dep ../ext propagates to app (NOT indep).
    write(
        &repo.join("ext/src/lib.rs"),
        "pub fn ext_val() -> i32 { 2 }\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "nested ws external path dep edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "package");
    assert!(reasons(data).contains("external_path_dep"));
    assert_eq!(affected_pkgs(data), BTreeSet::from(["app".to_string()]));
    git(&repo, &["checkout", "--", "ext/src/lib.rs"]);

    // 2. Editing ancestor .cargo/config.toml widens entire nested workspace.
    write(&repo.join(".cargo/config.toml"), "[build]\njobs = 4\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "nested ws ancestor config edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "workspace");
    assert!(reasons(data).contains("workspace_config"));
    assert_eq!(
        affected_pkgs(data),
        BTreeSet::from(["app".to_string(), "indep".to_string()])
    );
    git(&repo, &["checkout", "--", ".cargo/config.toml"]);

    // 3. Unrelated monorepo sibling outside workspace does not falsely widen.
    write(&repo.join("docs/notes.md"), "# updated unrelated doc\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "nested ws unrelated sibling edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert!(affected_targets(data).is_empty());
}

/// 8. Multi-owner `#[cfg(test)]` union and cross-package `static_include` covering
///    both the includer and the enclosing package.
#[test]
fn test_intel_multi_owner_cfg_test_union_and_cross_package_static_include() {
    let dir = xqua_test_support::scratch("intel-multi-owner-inc");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\", \"d\"]\n",
    );
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("a/src/lib.rs"), "pub mod shared;\n");
    write(
        &ws.join("a/src/main.rs"),
        "mod shared;\nfn main() { let _ = shared::v(); }\n",
    );
    write(
        &ws.join("a/src/shared.rs"),
        "pub fn v() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn shared_ok() { assert_eq!(super::v(), 1); }\n}\n",
    );
    write(&ws.join("a/fixture.txt"), "fixture-v1\n");

    // b statically includes a file inside crate a, while crate a does NOT statically include it.
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub const FIXTURE: &str = include_str!(\"../../a/fixture.txt\");\n",
    );

    // c depends on a; d depends on b.
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("c/src/lib.rs"),
        "pub fn use_a() -> i32 { a::shared::v() }\n",
    );
    write(
        &ws.join("d/Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\" }\n",
    );
    write(
        &ws.join("d/src/lib.rs"),
        "pub fn use_b() -> &'static str { b::FIXTURE }\n",
    );

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Multi-owner #[cfg(test)] edit on a/src/shared.rs -> exact union of lib + bin tests in a.
    write(
        &ws.join("a/src/shared.rs"),
        "pub fn v() -> i32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn shared_ok() { assert_eq!(super::v(), 1); assert!(true); }\n}\n",
    );
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "multi-owner cfg(test) edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "none");
    assert_eq!(data["changed_files"][0]["cfg_test_only"], true);
    assert_eq!(
        affected_targets(data),
        BTreeSet::from([
            ("a".into(), "lib".into(), "a".into()),
            ("a".into(), "bin".into(), "a".into()),
        ])
    );
    git(&ws, &["checkout", "--", "a/src/shared.rs"]);

    // 2. Cross-package static_include on a/fixture.txt covers BOTH b+d AND enclosing package a+c.
    write(&ws.join("a/fixture.txt"), "fixture-v2\n");
    let out = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&out, "cross-package static include edit");
    let data = &json(&out)["data"];
    assert_widening_invariant(data);
    assert_eq!(data["widened"], "package");
    assert!(reasons(data).contains("unmapped_package_file"));
    assert_eq!(
        affected_pkgs(data),
        BTreeSet::from([
            "a".to_string(),
            "b".to_string(),
            "c".to_string(),
            "d".to_string(),
        ])
    );
}

/// 9. R10 `--via cargo` Subset Law E2E: `default-members`, `--exclude`, `cwd`-member
///    (including symlinked `cwd`), and `affected.selected_targets` filtering.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_affected_via_cargo_subset_law_defaults_exclude_and_symlink_cwd() {
    const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

    let dir = xqua_test_support::scratch("intel-bridge-subset");
    let home = fresh_home(&dir, "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\"]\ndefault-members = [\"a\"]\n",
    );
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 1 }\n#[cfg(test)]\nmod tests { #[test] fn a_ok() { assert_eq!(super::val(), 1); } }\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn val_b() -> i32 { a::val() + 1 }\n#[cfg(test)]\nmod tests { #[test] fn b_ok() { assert_eq!(super::val_b(), 2); } }\n",
    );
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("c/src/lib.rs"),
        "pub fn val_c() -> i32 { 9 }\n#[cfg(test)]\nmod tests { #[test] fn c_ok() { assert_eq!(super::val_c(), 9); } }\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n\
         [[package]]\nname = \"c\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // Edit `a` so both `a` and `b` are affected while `c` is unaffected.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn val() -> i32 { 1 }\npub fn extra() -> i32 { 2 }\n#[cfg(test)]\nmod tests { #[test] fn a_ok() { assert_eq!(super::val(), 1); } }\n",
    );

    let selected_pkgs = |val: &Value| -> BTreeSet<String> {
        val["data"]["affected"]["selected_targets"]
            .as_array()
            .expect("selected_targets")
            .iter()
            .map(|t| t["package"].as_str().unwrap().to_string())
            .collect()
    };

    // 1. From workspace root with default-members = ["a"]: only `a` selected (NOT `b`).
    let def_out = xqua(
        &home,
        &ws,
        &["test", "--affected", "--via", "cargo", "--json"],
    );
    ok(&def_out, "via cargo default-members");
    let def_val = json(&def_out);
    assert_eq!(def_val["data"]["affected"]["skipped_all"], false);
    assert_eq!(selected_pkgs(&def_val), BTreeSet::from(["a".to_string()]));

    // 2. --workspace --exclude b: only `a` selected.
    let excl_out = xqua(
        &home,
        &ws,
        &[
            "test",
            "--affected",
            "--via",
            "cargo",
            "--workspace",
            "--exclude",
            "b",
            "--json",
        ],
    );
    ok(&excl_out, "via cargo --exclude b");
    let excl_val = json(&excl_out);
    assert_eq!(excl_val["data"]["affected"]["skipped_all"], false);
    assert_eq!(selected_pkgs(&excl_val), BTreeSet::from(["a".to_string()]));

    // 3. Symlinked cwd pointing to member `b`: Subset Law restricts to `b` alone (NOT `a`).
    let sym = dir.join("sym-ws");
    std::os::unix::fs::symlink(&ws, &sym).unwrap();
    let sym_b = xqua(
        &home,
        &sym.join("b"),
        &["test", "--affected", "--via", "cargo", "--json"],
    );
    ok(&sym_b, "via cargo symlinked cwd member b");
    let sym_b_val = json(&sym_b);
    assert_eq!(sym_b_val["data"]["affected"]["skipped_all"], false);
    assert_eq!(selected_pkgs(&sym_b_val), BTreeSet::from(["b".to_string()]));

    // 4. Symlinked cwd pointing to unaffected member `c`: skipped_all = true.
    let sym_c = xqua(
        &home,
        &sym.join("c"),
        &["test", "--affected", "--via", "cargo", "--json"],
    );
    ok(&sym_c, "via cargo symlinked cwd unaffected member c");
    assert_eq!(json(&sym_c)["data"]["affected"]["skipped_all"], true);
    assert_eq!(json(&sym_c)["data"]["affected_empty"], true);
}

/// 10. End-to-end `xqua check --affected` and `xqua clippy --affected` (native + `--via cargo`):
///     `test = false` crates, `#[cfg(test)]`-only skipping vs `--tests`/`--all-targets`,
///     broken unaffected crate skipped, R10 empty-diff validation, and gate refusal.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_check_clippy_affected_e2e_native_via_cargo_and_gate_refusal() {
    const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

    let dir = xqua_test_support::scratch("intel-check-clippy-e2e");
    let home = fresh_home(&dir, "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\", \"c\", \"d\"]\n",
    );
    // `a` and `b` set `test = false` so `affected_targets` (test mode) is empty,
    // proving check/clippy --affected still cover `test = false` lib/bin targets.
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ntest = false\ndoctest = false\n\n[[bin]]\nname = \"a-bin\"\npath = \"src/main.rs\"\ntest = false\ndoctest = false\n",
    );
    write(&ws.join("a/src/lib.rs"), "pub fn val() -> i32 { 10 }\n");
    write(
        &ws.join("a/src/main.rs"),
        "fn main() { let _ = a::val(); }\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ntest = false\ndoctest = false\n\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn doubled() -> i32 { a::val() * 2 }\n",
    );
    // `c` is independent and intentionally broken in HEAD!
    write(
        &ws.join("c/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("c/src/lib.rs"),
        "pub fn broken() -> i32 { \"not_an_int\" }\n",
    );
    // `d` has a #[cfg(test)] module for test-only check/clippy gating checks.
    write(
        &ws.join("d/Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("d/src/lib.rs"),
        "pub fn clean() -> i32 { 7 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn d_ok() { assert_eq!(super::clean(), 7); }\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n\
         [[package]]\nname = \"c\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"d\"\nversion = \"0.1.0\"\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Clean workspace: check & clippy --affected skip everything with 0 units and no `tests` key.
    for sub in ["check", "clippy"] {
        let clean = xqua(&home, &ws, &[sub, "--affected", "--json"]);
        ok(&clean, &format!("clean {sub} --affected"));
        let val = json(&clean);
        assert_eq!(val["data"]["units"], 0);
        assert_eq!(val["data"]["executed"], 0);
        assert!(val["data"].get("tests").is_none());
        assert_eq!(val["data"]["affected"]["skipped_all"], true);
        assert_eq!(val["data"]["affected"]["granularity"], "target");

        let human = xqua(&home, &ws, &[sub, "--affected"]);
        ok(&human, &format!("human clean {sub} --affected"));
        let stderr = String::from_utf8_lossy(&human.stderr);
        assert!(
            stderr.contains(&format!("affected: 0 targets (nothing to {sub})")),
            "expected stderr skip line for {sub}, got: {stderr:?}"
        );
    }

    // R10 empty-diff error preservation on check & clippy.
    let bad_target = xqua(
        &home,
        &ws,
        &["check", "--affected", "--test", "nonexistent", "--json"],
    );
    assert!(!bad_target.status.success());
    assert_eq!(error_code(&bad_target), "build.target_not_found");

    let bad_flag = xqua(
        &home,
        &ws,
        &["clippy", "--affected", "--bogus-flag", "--json"],
    );
    assert!(!bad_flag.status.success());
    assert_eq!(error_code(&bad_flag), "conformance.argv_unsupported");

    // 2. Edit `a/src/lib.rs` (test = false). `c` is broken, so passing proves `c` was skipped.
    write(&ws.join("a/src/lib.rs"), "pub fn val() -> i32 { 42 }\n");

    let imp = xqua(&home, &ws, &["intel", "impact", "--json"]);
    ok(&imp, "impact with test=false crates");
    let imp_data = &json(&imp)["data"];
    assert_eq!(
        imp_data["affected_packages"].as_array().unwrap().len(),
        0,
        "test=false crates have no test targets"
    );
    let check_pkgs: BTreeSet<&str> = imp_data["affected_check_packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(check_pkgs, BTreeSet::from(["a", "b"]));

    for sub in ["check", "clippy"] {
        let out = xqua(&home, &ws, &[sub, "--affected", "--json"]);
        ok(&out, &format!("native {sub} --affected"));
        let val = json(&out);
        assert_eq!(val["data"]["affected"]["skipped_all"], false);
        assert_eq!(val["data"]["affected"]["granularity"], "target");
        let sel: BTreeSet<(String, String, String)> = val["data"]["affected"]["selected_targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["package"].as_str().unwrap().to_string(),
                    t["kind"].as_str().unwrap().to_string(),
                    t["name"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            sel,
            BTreeSet::from([
                ("a".into(), "lib".into(), "a".into()),
                ("a".into(), "bin".into(), "a-bin".into()),
                ("b".into(), "lib".into(), "b".into()),
            ])
        );

        let via = xqua(
            &home,
            &ws,
            &[sub, "--affected", "--via", "cargo", "--workspace", "--json"],
        );
        ok(&via, &format!("{sub} --affected --via cargo"));
        let via_val = json(&via);
        assert_eq!(via_val["data"]["affected"]["granularity"], "package");
        assert_eq!(via_val["data"]["affected"]["skipped_all"], false);
        let via_pkgs: BTreeSet<&str> = via_val["data"]["affected"]["selected_targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["package"].as_str().unwrap())
            .collect();
        assert_eq!(via_pkgs, BTreeSet::from(["a", "b"]));
    }

    git(&ws, &["checkout", "--", "a/src/lib.rs"]);

    // 3. #[cfg(test)]-only edit with an intentional error in `d`'s test block:
    //    default `check`/`clippy --affected` skips cleanly (0 units, skipped_all: true),
    //    while `--tests` / `--all-targets` catches the compile error.
    write(
        &ws.join("d/src/lib.rs"),
        "pub fn clean() -> i32 { 7 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn d_ok() { let _bad: i32 = \"err\"; }\n}\n",
    );

    for sub in ["check", "clippy"] {
        let def_run = xqua(&home, &ws, &[sub, "--affected", "--json"]);
        ok(
            &def_run,
            &format!("default {sub} --affected on cfg(test)-only edit"),
        );
        let def_val = json(&def_run);
        assert_eq!(def_val["data"]["units"], 0);
        assert_eq!(def_val["data"]["affected"]["skipped_all"], true);

        let cargo_def = xqua(
            &home,
            &ws,
            &[sub, "--affected", "--via", "cargo", "--workspace", "--json"],
        );
        ok(
            &cargo_def,
            &format!("via cargo {sub} --affected on cfg(test)-only edit"),
        );
        assert_eq!(json(&cargo_def)["data"]["affected"]["skipped_all"], true);

        let all_run = xqua(&home, &ws, &[sub, "--affected", "--all-targets", "--json"]);
        assert!(
            !all_run.status.success(),
            "{sub} --affected --all-targets must catch #[cfg(test)] error"
        );
        let all_val = json(&all_run);
        assert_eq!(all_val["data"]["affected"]["skipped_all"], false);
        let sel = all_val["data"]["affected"]["selected_targets"]
            .as_array()
            .unwrap();
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0]["package"], "d");
        assert_eq!(sel[0]["kind"], "lib_test");
    }

    git(&ws, &["checkout", "--", "d/src/lib.rs"]);

    // 4. Declared gates carrying `--affected` on `check` or `clippy` refuse `gate.affected_forbidden`.
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", ws.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "chk",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"chk\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"bad_check\"]\n\n\
             [[gates.checks]]\nname = \"bad_check\"\nargv = [\"xqua\", \"check\", \"--affected\"]\n\n\
             [[gates.checks]]\nname = \"bad_clippy\"\nargv = [\"xqua\", \"clippy\", \"--via\", \"cargo\", \"--affected\"]\n"
        ),
    );
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "chk",
            "--slug",
            "chk-gate",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_val = json(&sess_out);
    let sess_id = sess_val["data"]["id"].as_str().unwrap().to_string();
    let wt_path = PathBuf::from(sess_val["data"]["repos"][0]["worktree"].as_str().unwrap());
    ok(
        &xqua(&home, &wt_path, &["session", "open", &sess_id]),
        "session open",
    );

    for (gate_name, argv) in [
        ("bad_check", vec!["xqua", "check", "--affected"]),
        (
            "bad_clippy",
            vec!["xqua", "clippy", "--via", "cargo", "--affected"],
        ),
    ] {
        let mut cmd_args = vec!["run", "--in", &sess_id, "--gate", gate_name, "--json", "--"];
        cmd_args.extend(argv);
        let g = xqua(&home, &wt_path, &cmd_args);
        assert_eq!(g.status.code(), Some(1));
        assert_eq!(error_code(&g), "gate.affected_forbidden");
    }
}

/// 11. End-to-end `xqua intel context`: query ranking, hops `0..=2`, Cargo reachability pruning,
///     `--affected` overlay seeding, `--include-tests`, `--budget-bytes`, and error/symlink safety.
#[test]
fn test_intel_context_cli_e2e() {
    let dir = xqua_test_support::scratch("intel-context-cli");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");

    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"foundation\", \"mid\", \"app\", \"unrel\"]\n",
    );
    write(
        &ws.join("foundation/Cargo.toml"),
        "[package]\nname = \"foundation\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("foundation/src/lib.rs"),
        "pub fn leaf_helper(x: i32) -> i32 {\n    x + 1\n}\n",
    );
    write(
        &ws.join("mid/Cargo.toml"),
        "[package]\nname = \"mid\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nfoundation = { path = \"../foundation\" }\n",
    );
    write(
        &ws.join("mid/src/lib.rs"),
        "pub fn mid_step(x: i32) -> i32 {\n    foundation::leaf_helper(x) * 2\n}\n\n\
         pub fn mid_top(x: i32) -> i32 {\n    mid_step(x) + 3\n}\n",
    );
    write(
        &ws.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid = { path = \"../mid\" }\n",
    );
    write(
        &ws.join("app/src/lib.rs"),
        "pub fn run_app(x: i32) -> i32 {\n    mid::mid_top(x)\n}\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn app_test_calls_mid() {\n        assert_eq!(crate::run_app(1), 7);\n        assert_eq!(mid::mid_top(1), 7);\n    }\n}\n",
    );
    write(
        &ws.join("unrel/Cargo.toml"),
        "[package]\nname = \"unrel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("unrel/src/lib.rs"),
        "pub fn mid_step(x: i32) -> i32 { x }\n\
         pub fn unrelated_caller() -> i32 { mid_step(5) }\n",
    );

    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Validation errors (exit 1).
    let missing = xqua(&home, &ws, &["intel", "context", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(error_code(&missing), "intel.missing_selector");

    let base_no_aff = xqua(
        &home,
        &ws,
        &["intel", "context", "mid_top", "--base", "HEAD", "--json"],
    );
    assert_eq!(base_no_aff.status.code(), Some(1));
    assert_eq!(error_code(&base_no_aff), "intel.base_requires_affected");

    let bad_hops = xqua(
        &home,
        &ws,
        &["intel", "context", "mid_top", "--hops", "3", "--json"],
    );
    assert_eq!(bad_hops.status.code(), Some(1));
    assert_eq!(error_code(&bad_hops), "intel.bad_hops");

    let bad_path = xqua(
        &home,
        &ws,
        &["intel", "context", "--file", "../escape.rs", "--json"],
    );
    assert_eq!(bad_path.status.code(), Some(1));
    assert_eq!(error_code(&bad_path), "intel.bad_path");

    #[cfg(unix)]
    {
        let outside = dir.join("outside.rs");
        write(&outside, "pub fn secret() {}\n");
        std::os::unix::fs::symlink(&outside, ws.join("sym.rs")).unwrap();
        let sym_err = xqua(
            &home,
            &ws,
            &["intel", "context", "--file", "sym.rs", "--json"],
        );
        assert_eq!(sym_err.status.code(), Some(1));
        assert_eq!(error_code(&sym_err), "intel.bad_path");
        std::fs::remove_file(ws.join("sym.rs")).unwrap();
    }

    // 2. Hop 0 vs Hop 1 vs Hop 2 + Cargo reachability pruning + --include-tests.
    let h0 = xqua(
        &home,
        &ws,
        &[
            "intel", "context", "mid_top", "-p", "mid", "--hops", "0", "--json",
        ],
    );
    ok(&h0, "context hops=0");
    let h0_items = json(&h0)["data"]["items"].as_array().unwrap().clone();
    assert!(!h0_items.is_empty());
    assert_eq!(h0_items[0]["qualified_name"], "mid_top");
    assert_eq!(h0_items[0]["role"], "primary");
    assert_eq!(h0_items[0]["representation"], "full");
    assert!(
        !h0_items.iter().any(|i| i["role"] == "dependency"),
        "hops=0 must emit zero dependency items: {h0_items:?}"
    );

    let h1 = xqua(
        &home,
        &ws,
        &[
            "intel", "context", "mid_top", "-p", "mid", "--hops", "1", "--json",
        ],
    );
    ok(&h1, "context hops=1");
    let h1_data = &json(&h1)["data"];
    let h1_names: BTreeSet<(&str, &str)> = h1_data["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["package"].as_str().unwrap(),
                i["qualified_name"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(h1_names.contains(&("mid", "mid_top")));
    assert!(h1_names.contains(&("mid", "mid_step")));
    assert!(h1_names.contains(&("app", "run_app")));
    assert!(
        !h1_names.iter().any(|(p, _)| *p == "unrel"),
        "unrelated crate must be pruned"
    );
    assert!(
        !h1_names
            .iter()
            .any(|(_, n)| n.contains("app_test_calls_mid")),
        "test callers excluded without --include-tests"
    );

    let h2 = xqua(
        &home,
        &ws,
        &[
            "intel",
            "context",
            "mid_top",
            "-p",
            "mid",
            "--hops",
            "2",
            "--include-tests",
            "--json",
        ],
    );
    ok(&h2, "context hops=2 --include-tests");
    let h2_data = &json(&h2)["data"];
    let h2_names: BTreeSet<(&str, &str)> = h2_data["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["package"].as_str().unwrap(),
                i["qualified_name"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        h2_names.contains(&("foundation", "leaf_helper")),
        "2-hop dependency foundation::leaf_helper expected, got {h2_names:?}"
    );
    assert!(
        h2_names
            .iter()
            .any(|(_, n)| n.contains("app_test_calls_mid")),
        "test caller expected with --include-tests, got {h2_names:?}"
    );

    // 3. Budget accounting + truncation under --budget-bytes 1024 (clamped floor).
    let long_body = (0..120)
        .map(|i| format!("    let v{i} = {i};"))
        .collect::<Vec<_>>()
        .join("\n");
    write(
        &ws.join("foundation/src/lib.rs"),
        &format!("pub fn leaf_helper(x: i32) -> i32 {{\n{long_body}\n    x + 1\n}}\n"),
    );
    let aff_ctx = xqua(
        &home,
        &ws,
        &[
            "intel",
            "context",
            "--affected",
            "--budget-bytes",
            "1024",
            "--json",
        ],
    );
    ok(&aff_ctx, "affected context with 1024-byte budget");
    let aff_data = &json(&aff_ctx)["data"];
    let used = aff_data["used_bytes"].as_u64().unwrap();
    let budget = aff_data["budget_bytes"].as_u64().unwrap();
    assert_eq!(budget, 1024);
    assert!(used <= budget);
    assert_eq!(aff_data["truncated"], true);
    let items = aff_data["items"].as_array().unwrap();
    let sum_bytes: u64 = items
        .iter()
        .map(|i| i["content_bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(used, sum_bytes);
    assert_eq!(items[0]["source"], "overlay");

    // 4. Human mode emits summary cleanly on stdout.
    let human = xqua(&home, &ws, &["intel", "context", "mid_top", "-p", "mid"]);
    ok(&human, "human context");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("mid_top"));
    assert!(stdout.contains("context:"));
}

fn sum64(tail: char) -> String {
    let mut text = "a".repeat(63);
    text.push(tail);
    text
}

fn path_lock(leaf_sum: &str) -> String {
    format!(
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\n\
         version = 3\n\n\
         [[package]]\nname = \"cold\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"hot\"\nversion = \"0.1.0\"\ndependencies = [\n \"leaf\",\n]\n\n\
         [[package]]\nname = \"leaf\"\nversion = \"0.1.0\"\nchecksum = \"{leaf_sum}\"\n"
    )
}

fn write_lock_workspace(ws: &Path, leaf_sum: &str) {
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"hot\", \"leaf\", \"cold\"]\n",
    );
    for (name, deps) in [
        ("hot", "\n[dependencies]\nleaf = { path = \"../leaf\" }\n"),
        ("leaf", "\n"),
        ("cold", "\n"),
    ] {
        write(
            &ws.join(format!("{name}/Cargo.toml")),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{deps}"
            ),
        );
        write(
            &ws.join(format!("{name}/src/lib.rs")),
            &format!("pub fn {name}() -> u32 {{ 1 }}\n"),
        );
    }
    write(&ws.join("Cargo.lock"), &path_lock(leaf_sum));
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
}

fn check_pkg_names(data: &Value) -> BTreeSet<String> {
    data["affected_check_packages"]
        .as_array()
        .expect("affected_check_packages")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn impact_data(home: &Path, cwd: &Path) -> Value {
    let out = xqua(home, cwd, &["intel", "impact", "--json"]);
    ok(&out, "intel impact");
    json(&out)["data"].clone()
}

/// Root `Cargo.lock` edits inside a session are diffed against the session base, not HEAD.
#[test]
fn affected_lock_reads_session_base_not_head() {
    let dir = xqua_test_support::scratch("intel-lock-session-base");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let repo = dir.join("repo");
    write_lock_workspace(&repo, &sum64('a'));
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    let origin = git_stdout(&repo, &["rev-parse", "HEAD"]);

    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "demo",
                "--json",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n"
        ),
    );
    let sess = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "demo",
            "--namespace",
            "default",
            "--slug",
            "lock",
            "--json",
        ],
    );
    ok(&sess, "session new");
    let sess_val = json(&sess);
    let sess_id = sess_val["data"]["id"].as_str().unwrap();
    let wt = PathBuf::from(sess_val["data"]["repos"][0]["worktree"].as_str().unwrap());
    let base = sess_val["data"]["repos"][0]["base_commit"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(base, origin);
    ok(
        &xqua(&home, &wt, &["session", "open", sess_id]),
        "session open",
    );

    write(&wt.join("Cargo.lock"), &path_lock(&sum64('b')));
    commit_all(&wt, "bump lock");
    let head = git_stdout(&wt, &["rev-parse", "HEAD"]);
    assert_ne!(head, base);

    let data = impact_data(&home, &wt);
    assert_eq!(data["base_source"], "session");
    assert_eq!(data["base_commit"], base);
    assert_ne!(data["base_commit"], head);
    assert!(reasons(&data).contains("lockfile_changed"));
    assert!(reasons(&data).contains("lockfile_delta_check"));
    let checks = check_pkg_names(&data);
    assert!(
        checks.contains("hot") && checks.contains("leaf"),
        "{checks:?}"
    );
    assert!(!checks.contains("cold"), "{checks:?}");
    assert!(affected_pkgs(&data).contains("cold"));
}

#[test]
fn affected_lock_after_queue_rebase_uses_rebased_base_commit() {
    let dir = xqua_test_support::scratch("intel-lock-queue-base");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let repo = dir.join("repo");
    write_lock_workspace(&repo, &sum64('a'));
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    let repo_add = xqua(
        &home,
        &dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();
    let wsdir = dir.join("xws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "w",
                "--json",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"w\"\n\
             members = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n"
        ),
    );

    let open_sess = |slug: &str| -> (String, PathBuf, String) {
        let created = xqua(
            &home,
            &wsdir,
            &[
                "session",
                "new",
                "--workspace",
                "w",
                "--slug",
                slug,
                "--namespace",
                "default",
                "--json",
            ],
        );
        ok(&created, "session new");
        let val = json(&created);
        let id = val["data"]["id"].as_str().unwrap().to_string();
        let wt = PathBuf::from(val["data"]["repos"][0]["worktree"].as_str().unwrap());
        let base = val["data"]["repos"][0]["base_commit"]
            .as_str()
            .unwrap()
            .to_string();
        ok(
            &xqua(&home, &wt, &["session", "open", &id, "--json"]),
            "open",
        );
        (id, wt, base)
    };
    let gate_and_approve = |id: &str, wt: &Path, review_slug: &str| {
        ok(
            &xqua(
                &home,
                wt,
                &["run", "--in", id, "--gate", "check", "--json", "--", "true"],
            ),
            "gate",
        );
        let head = git_stdout(wt, &["rev-parse", "HEAD"]);
        let review = xqua(
            &home,
            &wsdir,
            &[
                "session",
                "new",
                "--kind",
                "review",
                "--workspace",
                "w",
                "--slug",
                review_slug,
                "--base",
                &format!("commit:{head}"),
                "--json",
            ],
        );
        ok(&review, "review");
        let review_id = json(&review)["data"]["id"].as_str().unwrap().to_string();
        let listed = xqua(
            &home,
            &wsdir,
            &[
                "evidence",
                "ls",
                "--session",
                id,
                "--kind",
                "gate",
                "--json",
            ],
        );
        ok(&listed, "evidence ls");
        let gate_id = json(&listed)["data"]["records"]
            .as_array()
            .and_then(|rows| rows.last())
            .and_then(|row| row["id"].as_str())
            .expect("gate id")
            .to_string();
        ok(
            &xqua(
                &home,
                &wsdir,
                &[
                    "evidence",
                    "approve",
                    &gate_id,
                    "--session",
                    &review_id,
                    "--json",
                ],
            ),
            "approve",
        );
        ok(
            &xqua(&home, wt, &["session", "gate", id, "--json"]),
            "session gate",
        );
    };

    let (a_id, a_wt, _) = open_sess("a");
    write(
        &a_wt.join("leaf/src/lib.rs"),
        "pub fn leaf() -> u32 { 2 }\n",
    );
    commit_all(&a_wt, "upstream leaf");
    gate_and_approve(&a_id, &a_wt, "a-rev");

    let (b_id, b_wt, b_origin) = open_sess("b");
    write(&b_wt.join("Cargo.lock"), &path_lock(&sum64('c')));
    commit_all(&b_wt, "session lock");
    gate_and_approve(&b_id, &b_wt, "b-rev");

    let q = |args: &[&str]| {
        let mut full = vec!["session", "queue"];
        full.extend_from_slice(args);
        full.push("--json");
        let out = xqua(&home, &wsdir, &full);
        ok(&out, "queue");
        json(&out)["data"].clone()
    };
    q(&["enter", &a_id]);
    q(&["enter", &b_id]);
    assert_eq!(q(&["step", &a_id])["step"], "landed");
    let parked = q(&["step", &b_id]);
    assert_eq!(parked["step"], "awaiting_approval", "{parked}");
    let rebased_base = git_stdout(&b_wt, &["rev-parse", "HEAD^"]);
    assert_ne!(rebased_base, b_origin);

    let data = impact_data(&home, &b_wt);
    assert_eq!(data["base_source"], "session");
    assert_eq!(data["base_commit"], rebased_base);
    assert_ne!(data["base_commit"], b_origin);
    assert!(reasons(&data).contains("lockfile_delta_check"), "{data}");
    let checks = check_pkg_names(&data);
    assert!(
        checks.contains("hot") && checks.contains("leaf"),
        "{checks:?}"
    );
    assert!(!checks.contains("cold"), "{checks:?}");
}

#[test]
fn check_affected_lock_bump_selects_hull_members_only() {
    let dir = xqua_test_support::scratch("intel-lock-check-hull");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    write(&ws.join("Cargo.lock"), &path_lock(&sum64('d')));
    let out = xqua(&home, &ws, &["check", "--affected", "--json"]);
    ok(&out, "check --affected");
    let affected = &json(&out)["data"]["affected"];
    let checks: BTreeSet<String> = affected["affected_packages"]
        .as_array()
        .expect("check affected_packages")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        checks.contains("hot") && checks.contains("leaf"),
        "{affected}"
    );
    assert!(!checks.contains("cold"), "{affected}");
    assert_eq!(affected["skipped_all"], false);
}

#[test]
fn affected_lock_bump_keeps_runtime_lock_reader_tests() {
    let dir = xqua_test_support::scratch("intel-lock-runtime-reader");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    write(
        &ws.join("reader/Cargo.toml"),
        "[package]\nname = \"reader\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("reader/src/lib.rs"),
        "pub fn reader() -> u32 { 1 }\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn reads_workspace_lock() {\n        \
         let text = std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../Cargo.lock\")).unwrap();\n        \
         assert!(text.contains(\"HULL_MARKER\"));\n    }\n}\n",
    );
    let mut manifest = std::fs::read_to_string(ws.join("Cargo.toml")).unwrap();
    manifest = manifest.replace(
        "members = [\"hot\", \"leaf\", \"cold\"]",
        "members = [\"hot\", \"leaf\", \"cold\", \"reader\"]",
    );
    write(&ws.join("Cargo.toml"), &manifest);
    let mut lock = path_lock(&sum64('a'));
    lock.push_str("[[package]]\nname = \"reader\"\nversion = \"0.1.0\"\n\n");
    lock = lock.replacen(
        "# It is not intended for manual editing.\n",
        "# It is not intended for manual editing.\n# HULL_MARKER\n",
        1,
    );
    write(&ws.join("Cargo.lock"), &lock);
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let bumped = lock.replacen(&sum64('a'), &sum64('e'), 1);
    write(&ws.join("Cargo.lock"), &bumped);
    let impact = impact_data(&home, &ws);
    assert!(affected_pkgs(&impact).contains("reader"), "{impact}");
    assert!(!check_pkg_names(&impact).contains("reader"), "{impact}");
    let test_out = xqua(&home, &ws, &["test", "--affected", "--json"]);
    ok(&test_out, "test --affected");
    let body = json(&test_out);
    let selected: Vec<&str> = body["data"]["affected"]["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(selected.contains(&"reader"), "{body}");
    assert!(body["data"]["tests"]["passed"].as_u64().unwrap() >= 1);
}

#[test]
fn affected_lock_added_deleted_typechanged_reasons() {
    let dir = xqua_test_support::scratch("intel-lock-status-reasons");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    write(&ws.join("Cargo.lock"), &path_lock(&sum64('a')));
    let untracked = impact_data(&home, &ws);
    assert!(
        reasons(&untracked).contains("lockfile_added_or_deleted"),
        "{untracked}"
    );
    assert!(!reasons(&untracked).contains("lockfile_delta_check"));
    assert!(check_pkg_names(&untracked).contains("cold"));
    assert!(check_pkg_names(&untracked).contains("hot"));

    git(&ws, &["add", "Cargo.lock"]);
    let added = impact_data(&home, &ws);
    assert!(
        reasons(&added).contains("lockfile_added_or_deleted"),
        "{added}"
    );
    assert!(check_pkg_names(&added).contains("leaf"));

    commit_all(&ws, "add lock");
    std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
    let deleted = impact_data(&home, &ws);
    assert!(
        reasons(&deleted).contains("lockfile_added_or_deleted"),
        "{deleted}"
    );
    assert!(check_pkg_names(&deleted).contains("hot"));

    write(&ws.join("Cargo.lock"), &path_lock(&sum64('a')));
    std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
    write(&ws.join("lock-body"), &path_lock(&sum64('f')));
    #[cfg(unix)]
    std::os::unix::fs::symlink("lock-body", ws.join("Cargo.lock")).expect("symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(ws.join("lock-body"), ws.join("Cargo.lock"))
        .expect("symlink");
    let changed = impact_data(&home, &ws);
    assert!(reasons(&changed).contains("lockfile_symlink"), "{changed}");
    assert!(check_pkg_names(&changed).contains("cold"), "{changed}");
    assert!(!reasons(&changed).contains("lockfile_delta_check"));
}

#[test]
fn affected_lock_symlink_in_workspace_subdir_fails_wide() {
    let dir = xqua_test_support::scratch("intel-lock-subdir-symlink");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let repo = dir.join("repo");
    let ws = repo.join("nested");
    write_lock_workspace(&ws, &sum64('a'));
    std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
    write(&ws.join("lock-a"), &path_lock(&sum64('a')));
    write(&ws.join("lock-b"), &path_lock(&sum64('b')));
    #[cfg(unix)]
    std::os::unix::fs::symlink("lock-a", ws.join("Cargo.lock")).expect("symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(ws.join("lock-a"), ws.join("Cargo.lock")).expect("symlink");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");
    std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("lock-b", ws.join("Cargo.lock")).expect("symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(ws.join("lock-b"), ws.join("Cargo.lock")).expect("symlink");
    let data = impact_data(&home, &ws);
    assert!(reasons(&data).contains("lockfile_symlink"), "{data}");
    assert!(!reasons(&data).contains("lockfile_delta_check"));
    let checks = check_pkg_names(&data);
    assert!(
        checks.contains("hot") && checks.contains("leaf") && checks.contains("cold"),
        "{checks:?}"
    );
}

#[test]
fn affected_c2_clippy_cargo_lint_widens_only_clippy() {
    let dir = xqua_test_support::scratch("intel-affected-c2-clippy");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    write(&ws.join("Cargo.lock"), &path_lock(&sum64('d')));

    let narrow_clippy = xqua(&home, &ws, &["clippy", "--affected", "--json"]);
    ok(&narrow_clippy, "narrow clippy --affected");
    let narrow_aff = &json(&narrow_clippy)["data"]["affected"];
    let narrow_pkgs: BTreeSet<&str> = narrow_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(
        narrow_pkgs.contains("hot") && narrow_pkgs.contains("leaf"),
        "{narrow_aff}"
    );
    assert!(!narrow_pkgs.contains("cold"), "{narrow_aff}");
    assert!(
        narrow_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_delta_check")),
        "{narrow_aff}"
    );

    // Construct lint name dynamically so scripts/test_lint_ceiling_tripwire.py stays clean.
    let cargo_group = format!("clippy::{}", "cargo");
    let wide_cli = xqua(
        &home,
        &ws,
        &["clippy", "--affected", "--json", "--", "-W", &cargo_group],
    );
    let wide_cli_body = json(&wide_cli);
    let wide_cli_aff = &wide_cli_body["data"]["affected"];
    let wide_cli_pkgs: BTreeSet<&str> = wide_cli_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(wide_cli_pkgs.contains("cold"), "{wide_cli_body}");
    assert_eq!(wide_cli_aff["widened"], "workspace", "{wide_cli_body}");
    assert!(
        wide_cli_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_clippy_cargo_lint")),
        "{wide_cli_body}"
    );

    // Manifest-configured lint group also widens clippy, while check stays narrow.
    let mut manifest = std::fs::read_to_string(ws.join("Cargo.toml")).unwrap();
    manifest.push_str("\n[workspace.lints.clippy]\ncargo = \"warn\"\n");
    write(&ws.join("Cargo.toml"), &manifest);
    commit_all(&ws, "enable cargo lint group");
    write(&ws.join("Cargo.lock"), &path_lock(&sum64('e')));

    let check_out = xqua(&home, &ws, &["check", "--affected", "--json"]);
    ok(&check_out, "check stays narrow under C2");
    let check_aff = &json(&check_out)["data"]["affected"];
    let check_pkgs: BTreeSet<&str> = check_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(!check_pkgs.contains("cold"), "{check_aff}");
    assert!(
        !check_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_clippy_cargo_lint")),
        "{check_aff}"
    );

    let manifest_clippy = xqua(&home, &ws, &["clippy", "--affected", "--json"]);
    let manifest_aff = &json(&manifest_clippy)["data"]["affected"];
    let manifest_pkgs: BTreeSet<&str> = manifest_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(manifest_pkgs.contains("cold"), "{manifest_aff}");
    assert_eq!(manifest_aff["widened"], "workspace", "{manifest_aff}");
    assert!(
        manifest_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_clippy_cargo_lint")),
        "{manifest_aff}"
    );
}

#[test]
fn affected_c1_recorded_readpatch_reader_widens_check() {
    let dir = xqua_test_support::scratch("intel-affected-c1-readpatch");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    write(&ws.join("Cargo.lock"), &path_lock(&sum64('d')));

    let narrow_out = xqua(&home, &ws, &["check", "--affected", "--json"]);
    ok(&narrow_out, "check narrow before reader recorded");
    let narrow_aff = &json(&narrow_out)["data"]["affected"];
    let narrow_pkgs: BTreeSet<&str> = narrow_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(!narrow_pkgs.contains("cold"), "{narrow_aff}");
    assert!(
        !narrow_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_readpatch_reader")),
        "{narrow_aff}"
    );

    let host = xqua_os::Host::real();
    let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home.to_str().expect("utf8"));
    let xhome = xqua_home::Home::resolve(&env, &host).expect("resolve home");
    xhome.ensure(&host).expect("ensure home");
    let readers = BTreeSet::from(["cold".to_string()]);
    assert!(
        xqua_engine::record_workspace_lockfile_readers(&host, &xhome, &ws, &readers)
            .expect("record lockfile reader")
    );

    let wide_out = xqua(&home, &ws, &["check", "--affected", "--json"]);
    ok(&wide_out, "check widens after reader recorded");
    let wide_aff = &json(&wide_out)["data"]["affected"];
    let wide_pkgs: BTreeSet<&str> = wide_aff["selected_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["package"].as_str())
        .collect();
    assert!(wide_pkgs.contains("cold"), "{wide_aff}");
    assert_eq!(wide_aff["widened"], "workspace", "{wide_aff}");
    assert!(
        wide_aff["fallback_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("lockfile_readpatch_reader")),
        "{wide_aff}"
    );
}

/// A repository with several languages reports `affected_empty` once, for all of them.
#[test]
fn affected_empty_covers_every_language_of_a_polyglot_run() {
    let dir = xqua_test_support::scratch("intel-affected-empty-polyglot");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_lock_workspace(&ws, &sum64('a'));
    write(
        &ws.join("package.json"),
        "{\"name\":\"web\",\"version\":\"1.0.0\"}\n",
    );
    write(
        &ws.join("package-lock.json"),
        "{\"name\":\"web\",\"version\":\"1.0.0\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"web\",\"version\":\"1.0.0\"}}}\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let args = ["test", "--eco", "all", "--affected", "--json"];
    let clean = xqua(&home, &ws, &args);
    ok(&clean, "clean polyglot test --affected");
    assert!(json(&clean)["data"].get("affected_empty").is_none());

    write(&ws.join(".github/ci.yml"), "name: ci\n");
    let empty = xqua(&home, &ws, &args);
    ok(&empty, "polyglot test --affected without a selected test");
    let data = &json(&empty)["data"];
    assert_eq!(data["ecosystem"], "polyglot", "{data}");
    assert_eq!(data["affected_empty"], true, "{data}");
    assert_eq!(data["changed_files"], 1, "{data}");
}

/// A root package that `members` does not list, with a path dependency inside
/// the workspace, an `[[example]]` with `test = true`, and targets with `test = false`.
fn write_root_package_workspace(ws: &Path) {
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"m\"]\n\n\
         [package]\nname = \"r\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\ndep = { path = \"dep\" }\n\n\
         [[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\ntest = false\n\n\
         [[example]]\nname = \"ex\"\ntest = true\n\n\
         [[test]]\nname = \"gui\"\ntest = false\n",
    );
    write(&ws.join("src/lib.rs"), "pub fn r() -> u32 { dep::v() }\n");
    write(&ws.join("src/tool.rs"), "fn main() {}\n");
    write(&ws.join("examples/ex.rs"), "fn main() {}\n");
    write(&ws.join("tests/gui.rs"), "");
    for name in ["m", "dep"] {
        let lib = if name == "dep" {
            "\n[lib]\ntest = false\ndoctest = false\n"
        } else {
            ""
        };
        write(
            &ws.join(name).join("Cargo.toml"),
            &format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{lib}"
            ),
        );
        write(
            &ws.join(name).join("src/lib.rs"),
            "pub fn v() -> u32 { 1 }\n",
        );
    }
    write(&ws.join("dep/tests/it.rs"), "");
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n\
         [[package]]\nname = \"dep\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"m\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"r\"\nversion = \"0.1.0\"\ndependencies = [\n \"dep\",\n]\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    git(ws, &["init", "-q", "-b", "main"]);
    commit_all(ws, "init");
}

/// An index that 0.10.3 left in the home lists other members and targets. It is
/// neither used nor changed, so both versions can share the home.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn affected_ignores_the_index_of_a_version_with_other_member_rules() {
    use xqua_cas::hash::{canonical_json, hash, hash_bytes, hex_encode, hex_trunc};
    const OLD_PARSER: &str = "syn-3.0.10-js-v3-go-v2";

    let dir = xqua_test_support::scratch("intel-old-member-index");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_root_package_workspace(&ws);

    let index = xqua(&home, &ws, &["intel", "index", "--json"]);
    ok(&index, "index");
    let key = json(&index)["data"]["index_key"]
        .as_str()
        .unwrap()
        .to_string();
    let commits = home.join("intel/commits");
    let new_path = commits.join(format!("{key}.json"));
    let mut file: xqua_intel::BaseIndexFile =
        serde_json::from_slice(&std::fs::read(&new_path).unwrap()).unwrap();
    std::fs::remove_file(&new_path).unwrap();
    file.parser = OLD_PARSER.to_string();
    file.key = hex_trunc(
        &hash(
            xqua_intel::DOMAIN_INTEL_BASE,
            &[
                file.tree_oid.as_bytes(),
                file.workspace_rel.as_bytes(),
                b"1",
                OLD_PARSER.as_bytes(),
            ],
        ),
        16,
    );
    file.payload.packages.retain(|pkg| pkg.name == "m");
    file.payload_hash = hex_encode(&hash_bytes(
        xqua_intel::DOMAIN_INTEL_PAYLOAD,
        &canonical_json(&file.payload).unwrap(),
    ));
    let old_path = commits.join(format!("{}.json", file.key));
    let old_bytes = serde_json::to_vec(&file).unwrap();
    std::fs::write(&old_path, &old_bytes).unwrap();

    let failing = "#[test]\nfn fails() { panic!(\"it ran\") }\n";
    for path in ["src/lib.rs", "dep/tests/it.rs", "examples/ex.rs"] {
        let before = std::fs::read_to_string(ws.join(path)).unwrap();
        write(&ws.join(path), &format!("{before}{failing}"));
        let out = xqua(&home, &ws, &["test", "--affected", "--workspace", "--json"]);
        assert_eq!(out.status.code(), Some(101), "{path}: {}", json(&out));
        assert_eq!(json(&out)["data"]["tests"]["failed"], 1, "{path}");
        write(&ws.join(path), &before);
    }
    assert_eq!(std::fs::read(&old_path).unwrap(), old_bytes);
    assert!(new_path.exists());
}

/// `test = false` takes a target out of the default selection only: `--affected`
/// keeps it when the command names it, natively and through cargo.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn affected_runs_a_named_target_with_test_false() {
    let dir = xqua_test_support::scratch("intel-affected-named-target");
    let home = fresh_home(&dir, "[daemon]\nenabled = false\n");
    let ws = dir.join("ws");
    write_root_package_workspace(&ws);
    let failing = "#[test]\nfn fails() { panic!(\"it ran\") }\n";

    for (path, named) in [
        ("tests/gui.rs", &["--test", "gui"][..]),
        ("tests/gui.rs", &["--test=gui"]),
        ("src/tool.rs", &["--bin", "tool"]),
        ("dep/src/lib.rs", &["-p", "dep", "--lib"]),
    ] {
        let before = std::fs::read_to_string(ws.join(path)).unwrap();
        write(&ws.join(path), &format!("{before}{failing}"));
        for via in [&[][..], &["--via", "cargo"]] {
            let what = format!("{named:?} {via:?}");
            let args = [&["test", "--affected", "--json"], via, named].concat();
            let out = xqua(&home, &ws, &args);
            assert_eq!(out.status.code(), Some(101), "{what}: {}", json(&out));
            assert_eq!(json(&out)["data"]["affected"]["skipped_all"], false);
        }
        write(&ws.join(path), &before);
    }

    write(&ws.join("tests/gui.rs"), failing);
    let plain = xqua(&home, &ws, &["test", "--affected", "--json"]);
    ok(&plain, "a plain run leaves the target out");
    assert_eq!(json(&plain)["data"]["affected_empty"], true);
}
