//! End-to-end integration tests for diagnostic cascade compression,
//! `TestFailureDiff` extraction, warm `.diag` replay, and transactional
//! `xqua fix --machine-applicable`.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use serde_json::Value;

mod common;

use common::{commit_all, git, json_out, ok_json, write, xqua};

const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

fn ok_data(output: &Output, what: &str) -> Value {
    ok_json(output, what)["data"].clone()
}

/// Whether every field of `part` has the same value in `full`.
fn contains(full: &Value, part: &Value) -> bool {
    match (full, part) {
        (Value::Object(full), Value::Object(part)) => part
            .iter()
            .all(|(name, value)| full.get(name).is_some_and(|full| contains(full, value))),
        (Value::Array(full), Value::Array(part)) => {
            full.len() == part.len() && full.iter().zip(part).all(|(f, p)| contains(f, p))
        }
        _ => full == part,
    }
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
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

fn make_two_crate_repo(root: &Path, name: &str) -> PathBuf {
    let ws = root.join(name);
    write(
        &ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\", \"b\"]\n",
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write(
        &ws.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha() -> i32 {\n    42\n}\n",
    );
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\na = { path = \"../a\" }\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn beta() -> i32 {\n    a::alpha() + 1\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n",
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "initial");
    ws
}

#[test]
fn test_check_and_clippy_compressed_diagnostics() {
    let dir = xqua_test_support::scratch("diag-compress");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");

    // 1. Emit >3 E0308 cascade errors BEFORE a later root E0425 error, plus a warning shared across lib and lib-test.
    write(
        &ws.join("a/src/lib.rs"),
        "\
pub fn warn_once() {
    let unused_shared = 1;
}
pub fn c1() -> i32 { \"1\" }
pub fn c2() -> i32 { \"2\" }
pub fn c3() -> i32 { \"3\" }
pub fn c4() -> i32 { \"4\" }
pub fn c5() -> i32 { \"5\" }
pub fn root_err() -> i32 { missing_symbol_xyz }
",
    );

    let out = xqua(&home, &ws, &["check", "-p", "a", "--all-targets", "--json"]);
    assert_eq!(out.status.code(), Some(101));
    let env = json_out(&out);
    assert_eq!(env["ok"], false);
    let diag = &env["data"]["diagnostics"];

    let total_raw = diag["total_raw"].as_u64().unwrap();
    let errors = diag["errors"].as_u64().unwrap();
    let warnings = diag["warnings"].as_u64().unwrap();
    let deduplicated = diag["deduplicated"].as_u64().unwrap();
    let suppressed_cascade = diag["suppressed_cascade"].as_u64().unwrap();

    assert_eq!(
        total_raw,
        errors + warnings + deduplicated,
        "conservation failed: {diag}"
    );
    assert!(
        deduplicated >= 1,
        "expected dedup across lib + lib-test: {diag}"
    );
    assert!(
        suppressed_cascade >= 2,
        "expected >3 E0308 cascade collapse: {diag}"
    );
    assert_eq!(env["data"]["receipt"]["diagnostics"], *diag);

    let items = diag["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert_eq!(
        items[0]["code"].as_str(),
        Some("E0425"),
        "expected root E0425 ranked before E0308 cascades: {items:?}"
    );
    for item in items {
        let msg = item["primary_message"].as_str().unwrap();
        assert!(!msg.starts_with("aborting due to "), "noise leaked: {msg}");
        assert!(
            !msg.starts_with("For more information about "),
            "noise leaked: {msg}"
        );
        assert!(!msg.ends_with("warnings emitted"), "noise leaked: {msg}");
    }
    assert!(
        items
            .iter()
            .any(|i| i["duplicate_count"].as_u64().unwrap_or(0) >= 2),
        "expected duplicate_count >= 2 across lib and lib-test: {items:?}"
    );

    // 2. Clippy compressed diagnostic with MachineApplicable suggestion.
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha() -> bool {\n    let x = true;\n    if x == true { true } else { false }\n}\n",
    );
    let clip_out = xqua(&home, &ws, &["clippy", "-p", "a", "--json"]);
    let clip_data = ok_data(&clip_out, "clippy");
    let clip_diag = &clip_data["diagnostics"];
    assert_eq!(clip_diag["errors"], 0);
    assert!(clip_diag["warnings"].as_u64().unwrap() >= 1);
    assert!(clip_diag["machine_applicable_fixes"].as_u64().unwrap() >= 1);
    assert!(clip_diag["items"].as_array().unwrap().iter().any(|i| {
        i["code"]
            .as_str()
            .is_some_and(|c| c.starts_with("clippy::"))
    }));
}

#[test]
fn test_failure_context_sealed_on_failing_test_only() {
    let dir = xqua_test_support::scratch("diag-failure-context");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");

    let pass = ok_data(&xqua(&home, &ws, &["test", "--json"]), "passing test");
    assert!(pass.get("failure_context").is_none(), "{pass}");

    for (args, code) in [
        (
            &["check", "--context-budget-bytes", "4096", "--json"][..],
            "test.unsupported_context_flag",
        ),
        (
            &["build", "--no-failure-context", "--json"][..],
            "test.unsupported_context_flag",
        ),
        (
            &["test", "--context-budget-bytes", "512", "--json"][..],
            "test.bad_context_budget",
        ),
        (
            &["test", "--context-budget-bytes=abc", "--json"][..],
            "test.bad_context_budget",
        ),
    ] {
        let out = xqua(&home, &ws, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(json_out(&out)["error"]["code"], code, "{args:?}");
    }

    write(
        &ws.join("a/src/lib.rs"),
        "\
pub fn alpha() -> i32 {
    42
}

#[cfg(test)]
mod tests {
    #[test]
    fn eq_fail() {
        assert_eq!(super::alpha(), 99);
    }
}
",
    );
    let fail = xqua(
        &home,
        &ws,
        &[
            "test",
            "-p",
            "a",
            "--context-budget-bytes",
            "4096",
            "--json",
        ],
    );
    assert_eq!(fail.status.code(), Some(101));
    let data = json_out(&fail)["data"].clone();
    let context = &data["failure_context"];
    assert_eq!(context["status"], "ok", "{context}");
    assert_eq!(context["budget_bytes"], 4096);
    assert!(context["used_bytes"].as_u64().unwrap() <= 4096);
    let frames = context["frames"].as_array().unwrap();
    assert!(
        frames.iter().any(|frame| frame["file"] == "a/src/lib.rs"
            && frame["test"]
                .as_str()
                .is_some_and(|t| t.contains("eq_fail"))),
        "{context}"
    );

    let id = data["evidence"]
        .as_str()
        .expect("failing test seals evidence");
    let shown = ok_data(
        &xqua(&home, &ws, &["evidence", "show", id, "--json"]),
        "show",
    );
    // The evidence has all fields, the output leaves out what it says elsewhere.
    let sealed = &shown["body"]["body"]["failure_context"];
    assert!(contains(sealed, context), "{sealed} {context}");
    assert_eq!(
        sealed["frames"][0]["message"],
        data["diagnostics"]["items"][0]["primary_message"]
    );

    let quiet = xqua(
        &home,
        &ws,
        &["test", "-p", "a", "--no-failure-context", "--json"],
    );
    assert_eq!(quiet.status.code(), Some(101));
    let quiet_data = json_out(&quiet)["data"].clone();
    assert!(quiet_data.get("failure_context").is_none(), "{quiet_data}");
}

/// A failing test in the unit tests, in `tests/`, and in the documentation:
/// `--json` is short and has all that is needed to fix it.
#[test]
fn test_failing_test_output_is_short_and_complete() {
    let dir = xqua_test_support::scratch("diag-short-failure");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");
    let unit = "\
pub fn alpha() -> i32 {
    42
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_fails() {
        assert_eq!(super::alpha(), 99, \"wrong price\");
    }
}
";
    let integration = "\
#[test]
fn it_fails() {
    assert_eq!(a::alpha(), 98);
}
";
    let doc = "\
/// The answer.
///
/// ```
/// assert_eq!(a::alpha(), 97);
/// ```
pub fn alpha() -> i32 {
    42
}
";
    let plain = "pub fn alpha() -> i32 {\n    42\n}\n";
    // The limits are for `data` without `receipt`, and for `receipt`.
    for (lib, test, args, name, place, message, right, limits) in [
        (
            unit,
            "",
            "--lib",
            "tests::unit_fails",
            "a/src/lib.rs:9:9",
            "assertion `left == right` failed: wrong price",
            "99",
            [1_550, 800],
        ),
        (
            plain,
            integration,
            "--tests",
            "it_fails",
            "a/tests/it.rs:3:5",
            "assertion `left == right` failed",
            "98",
            [1_700, 1_000],
        ),
        (
            doc,
            "",
            "--doc",
            "a/src/lib.rs - alpha (line 3)",
            "a/src/lib.rs:",
            "assertion `left == right` failed",
            "97",
            [1_550, 600],
        ),
    ] {
        write(&ws.join("a/src/lib.rs"), lib);
        write(&ws.join("a/tests/it.rs"), test);
        let out = xqua(&home, &ws, &["test", "-p", "a", args, "--json"]);
        assert_eq!(out.status.code(), Some(101), "{args}");
        let mut data = json_out(&out)["data"].clone();

        let item = &data["diagnostics"]["items"][0];
        let diff = &item["test_diff"];
        assert_eq!(item["primary_message"], message, "{data}");
        assert_eq!(diff["test"], name, "{data}");
        let at = diff["panic_location"].as_str().expect("place");
        assert!(at.starts_with(place), "{at}");
        assert_eq!([&diff["left"], &diff["right"]], ["42", right], "{data}");
        let frame = &data["failure_context"]["frames"][0];
        assert_eq!(frame["test"], name, "{data}");
        assert_eq!([&frame["left"], &frame["right"]], ["42", right], "{data}");
        if args != "--doc" {
            let code = frame["content"].as_str().expect("code");
            assert!(code.contains(right), "{code}");
            assert_eq!(frame["callees"][0]["qualified_name"], "alpha", "{data}");
        }

        // The receipt file is complete.
        let path = data["receipt_path"].as_str().expect("receipt path");
        let stored: Value =
            serde_json::from_slice(&std::fs::read(path).expect("receipt")).expect("JSON");
        assert_eq!(
            stored["diagnostics"]["items"][0]["test_diff"]["message"],
            message
        );
        assert!(stored["units"][0]["key"].is_string(), "{stored}");

        // Without the paths, whose length depends on the machine.
        let mut receipt = data["receipt"].take();
        for unit in receipt["units"].as_array_mut().expect("units") {
            unit.as_object_mut().expect("unit").remove("shared_reject");
        }
        for name in ["receipt", "receipt_path", "target_dir"] {
            data.as_object_mut().expect("data").remove(name);
        }
        for suite in data["tests"]["suite_reports"]
            .as_array_mut()
            .expect("suites")
        {
            let suite = suite.as_object_mut().expect("suite");
            suite.remove("withheld_reason");
        }
        for (part, limit) in [&data, &receipt].into_iter().zip(limits) {
            let len = part.to_string().len();
            assert!(len <= limit, "{args}: {len} > {limit}: {part}");
        }
    }
}

#[test]
fn test_test_failure_diffs_parallel_sequential_and_doctest() {
    let dir = xqua_test_support::scratch("diag-test-diffs");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");

    write(
        &ws.join("a/src/lib.rs"),
        "\
/// ```
/// assert_eq!(a::alpha(), 99);
/// ```
pub fn alpha() -> i32 {
    42
}

#[cfg(test)]
mod tests {
    #[test]
    fn eq_fail() {
        assert_eq!(super::alpha(), 99);
    }

    #[test]
    fn custom_fail() {
        panic!(\"custom boom message\");
    }
}
",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "\
pub fn beta() -> i32 {
    a::alpha() + 1
}

#[cfg(test)]
mod tests {
    #[test]
    fn b_eq_fail() {
        assert_eq!(super::beta(), 100);
    }
}
",
    );

    // 1. Parallel execution (--no-fail-fast so both a and b suites report).
    let par = xqua(&home, &ws, &["test", "--no-fail-fast", "--json"]);
    assert_eq!(par.status.code(), Some(101));
    let par_env = json_out(&par);
    let par_data = &par_env["data"];
    assert_eq!(par_data["tests"]["failed"], 3);
    let par_items = par_data["diagnostics"]["items"].as_array().unwrap();
    let eq_item = par_items
        .iter()
        .find(|i| {
            i.get("test_diff")
                .and_then(|d| d["test"].as_str())
                .is_some_and(|t| t.contains("eq_fail"))
        })
        .expect("expected eq_fail TestFailureDiff in parallel mode");
    assert_eq!(eq_item["test_diff"]["left"], "42");
    assert_eq!(eq_item["test_diff"]["right"], "99");
    assert!(
        eq_item["test_diff"]["panic_location"]
            .as_str()
            .is_some_and(|loc| loc.contains("a/src/lib.rs"))
    );

    // 2. Sequential execution (--sequential --no-fail-fast).
    let seq = xqua(
        &home,
        &ws,
        &["test", "--sequential", "--no-fail-fast", "--json"],
    );
    assert_eq!(seq.status.code(), Some(101));
    let seq_data = json_out(&seq)["data"].clone();
    assert_eq!(seq_data["tests"]["failed"], 3);
    assert!(
        seq_data["diagnostics"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["test_diff"]["test"] == "tests::b_eq_fail"
                && i["test_diff"]["left"] == "43"
                && i["test_diff"]["right"] == "100")
    );

    // 3. Doctest failure (--doc).
    let doc = xqua(&home, &ws, &["test", "-p", "a", "--doc", "--json"]);
    assert_eq!(doc.status.code(), Some(101));
    let doc_data = json_out(&doc)["data"].clone();
    assert_eq!(doc_data["tests"]["doctests_failed"], 1);
    let doc_items = doc_data["diagnostics"]["items"].as_array().unwrap();
    assert!(
        doc_items.iter().any(|i| {
            i.get("test_diff").is_some_and(|d| {
                d["suite"].as_str().is_some_and(|s| s.contains("doctest"))
                    && d["left"] == "42"
                    && d["right"] == "99"
            })
        }),
        "expected doctest TestFailureDiff: {doc_items:?}"
    );
}

#[test]
fn test_fix_dry_run_apply_clippy_affected_and_r10() {
    let dir = xqua_test_support::scratch("fix-e2e-flow");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");
    // Make `b` independent of `a` so editing `b` under `--affected` does not compile `a`.
    write(
        &ws.join("b/Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn beta() -> i32 {\n    43\n}\n",
    );
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\n",
    );
    commit_all(&ws, "independent crates");

    // 1. Flag validation: --base without --affected, bad -p.
    let bad_base = xqua(&home, &ws, &["fix", "--base", "HEAD", "--json"]);
    assert_eq!(bad_base.status.code(), Some(1));
    assert_eq!(
        json_out(&bad_base)["error"]["code"],
        "intel.base_requires_affected"
    );
    let bad_pkg = xqua(&home, &ws, &["fix", "-p", "", "--json"]);
    assert_eq!(bad_pkg.status.code(), Some(1));
    assert_eq!(json_out(&bad_pkg)["error"]["code"], "fix.bad_arg");

    // 2. R10 empty selection on clean repo with --affected.
    let clean_aff = xqua(
        &home,
        &ws,
        &["fix", "--machine-applicable", "--affected", "--json"],
    );
    let clean_data = ok_data(&clean_aff, "fix affected clean");
    assert_eq!(clean_data["iterations"], 0);
    assert_eq!(clean_data["fixes_applied"], 0);
    assert_eq!(clean_data["affected"]["skipped_all"], true);

    // 3. Multi-file / multi-edit fix with --dry-run, then apply.
    let a_dirty = "\
pub fn alpha() -> i32 {
    let first_unused = 1;
    let second_unused = 2;
    42
}
";
    let b_dirty = "\
pub fn beta() -> i32 {
    let b_unused = 3;
    43
}
";
    write(&ws.join("a/src/lib.rs"), a_dirty);
    write(&ws.join("b/src/lib.rs"), b_dirty);

    let dry = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--workspace",
            "--dry-run",
            "--json",
        ],
    );
    let dry_data = ok_data(&dry, "fix dry-run");
    assert_eq!(dry_data["dry_run"], true);
    assert!(dry_data["planned_fixes"].as_u64().unwrap() >= 3);
    assert_eq!(
        dry_data["planned_files"],
        serde_json::json!(["a/src/lib.rs", "b/src/lib.rs"])
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("a/src/lib.rs")).unwrap(),
        a_dirty
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("b/src/lib.rs")).unwrap(),
        b_dirty
    );

    // 4. Commit `a_dirty`, then make an uncommitted edit ONLY in `b/src/lib.rs` so `--affected`
    // fixes ONLY `b` and leaves `a`'s warning untouched.
    write(&ws.join("a/src/lib.rs"), a_dirty);
    write(
        &ws.join("b/src/lib.rs"),
        "pub fn beta() -> i32 {\n    43\n}\n",
    );
    commit_all(&ws, "clean b with warning a baseline");
    write(&ws.join("b/src/lib.rs"), b_dirty);
    let aff_b_only = xqua(
        &home,
        &ws,
        &["fix", "--machine-applicable", "--affected", "--json"],
    );
    let aff_b_data = ok_data(&aff_b_only, "fix affected b only");
    assert_eq!(aff_b_data["affected"]["skipped_all"], false);
    assert_eq!(
        aff_b_data["files_modified"],
        serde_json::json!(["b/src/lib.rs"])
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("a/src/lib.rs")).unwrap(),
        a_dirty,
        "unaffected crate a must stay untouched"
    );

    // 5. Full workspace fix converges to post_warnings == 0.
    let full_fix = xqua(
        &home,
        &ws,
        &["fix", "--machine-applicable", "--workspace", "--json"],
    );
    let full_data = ok_data(&full_fix, "fix workspace");
    assert_eq!(full_data["post_errors"], 0);
    assert_eq!(full_data["post_warnings"], 0);
    assert!(full_data["fixes_applied"].as_u64().unwrap() >= 2);
    assert_eq!(
        full_data["files_modified"],
        serde_json::json!(["a/src/lib.rs"])
    );

    // 6. Clippy / lint fix (`--clippy` and canonical `--lint` with `--workspace --exclude`).
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha() -> bool {\n    let x = true;\n    x == true\n}\n",
    );
    let clip_fix = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--clippy",
            "-p",
            "a",
            "--json",
        ],
    );
    let clip_data = ok_data(&clip_fix, "fix clippy");
    assert!(clip_data["fixes_applied"].as_u64().unwrap() >= 1);
    assert_eq!(clip_data["post_warnings"], 0);
    assert_eq!(clip_data["lint"], true);
    assert_eq!(clip_data["clippy"], true);

    let b_lint_dirty = "pub fn beta() -> bool {\n    let y = true;\n    y == true\n}\n";
    write(
        &ws.join("a/src/lib.rs"),
        "pub fn alpha() -> bool {\n    let x = true;\n    x == true\n}\n",
    );
    write(&ws.join("b/src/lib.rs"), b_lint_dirty);
    let lint_excl = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--lint",
            "--workspace",
            "--exclude",
            "b",
            "--json",
        ],
    );
    let lint_data = ok_data(&lint_excl, "fix --lint --workspace --exclude b");
    assert_eq!(lint_data["lint"], true);
    assert_eq!(lint_data["clippy"], true);
    assert!(lint_data["fixes_applied"].as_u64().unwrap() >= 1);
    assert_eq!(
        lint_data["files_modified"],
        serde_json::json!(["a/src/lib.rs"])
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("b/src/lib.rs")).unwrap(),
        b_lint_dirty
    );

    let bad_excl = xqua(
        &home,
        &ws,
        &["fix", "--machine-applicable", "--exclude", "b", "--json"],
    );
    assert_eq!(bad_excl.status.code(), Some(1));
    assert_eq!(
        json_out(&bad_excl)["error"]["code"],
        "build.exclude_requires_workspace"
    );

    // Verify fix.requested and fix.completed landed in EventLog.
    let ev = ok_data(&xqua(&home, &ws, &["events", "--json"]), "events");
    let kinds: Vec<&str> = ev["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"fix.requested"), "events: {kinds:?}");
    assert!(kinds.contains(&"fix.completed"), "events: {kinds:?}");
}

#[test]
fn test_fix_nested_root_xqua_toml_protected_symlink_and_rollback() {
    let dir = xqua_test_support::scratch("fix-r3-rb");
    let home = fresh_home(&dir, "home");
    let repo = dir.join("repo");

    // Nested repo: `repo/xqua.toml` at root, Cargo workspace at `repo/sub/Cargo.toml`.
    write(
        &repo.join("sub/Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
    );
    write(&repo.join(".gitignore"), "/sub/target\n/sub/xqua.lock\n");
    write(
        &repo.join("sub/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let protected_src = "pub fn prot() -> i32 {\n    let prot_unused = 1;\n    1\n}\n";
    let open_src = "mod prot;\nmod sym_mod;\npub fn open() -> i32 {\n    let open_unused = 2;\n    prot::prot() + sym_mod::sym_fn()\n}\n";
    write(&repo.join("sub/a/src/prot.rs"), protected_src);
    write(&repo.join("sub/a/src/lib.rs"), open_src);

    // In-workspace symlink target (readable under Landlock, still refused by `xqua fix` symlink check).
    let sym_target_src = "pub fn sym_fn() -> i32 {\n    let sym_unused = 9;\n    9\n}\n";
    write(&repo.join("sub/a/src/sym_target.rs"), sym_target_src);
    #[cfg(unix)]
    std::os::unix::fs::symlink("sym_target.rs", repo.join("sub/a/src/sym_mod.rs")).unwrap();

    write(
        &repo.join("sub/Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
    );
    write(
        &repo.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init nested");

    let repo_add = ok_data(
        &xqua(
            &home,
            &dir,
            &["repo", "add", repo.to_str().unwrap(), "--json"],
        ),
        "repo add",
    );
    let repo_id = repo_add["repo_id"].as_str().unwrap().to_string();

    let wsdir = dir.join("xws");
    ok_data(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                "nestedws",
                "--json",
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"nestedws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [scope]\nprotected = [\"sub/a/src/prot.rs\"]\n"
        ),
    );
    let sess = ok_data(
        &xqua(
            &home,
            &wsdir,
            &[
                "session",
                "new",
                "--workspace",
                "nestedws",
                "--slug",
                "s1",
                "--json",
            ],
        ),
        "session new",
    );
    let sess_id = sess["id"].as_str().unwrap().to_string();
    let wt = PathBuf::from(sess["repos"][0]["worktree"].as_str().unwrap());
    ok_data(
        &xqua(&home, &wt, &["session", "open", &sess_id, "--json"]),
        "session open",
    );
    // Verify symlink is present in session worktree.
    if !wt.join("sub/a/src/sym_mod.rs").exists() {
        #[cfg(unix)]
        std::os::unix::fs::symlink("sym_target.rs", wt.join("sub/a/src/sym_mod.rs")).unwrap();
    }

    // Run `xqua fix` inside `wt/sub` (nested Cargo workspace under `wt/xqua.toml` `[scope].protected`).
    let nested_cwd = wt.join("sub");
    let fix_out = xqua(
        &home,
        &nested_cwd,
        &["fix", "--in", &sess_id, "--machine-applicable", "--json"],
    );
    let fix_data = ok_data(&fix_out, "nested protected fix");
    assert!(
        fix_data["skipped_protected"].as_u64().unwrap() >= 1,
        "expected protected skip for sub/a/src/prot.rs: {fix_data}"
    );
    assert!(
        fix_data["skipped_invalid"].as_u64().unwrap() >= 1,
        "expected symlink skip for sym_mod.rs: {fix_data}"
    );
    assert_eq!(fix_data["fixes_applied"], 1, "{fix_data}");
    assert_eq!(
        fix_data["files_modified"],
        serde_json::json!(["a/src/lib.rs"])
    );
    assert_eq!(
        std::fs::read_to_string(wt.join("sub/a/src/prot.rs")).unwrap(),
        protected_src
    );
    assert_eq!(
        std::fs::read_to_string(wt.join("sub/a/src/sym_target.rs")).unwrap(),
        sym_target_src
    );
    assert!(
        std::fs::read_to_string(wt.join("sub/a/src/lib.rs"))
            .unwrap()
            .contains("_open_unused")
    );

    // Rollback E2E with real rustc: removing `;` passes typeck and unmasks 2 borrowck errors
    // (post_errors 2 > pre_errors 1) and preserves exact file bytes + Unix mode 0o750.
    let rollback_src = "\
pub fn bad() -> i32 {
    let s1 = String::new();
    drop(s1);
    drop(s1);
    let s2 = String::new();
    drop(s2);
    drop(s2);
    42;
}
";
    let lib_path = wt.join("sub/a/src/lib.rs");
    write(&lib_path, rollback_src);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    let rb_out = xqua(
        &home,
        &nested_cwd,
        &["fix", "--in", &sess_id, "--machine-applicable", "--json"],
    );
    assert_eq!(rb_out.status.code(), Some(2), "rb: {rb_out:?}");
    let rb_env = json_out(&rb_out);
    assert_eq!(rb_env["ok"], false);
    assert_eq!(rb_env["data"]["rolled_back"], true);
    assert_eq!(rb_env["data"]["rollback_reason"], "fix_introduced_errors");
    assert_eq!(rb_env["data"]["error_code"], "fix.rolled_back");
    assert_eq!(rb_env["data"]["pre_errors"], 1);
    assert_eq!(rb_env["data"]["post_errors"], 2);
    assert_eq!(rb_env["data"]["fixes_applied"], 0);
    assert_eq!(rb_env["data"]["files_modified"], serde_json::json!([]));
    assert_eq!(std::fs::read_to_string(&lib_path).unwrap(), rollback_src);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&lib_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
    }

    let ev = ok_data(&xqua(&home, &nested_cwd, &["events", "--json"]), "events");
    let kinds: Vec<&str> = ev["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"fix.rolled_back"), "events: {kinds:?}");

    // Non-session root/xqua.toml [scope].protected enforcement and fail-closed invalid xqua.toml.
    let direct_ws = make_two_crate_repo(&dir, "direct");
    let direct_prot = "pub fn alpha() -> i32 {\n    let prot_var = 1;\n    42\n}\n";
    let direct_open = "pub fn beta() -> i32 {\n    let open_var = 2;\n    a::alpha() + 1\n}\n";
    write(&direct_ws.join("a/src/lib.rs"), direct_prot);
    write(&direct_ws.join("b/src/lib.rs"), direct_open);
    write(
        &direct_ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"direct\"\nmembers = []\n\n[scope]\nprotected = [\"a/**\"]\n",
    );
    let direct_fix = ok_data(
        &xqua(
            &home,
            &direct_ws,
            &["fix", "--machine-applicable", "--workspace", "--json"],
        ),
        "direct root/xqua.toml protected",
    );
    assert!(
        direct_fix["skipped_protected"].as_u64().unwrap() >= 1,
        "{direct_fix}"
    );
    assert_eq!(direct_fix["fixes_applied"], 1, "{direct_fix}");
    assert_eq!(
        direct_fix["files_modified"],
        serde_json::json!(["b/src/lib.rs"])
    );
    assert_eq!(
        std::fs::read_to_string(direct_ws.join("a/src/lib.rs")).unwrap(),
        direct_prot
    );

    // Invalid root/xqua.toml must fail closed rather than silently skipping protection.
    write(&direct_ws.join("xqua.toml"), "[unknown_table]\nfoo = 1\n");
    let bad_toml = xqua(
        &home,
        &direct_ws,
        &["fix", "--machine-applicable", "--workspace", "--json"],
    );
    assert!(!bad_toml.status.success());
    assert_eq!(
        json_out(&bad_toml)["error"]["code"],
        "workspace.unknown_table"
    );
}

#[test]
fn test_warm_slot_matches_and_shared_hit_preserve_warning_diagnostics() {
    let dir = xqua_test_support::scratch("diag-warm-hits");
    let home = fresh_home(&dir, "home");
    let ws1 = make_two_crate_repo(&dir, "ws1");
    let ws2 = make_two_crate_repo(&dir, "ws2");

    let warn_src = "pub fn alpha() -> i32 {\n    let warn_preserved = 42;\n    42\n}\n";
    write(&ws1.join("a/src/lib.rs"), warn_src);
    write(&ws2.join("a/src/lib.rs"), warn_src);
    commit_all(&ws1, "warn");
    commit_all(&ws2, "warn");

    // 1. Cold check in ws1 publishes shared entry for `a` with non-empty `.diag`.
    let cold = ok_data(&xqua(&home, &ws1, &["check", "-p", "a", "--json"]), "cold");
    assert!(cold["executed"].as_u64().unwrap() >= 1);
    assert_eq!(cold["diagnostics"]["warnings"], 1);

    // 2. Settle & warm SlotMatches hit in ws1 must still surface the warning from `.diag`.
    settle();
    let _ = ok_data(&xqua(&home, &ws1, &["check", "-p", "a", "--json"]), "prime");
    settle();
    let warm = ok_data(&xqua(&home, &ws1, &["check", "-p", "a", "--json"]), "warm");
    assert_eq!(warm["executed"], 0);
    assert_eq!(warm["fresh"], 1);
    assert_eq!(
        warm["diagnostics"]["warnings"], 1,
        "warm SlotMatches must preserve warning diagnostics: {warm}"
    );

    // 3. Separate checkout `ws2` hitting SharedHit must still surface the warning from `.diag`.
    let shared = ok_data(
        &xqua(&home, &ws2, &["check", "-p", "a", "--json"]),
        "shared",
    );
    assert_eq!(shared["executed"], 0);
    assert!(
        shared["shared_hits"].as_u64().unwrap() >= 1,
        "expected SharedHit in ws2: {shared}"
    );
    assert_eq!(
        shared["diagnostics"]["warnings"], 1,
        "SharedHit must preserve warning diagnostics: {shared}"
    );
}

const RUFF_FIXABLE: &str = r#"[{"code":"F401","message":"os imported but unused","filename":"app.py","location":{"row":1,"column":8},"end_location":{"row":1,"column":10},"fix":{"applicability":"safe","message":"Remove unused import","edits":[{"content":"","location":{"row":1,"column":1},"end_location":{"row":2,"column":1}}]}}]"#;

fn exec_shim(path: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    write(path, body);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path.to_path_buf()
}

/// Python project at `py_root` whose pinned `ruff` offers one safe edit while
/// `import os` is present and prints `after_fix` (a shell snippet) afterwards.
fn python_project(home: &Path, ws: &Path, py_root: &Path, shims: &Path, after_fix: &str) {
    write(
        &py_root.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = []\n",
    );
    write(
        &py_root.join("uv.lock"),
        "version = 1\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n",
    );
    let app = py_root.join("app.py");
    write(&app, "import os\ndef answer():\n    return 1\n");
    let python = exec_shim(
        &shims.join("python.sh"),
        "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0 ;; esac\nexit 0\n",
    );
    let ruff = exec_shim(
        &shims.join("ruff.sh"),
        &format!(
            "#!/bin/sh\ncase \"$1\" in --version|-V) echo tool 1.0.0; exit 0 ;; esac\n\
             if grep -q '^import os$' '{}'; then\n  printf '%s' '{RUFF_FIXABLE}'\n  exit 1\nfi\n{after_fix}\n",
            app.display()
        ),
    );
    for (tool, shim) in [("python", &python), ("ruff", &ruff)] {
        ok_data(
            &xqua(
                home,
                ws,
                &[
                    "toolchain",
                    "resolve",
                    "--python",
                    "--tool",
                    tool,
                    "--path",
                    shim.to_str().expect("utf8"),
                    "--version",
                    "1.0.0",
                    "--json",
                ],
            ),
            tool,
        );
    }
}

#[test]
fn test_python_fix_applies_safe_ruff_edit_and_eco_flags() {
    let dir = xqua_test_support::scratch("fix-eco-python");
    let home = fresh_home(&dir, "home");
    let rust_ws = make_two_crate_repo(&dir, "rust");
    let missing = xqua(
        &home,
        &rust_ws,
        &["fix", "--machine-applicable", "--eco", "python", "--json"],
    );
    assert_eq!(json_out(&missing)["error"]["code"], "eco.not_workspace");

    let ws = dir.join("py");
    std::fs::create_dir_all(&ws).expect("ws");
    git(&ws, &["init", "-q", "-b", "main"]);
    python_project(&home, &ws, &ws, &dir, "echo '[]'\nexit 0");
    for (args, code) in [
        (&["--eco", "cobol"][..], "eco.unsupported_flag"),
        (&["--sandbox", "maybe"][..], "fmt.bad_sandbox"),
        (
            &["--eco", "python", "-p", "demo"][..],
            "eco.unsupported_flag",
        ),
        (
            &["--eco", "python", "--workspace"][..],
            "eco.unsupported_flag",
        ),
    ] {
        let mut argv = vec!["fix", "--machine-applicable", "--json"];
        argv.extend_from_slice(args);
        let out = xqua(&home, &ws, &argv);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(json_out(&out)["error"]["code"], code, "{args:?}");
    }

    let fixed = ok_data(
        &xqua(
            &home,
            &ws,
            &["fix", "--machine-applicable", "--sandbox", "off", "--json"],
        ),
        "python fix",
    );
    assert_eq!(fixed["ecosystem"], "python", "{fixed}");
    assert_eq!(fixed["rolled_back"], false);
    assert_eq!(fixed["fixes_applied"], 1, "{fixed}");
    assert_eq!(fixed["files_modified"], serde_json::json!(["app.py"]));
    assert_eq!(
        std::fs::read_to_string(ws.join("app.py")).unwrap(),
        "def answer():\n    return 1\n"
    );
}

#[test]
fn test_polyglot_fix_cross_ecosystem_atomic_rollback() {
    let dir = xqua_test_support::scratch("fix-eco-polyglot");
    let home = fresh_home(&dir, "home");
    let ws = make_two_crate_repo(&dir, "ws");
    let rust_dirty = "pub fn alpha() -> i32 {\n    let first_unused = 1;\n    42\n}\n";
    write(&ws.join("a/src/lib.rs"), rust_dirty);
    python_project(
        &home,
        &ws,
        &ws,
        &dir,
        "printf '%s' '[{\"code\":\"E1\",\"message\":\"one\",\"filename\":\"app.py\",\"location\":{\"row\":1,\"column\":1}},{\"code\":\"E2\",\"message\":\"two\",\"filename\":\"app.py\",\"location\":{\"row\":1,\"column\":1}}]'\nexit 1",
    );

    let out = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--eco",
            "all",
            "--sandbox",
            "off",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let data = json_out(&out)["data"].clone();
    assert_eq!(data["ecosystem"], "polyglot", "{data}");
    assert_eq!(data["rolled_back"], true);
    assert_eq!(data["error_code"], "fix.rolled_back");
    assert_eq!(data["files_modified"], serde_json::json!([]));
    assert_eq!(data["rust"]["ecosystem"], "rust");
    assert!(
        data["rust"]["fixes_applied"].as_u64().unwrap() >= 1,
        "{data}"
    );
    assert_eq!(data["rust"]["files_modified"], serde_json::json!([]));
    assert_eq!(data["python"]["rolled_back"], true);
    assert_eq!(
        std::fs::read_to_string(ws.join("a/src/lib.rs")).unwrap(),
        rust_dirty,
        "rust edit from the earlier phase must be rolled back"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("app.py")).unwrap(),
        "import os\ndef answer():\n    return 1\n"
    );

    let affected_all = xqua(
        &home,
        &ws,
        &[
            "fix",
            "--machine-applicable",
            "--affected",
            "--eco",
            "all",
            "--json",
        ],
    );
    assert_eq!(
        json_out(&affected_all)["error"]["code"],
        "eco.unsupported_flag"
    );
    let affected = ok_data(
        &xqua(
            &home,
            &ws,
            &[
                "fix",
                "--machine-applicable",
                "--affected",
                "--dry-run",
                "--json",
            ],
        ),
        "affected fix keeps the Rust-only selection",
    );
    assert_eq!(affected["ecosystem"], "rust", "{affected}");
}
