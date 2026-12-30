//! Cross-platform integration tests for `[laws]`, read-only session enforcement,
//! check-mutation & taint sentinels, and `xqua laws eval` / `history` / gates.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

fn xqua_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xqua")
}

fn run_xqua(home: &Path, dir: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(xqua_bin())
        .current_dir(dir)
        .env("XQUA_HOME", home)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC")
        .args(args)
        .output()
        .expect("run xqua");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| {
        serde_json::json!({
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

fn compile_metric_bin(dir: &Path) -> PathBuf {
    let src = dir.join("metric_tool.rs");
    let bin_name = if cfg!(windows) {
        "metric_tool.exe"
    } else {
        "metric_tool"
    };
    let bin = dir.join(bin_name);
    fs::write(
        &src,
        r#"
use std::fs;
fn main() {
    let val = fs::read_to_string("metric.txt").unwrap_or_else(|_| "0.5".to_string());
    println!("{{\"score\": {}}}", val.trim());
}
"#,
    )
    .expect("write metric_tool.rs");
    let status = Command::new("rustc")
        .current_dir(dir)
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("rustc metric_tool.rs");
    assert!(status.success(), "rustc failed");
    bin
}

#[test]
fn laws_session_sentinel_and_autoresearch_e2e() {
    let tmp_dir = xqua_test_support::scratch("laws-sentinel");
    let home = tmp_dir.join("home");
    let repo = tmp_dir.join("repo");
    let tools_dir = tmp_dir.join("tools");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("laws")).unwrap();
    fs::create_dir_all(&tools_dir).unwrap();

    let metric_bin = compile_metric_bin(&tools_dir);
    let metric_bin_str = metric_bin.to_string_lossy().replace('\\', "/");

    git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_add() {
        assert_eq!(add(1, 2), 3);
    }
}
"#,
    )
    .unwrap();
    fs::write(repo.join("laws/spec.md"), "# Immutable Law\n").unwrap();
    fs::write(repo.join("metric.txt"), "0.80").unwrap();
    fs::write(
        repo.join("xqua.toml"),
        format!(
            r#"[workspace]
schema = 1
name = "demo"
members = []

[sessions]
landing = "gated"

[gates]
required = ["laws-check"]

[[gates.checks]]
name = "laws-check"
argv = ["xqua", "laws", "check", "--json"]
sandbox = "auto"

[laws]
paths = ["laws/**"]
governed = ["src/**"]
taint = "deny"
check_mutation = "deny"

[laws.autoresearch]
metric_cmd = ["{metric_bin_str}"]
metric_key = "score"
direction = "higher"
baseline = "0.75"
min_delta = "0.02"
sandbox = "auto"
"#,
        ),
    )
    .unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);

    let (code, _, err) = run_xqua(&home, &repo, &["workspace", "init", "--json"]);
    assert_eq!(code, 0, "workspace init: {err}");
    let (code, _, err) = run_xqua(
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
    assert_eq!(code, 0, "workspace add: {err}");

    let (code, created, err) = run_xqua(
        &home,
        &repo,
        &[
            "session",
            "new",
            "--workspace",
            "demo",
            "--slug",
            "s1",
            "--json",
        ],
    );
    assert_eq!(code, 0, "session new: {err}");
    let sid = created["data"]["id"].as_str().expect("sid").to_string();
    let wt = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("wt"),
    );
    assert_eq!(created["data"]["law_globs"], serde_json::json!(["laws/**"]));

    let (code, _, err) = run_xqua(&home, &repo, &["session", "open", &sid, "--json"]);
    assert_eq!(code, 0, "session open: {err}");

    // 1. Clean check passes and seals a declared `xqua laws check` gate.
    let (code, check_res, err) = run_xqua(&home, &wt, &["laws", "check", "--json"]);
    assert_eq!(code, 0, "laws check pass: {err}");
    assert_eq!(check_res["data"]["verdict"], "pass");

    let (code, gate_run, err) = run_xqua(
        &home,
        &wt,
        &["run", "--in", &sid, "--gate", "laws-check", "--json"],
    );
    assert_eq!(code, 0, "run --gate laws-check: {err}");
    assert_eq!(gate_run["ok"], true);

    // 2. Autoresearch eval: 0.80 vs 0.75 (min_delta 0.02) -> keep + snapshot.
    let (code, eval1, err) = run_xqua(
        &home,
        &wt,
        &[
            "laws",
            "eval",
            "--in",
            &sid,
            "--snapshot-on-keep",
            "--label",
            "iter1",
            "--json",
        ],
    );
    assert_eq!(code, 0, "eval1 keep: {err}");
    assert_eq!(eval1["data"]["verdict"], "keep");
    assert_eq!(eval1["data"]["delta"], "0.05");
    assert!(eval1["data"]["snapshot_id"].is_string());

    // 3. Lower score 0.79 vs --compare-best (0.80) -> discard (exit 1).
    fs::write(wt.join("metric.txt"), "0.79").unwrap();
    let (code, eval2, _) = run_xqua(
        &home,
        &wt,
        &["laws", "eval", "--in", &sid, "--compare-best", "--json"],
    );
    assert_eq!(code, 1, "eval2 discard");
    assert_eq!(eval2["data"]["verdict"], "discard");

    let (code, hist, err) = run_xqua(&home, &wt, &["laws", "history", "--in", &sid, "--json"]);
    assert_eq!(code, 0, "laws history: {err}");
    assert_eq!(hist["data"]["total"], 2);

    // 4. Adding a new test does NOT trigger check_mutated.
    fs::write(
        wt.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_add() {
        assert_eq!(add(1, 2), 3);
    }
    #[test]
    fn test_add_extra() {
        assert_eq!(add(2, 2), 4);
    }
}
"#,
    )
    .unwrap();
    let (code, impact_ok, err) = run_xqua(&home, &wt, &["intel", "impact", "--json"]);
    assert_eq!(code, 0, "intel impact additive test: {err}");
    assert_eq!(impact_ok["data"]["check_mutated"]["triggered"], false);

    // 5. Removing a test triggers check_mutated and denies `laws check`.
    fs::write(
        wt.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {}
"#,
    )
    .unwrap();
    let (code, impact_bad, err) = run_xqua(&home, &wt, &["intel", "impact", "--json"]);
    assert_eq!(code, 0, "intel impact removed test: {err}");
    assert_eq!(impact_bad["data"]["check_mutated"]["triggered"], true);
    let (code, laws_cm_err, _) = run_xqua(&home, &wt, &["laws", "check", "--json"]);
    assert_eq!(code, 4);
    assert_eq!(laws_cm_err["error"]["code"], "laws.check_mutated");

    // 6. Taint in governed module denies `laws check`.
    fs::write(
        wt.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { unsafe { a + b } }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_add() { assert_eq!(add(1, 2), 3); }
}
"#,
    )
    .unwrap();
    let (code, laws_taint_err, _) = run_xqua(&home, &wt, &["laws", "check", "--json"]);
    assert_eq!(code, 4);
    assert_eq!(laws_taint_err["error"]["code"], "laws.taint_denied");

    // 7. Modifying a read-only law file fails `laws check` and `session gate` with `session.law_protected`.
    fs::write(
        wt.join("src/lib.rs"),
        r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_add() { assert_eq!(add(1, 2), 3); }
}
"#,
    )
    .unwrap();
    fs::write(wt.join("laws/spec.md"), "# Weakened Law\n").unwrap();
    let (code, laws_mod_err, _) = run_xqua(&home, &wt, &["laws", "check", "--json"]);
    assert_eq!(code, 4);
    assert_eq!(laws_mod_err["error"]["code"], "laws.law_modified");

    git(&wt, &["add", "laws/spec.md"]);
    git(&wt, &["commit", "-m", "mutate law"]);
    let (code, gate_err, _) = run_xqua(&home, &repo, &["session", "gate", &sid, "--json"]);
    assert_eq!(code, 4);
    assert!(
        matches!(
            gate_err["error"]["code"].as_str(),
            Some("session.law_protected" | "laws.law_modified")
        ),
        "unexpected gate error: {gate_err}"
    );
}
