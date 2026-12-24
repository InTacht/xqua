//! End-to-end tests for top-level `xqua init` and `xqua doctor` agentic checks.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn scratch(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn prepare_home(home: &Path) {
    fs::create_dir_all(home).expect("home dir");
    fs::write(
        home.join("config.toml"),
        "[daemon]\nenabled = false\n\n[gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n",
    )
    .expect("config");
}

fn run_xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("XQUA_NO_DAEMON", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .expect("run xqua")
}

fn git_init_and_commit(ws: &Path) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(ws)
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "initial commit"]);
}

fn write_rust_pkg(ws: &Path, workspace: bool) {
    if workspace {
        fs::create_dir_all(ws.join("crates/core/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            ws.join("crates/core/src/lib.rs"),
            "pub fn hello() -> u32 { 7 }\n",
        )
        .unwrap();
    } else {
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ping() -> u32 { 1 }\n").unwrap();
    }
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout not JSON ({e}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn find_check<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["data"]["checks"]
        .as_array()
        .expect("doctor checks")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("missing doctor check {name}: {doc}"))
}

#[test]
fn test_init_fresh_rust_git_repo_and_doctor_checks() {
    let dir = scratch("init-fresh-rust");
    let home = dir.join("home");
    prepare_home(&home);

    let ws = dir.join("my-rust-ws");
    write_rust_pkg(&ws, true);
    git_init_and_commit(&ws);

    let out = run_xqua(&home, &ws, &["init", "--json"]);
    assert_eq!(out.status.code(), Some(0), "init failed: {:?}", out);
    let doc = json_out(&out);
    assert_eq!(doc["command"], "init");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["workspace"], "my-rust-ws");
    assert_eq!(doc["data"]["registered"], true);
    assert_eq!(doc["data"]["stack"]["rust_cargo"], true);
    assert_eq!(doc["data"]["stack"]["rust_workspace"], true);
    assert_eq!(doc["data"]["intel"]["status"], "indexed");

    assert!(ws.join("xqua.toml").is_file());
    assert!(ws.join(".mcp.json").is_file());
    assert!(ws.join(".agents/rules/xqua.md").is_file());
    assert!(ws.join(".agents/skills/xqua/SKILL.md").is_file());
    assert!(ws.join("AGENTS.md").is_file());

    let toml_text = fs::read_to_string(ws.join("xqua.toml")).unwrap();
    assert!(toml_text.contains("--workspace"));
    assert!(!toml_text.contains('\u{2014}'));

    let mcp_json: Value = serde_json::from_slice(&fs::read(ws.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp_json["mcpServers"]["xqua"]["command"], "xqua");
    assert_eq!(
        mcp_json["mcpServers"]["xqua"]["args"],
        serde_json::json!(["mcp"])
    );

    // `--check` exits 0 with in_sync=true and fresh intel.
    let check_out = run_xqua(&home, &ws, &["init", "--check", "--json"]);
    assert_eq!(check_out.status.code(), Some(0));
    let check_doc = json_out(&check_out);
    assert_eq!(check_doc["ok"], true);
    assert_eq!(check_doc["data"]["in_sync"], true);
    assert_eq!(check_doc["data"]["intel"]["status"], "fresh");

    // `xqua doctor --json` inside ws reports agent_mcp, agent_rules, intel_index.
    let doc_out = run_xqua(&home, &ws, &["doctor", "--json"]);
    assert_eq!(doc_out.status.code(), Some(0));
    let doctor = json_out(&doc_out);
    assert_eq!(doctor["data"]["ok"], true);
    let mcp_check = find_check(&doctor, "agent_mcp");
    assert_eq!(mcp_check["ok"], true);
    assert!(mcp_check["detail"].as_str().unwrap().contains(".mcp.json"));
    let rules_check = find_check(&doctor, "agent_rules");
    assert_eq!(rules_check["ok"], true);
    assert!(
        rules_check["detail"]
            .as_str()
            .unwrap()
            .contains(".agents/rules/xqua.md")
    );
    let intel_check = find_check(&doctor, "intel_index");
    assert_eq!(intel_check["ok"], true);
    assert!(
        intel_check["detail"]
            .as_str()
            .unwrap()
            .starts_with("fresh ")
    );
}

#[test]
fn test_init_preserves_existing_files_autodetects_editors_and_is_idempotent() {
    let dir = scratch("init-preserve-editors");
    let home = dir.join("home");
    prepare_home(&home);
    let ws = dir.join("ws");
    write_rust_pkg(&ws, false);

    let custom_toml =
        "# Keep custom header\n[workspace]\nschema = 1\nname = \"custom\"\nmembers = []\n";
    fs::write(ws.join("xqua.toml"), custom_toml).unwrap();
    fs::write(
        ws.join(".mcp.json"),
        "{\n  \"mcpServers\": {\n    \"custom\": { \"command\": \"my-mcp\" }\n  },\n  \"keep\": 42\n}\n",
    )
    .unwrap();
    fs::write(
        ws.join("AGENTS.md"),
        "# Custom Repo Rules\n\nFollow repo conventions.\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join(".cursor")).unwrap();
    fs::create_dir_all(ws.join(".claude")).unwrap();
    fs::create_dir_all(ws.join(".vscode")).unwrap();
    fs::write(ws.join(".windsurfrules"), "Existing Windsurf guidance\n").unwrap();

    let first = run_xqua(&home, &ws, &["init", "--no-index", "--json"]);
    assert_eq!(first.status.code(), Some(0), "first init: {:?}", first);
    let first_doc = json_out(&first);
    assert_eq!(first_doc["data"]["workspace"], "custom");
    assert_eq!(
        fs::read_to_string(ws.join("xqua.toml")).unwrap(),
        custom_toml
    );

    let mcp: Value = serde_json::from_slice(&fs::read(ws.join(".mcp.json")).unwrap()).unwrap();
    assert_eq!(mcp["keep"], 42);
    assert_eq!(mcp["mcpServers"]["custom"]["command"], "my-mcp");
    assert_eq!(mcp["mcpServers"]["xqua"]["command"], "xqua");

    let vscode_mcp: Value =
        serde_json::from_slice(&fs::read(ws.join(".vscode/mcp.json")).unwrap()).unwrap();
    assert_eq!(vscode_mcp["servers"]["xqua"]["type"], "stdio");
    assert_eq!(vscode_mcp["servers"]["xqua"]["command"], "xqua");

    assert!(ws.join(".cursor/mcp.json").is_file());
    assert!(ws.join(".cursor/rules/xqua.mdc").is_file());
    assert!(ws.join(".claude/rules/xqua.md").is_file());
    assert!(ws.join("CLAUDE.md").is_file());
    assert!(ws.join(".github/copilot-instructions.md").is_file());

    let agents_md = fs::read_to_string(ws.join("AGENTS.md")).unwrap();
    assert!(agents_md.starts_with("# Custom Repo Rules\n\nFollow repo conventions.\n"));
    assert!(agents_md.contains("<!-- xqua:start -->"));
    assert!(agents_md.contains("<!-- xqua:end -->"));

    let windsurf = fs::read_to_string(ws.join(".windsurfrules")).unwrap();
    assert!(windsurf.starts_with("Existing Windsurf guidance\n"));
    assert!(windsurf.contains("<!-- xqua:start -->"));

    // Repeat invocation is strictly idempotent: every file is `unchanged`.
    let second = run_xqua(&home, &ws, &["init", "--no-index", "--json"]);
    assert_eq!(second.status.code(), Some(0));
    let second_doc = json_out(&second);
    let files = second_doc["data"]["files"].as_array().unwrap();
    assert!(!files.is_empty());
    for entry in files {
        assert_eq!(
            entry["status"], "unchanged",
            "expected unchanged on repeat init: {entry}"
        );
    }
}

#[test]
fn test_init_flags_explicit_no_agents_and_check_drift_exit_2() {
    let dir = scratch("init-flags-drift");
    let home = dir.join("home");
    prepare_home(&home);
    let ws = dir.join("ws");
    write_rust_pkg(&ws, false);

    // --no-agents (--skip-agents alias) + --no-index writes only xqua.toml.
    let ws_no = dir.join("ws-no");
    write_rust_pkg(&ws_no, false);
    let out_no = run_xqua(
        &home,
        &ws_no,
        &["init", "--skip-agents", "--no-index", "--json"],
    );
    assert_eq!(out_no.status.code(), Some(0));
    let doc_no = json_out(&out_no);
    assert_eq!(doc_no["data"]["intel"]["status"], "skipped");
    assert!(ws_no.join("xqua.toml").is_file());
    assert!(!ws_no.join(".mcp.json").exists());
    assert!(!ws_no.join("AGENTS.md").exists());

    // Explicit `--agents cursor,vscode` touches only cursor/vscode + xqua.toml.
    let out_exp = run_xqua(
        &home,
        &ws,
        &["init", "--agents", "cursor,vscode", "--no-index", "--json"],
    );
    assert_eq!(out_exp.status.code(), Some(0));
    assert!(ws.join(".cursor/mcp.json").is_file());
    assert!(ws.join(".vscode/mcp.json").is_file());
    assert!(!ws.join(".mcp.json").exists());
    assert!(!ws.join("AGENTS.md").exists());

    // Simulate drift in `.cursor/rules/xqua.mdc` -> `--check` exits 2 without writing.
    let rule_path = ws.join(".cursor/rules/xqua.mdc");
    fs::write(&rule_path, "stale\n").unwrap();
    let check_out = run_xqua(
        &home,
        &ws,
        &["init", "--agents", "cursor,vscode", "--check", "--json"],
    );
    assert_eq!(check_out.status.code(), Some(2));
    let check_doc = json_out(&check_out);
    assert_eq!(check_doc["ok"], false);
    assert_eq!(check_doc["data"]["in_sync"], false);
    assert!(
        check_doc["data"]["drift"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == ".cursor/rules/xqua.mdc")
    );
    assert_eq!(fs::read_to_string(&rule_path).unwrap(), "stale\n");

    // Invalid flags exit 1.
    let bad_target = run_xqua(&home, &ws, &["init", "--agents", "nonexistent", "--json"]);
    assert_eq!(bad_target.status.code(), Some(1));
    assert_eq!(json_out(&bad_target)["error"]["code"], "init.bad_agent");

    let conflict = run_xqua(
        &home,
        &ws,
        &["init", "--agents", "all", "--no-agents", "--json"],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert_eq!(
        json_out(&conflict)["error"]["code"],
        "init.conflicting_flags"
    );
}

#[test]
fn test_init_fail_closed_guards_leave_zero_writes() {
    let dir = scratch("init-guards");
    let home = dir.join("home");
    prepare_home(&home);

    // 1. Invalid JSON refuses cleanly before creating xqua.toml.
    let ws_json = dir.join("ws-bad-json");
    fs::create_dir_all(&ws_json).unwrap();
    fs::write(ws_json.join(".mcp.json"), "{not-json").unwrap();
    let out_json = run_xqua(&home, &ws_json, &["init", "--no-index", "--json"]);
    assert_eq!(out_json.status.code(), Some(2));
    assert_eq!(json_out(&out_json)["error"]["code"], "init.invalid_json");
    assert!(!ws_json.join("xqua.toml").exists());

    // 2. Malformed marker block refuses cleanly before creating xqua.toml.
    let ws_markers = dir.join("ws-bad-markers");
    fs::create_dir_all(&ws_markers).unwrap();
    fs::write(
        ws_markers.join("AGENTS.md"),
        "<!-- xqua:start -->\nunclosed\n",
    )
    .unwrap();
    let out_markers = run_xqua(&home, &ws_markers, &["init", "--no-index", "--json"]);
    assert_eq!(out_markers.status.code(), Some(2));
    assert_eq!(
        json_out(&out_markers)["error"]["code"],
        "init.malformed_markers"
    );
    assert!(!ws_markers.join("xqua.toml").exists());

    // 3. Symlink refusal (Unix).
    #[cfg(unix)]
    {
        let ws_sym = dir.join("ws-symlink");
        fs::create_dir_all(&ws_sym).unwrap();
        let outside = dir.join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, ws_sym.join(".mcp.json")).unwrap();
        let out_sym = run_xqua(&home, &ws_sym, &["init", "--no-index", "--json"]);
        assert_eq!(out_sym.status.code(), Some(2));
        assert_eq!(json_out(&out_sym)["error"]["code"], "init.symlink_refused");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "secret");
        assert!(!ws_sym.join("xqua.toml").exists());
    }
}

#[test]
fn test_init_coexists_with_loops_and_handles_generic_non_rust_dir() {
    let dir = scratch("init-loops-and-generic");
    let home = dir.join("home");
    prepare_home(&home);

    // Workspace with [loops].sha256 pinned skips strict_roots.
    let ws_loops = dir.join("ws-loops");
    fs::create_dir_all(&ws_loops).unwrap();
    let fake_hash = "a".repeat(64);
    fs::write(
        ws_loops.join("xqua.toml"),
        format!(
            "[workspace]\nschema = 1\nname = \"loops-ws\"\nmembers = []\n\n[loops]\nschema = 1\nname = \"team-pack\"\nsha256 = \"{fake_hash}\"\n"
        ),
    )
    .unwrap();
    let out_loops = run_xqua(
        &home,
        &ws_loops,
        &["init", "--agents", "all", "--no-index", "--json"],
    );
    assert_eq!(out_loops.status.code(), Some(0));
    let doc_loops = json_out(&out_loops);
    let skipped = doc_loops["data"]["skipped_loops_managed"]
        .as_array()
        .unwrap();
    assert!(skipped.iter().any(|v| v == ".agents/skills/xqua/SKILL.md"));
    assert!(skipped.iter().any(|v| v == ".cursor/rules/xqua.mdc"));
    assert!(ws_loops.join(".mcp.json").is_file());
    assert!(ws_loops.join(".agents/rules/xqua.md").is_file());
    assert!(!ws_loops.join(".agents/skills/xqua/SKILL.md").exists());

    // A directory with no Rust, JS, or Python markers skips intel.
    let ws_generic = dir.join("ws-generic");
    fs::create_dir_all(&ws_generic).unwrap();
    let out_gen = run_xqua(&home, &ws_generic, &["init", "--json"]);
    assert_eq!(out_gen.status.code(), Some(0));
    let doc_gen = json_out(&out_gen);
    assert_eq!(doc_gen["data"]["stack"]["rust_cargo"], false);
    assert_eq!(doc_gen["data"]["intel"]["status"], "skipped");
    assert_eq!(doc_gen["data"]["intel"]["reason"], "not_indexed");
    assert!(ws_generic.join("xqua.toml").is_file());
    assert!(ws_generic.join(".mcp.json").is_file());
}

#[test]
fn test_init_detects_pnpm_and_bun_lockfiles_and_package_manager() {
    let dir = scratch("init-js-pm");
    let home = dir.join("home");
    prepare_home(&home);

    // 1. pnpm-lock.yaml sets js_lock + js_package_manager = "pnpm" and protects lockfile.
    let ws_pnpm = dir.join("ws-pnpm");
    fs::create_dir_all(&ws_pnpm).unwrap();
    fs::write(
        ws_pnpm.join("package.json"),
        "{\"name\":\"pnpm-app\",\"private\":true}\n",
    )
    .unwrap();
    fs::write(ws_pnpm.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    let out_pnpm = run_xqua(&home, &ws_pnpm, &["init", "--no-index", "--json"]);
    assert_eq!(out_pnpm.status.code(), Some(0));
    let doc_pnpm = json_out(&out_pnpm);
    assert_eq!(doc_pnpm["data"]["stack"]["js_package"], true);
    assert_eq!(doc_pnpm["data"]["stack"]["js_lock"], true);
    assert_eq!(doc_pnpm["data"]["stack"]["js_package_manager"], "pnpm");
    let pnpm_toml = fs::read_to_string(ws_pnpm.join("xqua.toml")).unwrap();
    assert!(pnpm_toml.contains("\"pnpm-lock.yaml\""));
    assert!(pnpm_toml.contains("[js]\npackage_manager = \"pnpm\""));
    let check_pnpm = run_xqua(
        &home,
        &ws_pnpm,
        &["init", "--no-index", "--check", "--json"],
    );
    assert_eq!(check_pnpm.status.code(), Some(0));

    // 2. Text bun.lock sets js_lock + js_package_manager = "bun" and protects lockfile.
    let ws_bun = dir.join("ws-bun");
    fs::create_dir_all(&ws_bun).unwrap();
    fs::write(
        ws_bun.join("package.json"),
        "{\"name\":\"bun-app\",\"private\":true}\n",
    )
    .unwrap();
    fs::write(
        ws_bun.join("bun.lock"),
        "{\"lockfileVersion\":1,\"workspaces\":{},\"packages\":{}}\n",
    )
    .unwrap();
    let out_bun = run_xqua(&home, &ws_bun, &["init", "--no-index", "--json"]);
    assert_eq!(out_bun.status.code(), Some(0));
    let doc_bun = json_out(&out_bun);
    assert_eq!(doc_bun["data"]["stack"]["js_lock"], true);
    assert_eq!(doc_bun["data"]["stack"]["js_package_manager"], "bun");
    let bun_toml = fs::read_to_string(ws_bun.join("xqua.toml")).unwrap();
    assert!(bun_toml.contains("\"bun.lock\""));
    assert!(bun_toml.contains("[js]\npackage_manager = \"bun\""));
    let check_bun = run_xqua(&home, &ws_bun, &["init", "--no-index", "--check", "--json"]);
    assert_eq!(check_bun.status.code(), Some(0));

    // 3. Precedence: package-lock.json wins over pnpm-lock.yaml.
    let ws_both = dir.join("ws-both");
    fs::create_dir_all(&ws_both).unwrap();
    fs::write(
        ws_both.join("package.json"),
        "{\"name\":\"both-app\",\"private\":true}\n",
    )
    .unwrap();
    fs::write(ws_both.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::write(
        ws_both.join("package-lock.json"),
        "{\"name\":\"both-app\",\"lockfileVersion\":3,\"packages\":{}}\n",
    )
    .unwrap();
    let out_both = run_xqua(&home, &ws_both, &["init", "--no-index", "--json"]);
    assert_eq!(out_both.status.code(), Some(0));
    let doc_both = json_out(&out_both);
    assert_eq!(doc_both["data"]["stack"]["js_lock"], true);
    assert_eq!(doc_both["data"]["stack"]["js_package_manager"], "npm");
    let both_toml = fs::read_to_string(ws_both.join("xqua.toml")).unwrap();
    assert!(both_toml.contains("\"package-lock.json\""));
    assert!(both_toml.contains("[js]\npackage_manager = \"npm\""));

    // 4. Binary bun.lockb alone is not treated as a supported JS lockfile.
    let ws_lockb = dir.join("ws-lockb");
    fs::create_dir_all(&ws_lockb).unwrap();
    fs::write(
        ws_lockb.join("package.json"),
        "{\"name\":\"lockb-app\",\"private\":true}\n",
    )
    .unwrap();
    fs::write(ws_lockb.join("bun.lockb"), b"\x00\x01bun").unwrap();
    let out_lockb = run_xqua(&home, &ws_lockb, &["init", "--no-index", "--json"]);
    assert_eq!(out_lockb.status.code(), Some(0));
    let doc_lockb = json_out(&out_lockb);
    assert_eq!(doc_lockb["data"]["stack"]["js_lock"], false);
    assert!(
        doc_lockb["data"]["stack"]
            .get("js_package_manager")
            .is_none()
    );

    // 5. Lockless package.json packageManager field populates js_package_manager only.
    let ws_pm_field = dir.join("ws-pm-field");
    fs::create_dir_all(&ws_pm_field).unwrap();
    fs::write(
        ws_pm_field.join("package.json"),
        "{\"name\":\"pm-field\",\"packageManager\":\"pnpm@9.12.0\"}\n",
    )
    .unwrap();
    let out_pm = run_xqua(&home, &ws_pm_field, &["init", "--no-index", "--json"]);
    assert_eq!(out_pm.status.code(), Some(0));
    let doc_pm = json_out(&out_pm);
    assert_eq!(doc_pm["data"]["stack"]["js_lock"], false);
    assert_eq!(doc_pm["data"]["stack"]["js_package_manager"], "pnpm");
    let pm_toml = fs::read_to_string(ws_pm_field.join("xqua.toml")).unwrap();
    assert!(!pm_toml.contains("pnpm-lock.yaml"));
    assert!(pm_toml.contains("[js]\npackage_manager = \"pnpm\""));

    // 6. yarn.lock and deno.lock set js_lock + js_package_manager and protect lockfile.
    for (name, lockfile, body, expected_pm) in [
        ("ws-yarn", "yarn.lock", "# yarn lockfile v1\n", "yarn"),
        ("ws-deno", "deno.lock", "{\"version\":\"4\"}\n", "deno"),
    ] {
        let ws_extra = dir.join(name);
        fs::create_dir_all(&ws_extra).unwrap();
        fs::write(
            ws_extra.join("package.json"),
            "{\"name\":\"extra-app\",\"private\":true}\n",
        )
        .unwrap();
        fs::write(ws_extra.join(lockfile), body).unwrap();
        let out = run_xqua(&home, &ws_extra, &["init", "--no-index", "--json"]);
        assert_eq!(out.status.code(), Some(0));
        let doc = json_out(&out);
        assert_eq!(doc["data"]["stack"]["js_lock"], true);
        assert_eq!(doc["data"]["stack"]["js_package_manager"], expected_pm);
        let toml = fs::read_to_string(ws_extra.join("xqua.toml")).unwrap();
        assert!(toml.contains(&format!("\"{lockfile}\"")));
        assert!(toml.contains(&format!("[js]\npackage_manager = \"{expected_pm}\"")));
    }
}

#[test]
fn init_prints_working_entry_and_leaves_config() {
    let dir = scratch("init-grants");
    let home = dir.join("home");
    prepare_home(&home);
    let ws = dir.join("rust");
    write_rust_pkg(&ws, false);
    let config = home.join("config.toml");
    let before = fs::read_to_string(&config).unwrap();
    let args = ["init", "--no-agents", "--no-index"];
    let text = run_xqua(&home, &ws, &args);
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert_eq!(fs::read_to_string(&config).unwrap(), before);

    // Only a new file gets the note.
    let json_args = [&args[..], &["--json"]].concat();
    let again = json_out(&run_xqua(&home, &ws, &json_args));
    assert!(again["data"].get("grants_entry").is_none(), "{again}");
    fs::remove_file(ws.join("xqua.toml")).unwrap();
    let created = json_out(&run_xqua(&home, &ws, &json_args));
    let entry = created["data"]["grants_entry"].as_str().expect("entry");
    assert!(text.contains(entry), "{text}");
    for warning in [
        "a command can read and change all your files",
        "in later versions of this repository",
    ] {
        assert!(text.contains(warning), "{text}");
    }

    let names = ["check-affected", "lint-affected", "test-affected"];
    let dry_run = |name: &str| {
        let args = ["task", "run", name, "--dry-run", "--json"];
        json_out(&run_xqua(&home, &ws, &args))
    };
    for name in names {
        assert_eq!(dry_run(name)["error"]["code"], "grant.not_allowed");
    }
    common::append_config(&home, entry);
    for name in names {
        let allowed = dry_run(name);
        assert_eq!(allowed["ok"], true, "{allowed}");
    }

    // Other projects get no such tasks.
    let plain = dir.join("plain");
    fs::create_dir(&plain).unwrap();
    let plain = json_out(&run_xqua(&home, &plain, &json_args));
    assert_eq!(plain["ok"], true, "{plain}");
    assert!(plain["data"].get("grants_entry").is_none(), "{plain}");
}

/// An `xqua.toml` with member ids works in a second home, as in a fresh clone.
#[test]
fn workspace_init_registers_an_existing_file() {
    let dir = scratch("init-existing");
    let ws = dir.join("not-the-name");
    common::write(&ws.join("README.md"), "hi\n");
    git_init_and_commit(&ws);
    common::git(&ws, &["branch", "-M", "main"]);
    let homes = [dir.join("h1"), dir.join("h2")];
    homes.iter().for_each(|home| prepare_home(home));
    let run = |home: usize, args: &[&str]| run_xqua(&homes[home], &ws, args);
    let add = ["workspace", "add", ".", "--pin", "main", "--json"];

    let made = run(0, &["workspace", "init", "--name", "w", "--json"]);
    let made = common::ok_json(&made, "init");
    assert_eq!(made["data"]["existing_file"], false);
    common::ok(&run(0, &add), "add");
    let text = fs::read_to_string(ws.join("xqua.toml")).expect("xqua.toml");

    let found = run(1, &["workspace", "init", "--json"]);
    let found = common::ok_json(&found, "init with a file");
    assert_eq!(found["data"]["existing_file"], true);
    assert_eq!(found["data"]["name"], "w");
    let again = run(1, &["workspace", "init"]);
    common::ok(&again, "init again");
    let human = String::from_utf8_lossy(&again.stdout);
    assert!(human.contains("from the existing xqua.toml"), "{human}");

    let session = [
        "session",
        "new",
        "--workspace",
        "w",
        "--slug",
        "s",
        "--json",
    ];
    let error: Value = common::json_out(&run(1, &session));
    assert_eq!(error["error"]["code"], "repo.not_found", "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    assert!(message.contains("xqua workspace add"), "{message}");
    common::ok(&run(1, &add), "add in the second home");
    assert_eq!(
        fs::read_to_string(ws.join("xqua.toml")).expect("xqua.toml"),
        text,
        "the second home found another id"
    );
    common::ok(&run(1, &session), "session new");
}
