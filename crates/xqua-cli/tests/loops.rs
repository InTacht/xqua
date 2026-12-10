//! End-to-end integration and adversarial tests for `xqua loops` and `xqua agents sync`.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(cwd)
        .args(args)
        .env("XQUA_HOME", home)
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .output()
        .expect("run xqua")
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, content).expect("write file");
}

fn parse_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}):\nstatus: {:?}\nstdout: {stdout}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn build_standard_pack(root: &Path, crlf: bool) {
    let nl = if crlf { "\r\n" } else { "\n" };
    write_file(
        &root.join("loop.toml"),
        format!(
            "schema = 1{nl}name = \"loops\"{nl}version = \"1.0.0\"{nl}description = \"Test loops pack\"{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("AGENTS.md"),
        format!("# Workspace Agents{nl}{nl}Follow canonical discipline.{nl}").as_bytes(),
    );
    write_file(
        &root.join("rules/core-loop.md"),
        format!(
            "---{nl}trigger: always_on{nl}description: Core loop rule{nl}---{nl}{nl}# Core Loop{nl}{nl}Always verify.{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("rules/rust-only.md"),
        format!(
            "---{nl}trigger: glob{nl}description: Rust glob rule{nl}globs: \"**/*.rs, Cargo.toml\"{nl}---{nl}{nl}# Rust Rule{nl}{nl}No unsafe.{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("agents/spec-architect.md"),
        format!(
            "---{nl}name: spec-architect{nl}description: Pre-code spec drafter.{nl}readonly: true{nl}tools_profile: readonly{nl}---{nl}{nl}# Spec Architect{nl}{nl}Draft specs first.{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("agents/craft-builder.md"),
        format!(
            "---{nl}name: craft-builder{nl}description: Scoped builder.{nl}readonly: false{nl}tools_profile: full{nl}---{nl}{nl}# Craft Builder{nl}{nl}Write minimal code.{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("skills/loop/SKILL.md"),
        format!(
            "---{nl}name: loop{nl}description: >-{nl}  Central workflow router{nl}  across domains.{nl}---{nl}{nl}# Loop Router{nl}"
        )
        .as_bytes(),
    );
    write_file(
        &root.join("skills/loop/playbooks/dev-feature.md"),
        format!("# Dev Feature Playbook{nl}").as_bytes(),
    );
    write_file(
        &root.join("prompts/kickoff.md"),
        format!("# Kickoff Prompt{nl}").as_bytes(),
    );
    // Ignored top-level files/dirs must never affect hash or install.
    write_file(
        &root.join("scripts/ignore.mjs"),
        b"console.log('ignored');\n",
    );
    write_file(&root.join(".git/HEAD"), b"ref: refs/heads/main\n");
}

#[test]
fn test_install_pin_idempotence_lf_normalization_and_alias() {
    let dir = xqua_test_support::scratch("loops-install-pin");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack_lf = dir.join("pack-lf");
    let pack_crlf = dir.join("pack-crlf");
    std::fs::create_dir_all(&ws).unwrap();

    // Existing xqua.toml with comments and sibling tables must be preserved intact.
    let initial_toml = "\
# Top comment preserved
[workspace]
schema = 1
name = \"demo\"
members = []

[gates]
required = [\"check\"]
[[gates.checks]]
name = \"check\"
argv = [\"true\"]
";
    write_file(&ws.join("xqua.toml"), initial_toml.as_bytes());
    build_standard_pack(&pack_lf, false);
    build_standard_pack(&pack_crlf, true);

    let out1 = xqua(
        &home,
        &ws,
        &["loops", "install", pack_lf.to_str().unwrap(), "--json"],
    );
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1 = parse_json(&out1);
    assert_eq!(j1["ok"], true);
    assert_eq!(j1["command"], "loops.install");
    assert_eq!(j1["data"]["already_installed"], false);
    assert_eq!(j1["data"]["counts"]["skills"], 1);
    assert_eq!(j1["data"]["counts"]["agents"], 2);
    assert_eq!(j1["data"]["counts"]["rules"], 2);
    assert_eq!(j1["data"]["counts"]["prompts"], 1);
    let sha1 = j1["data"]["sha256"].as_str().unwrap().to_string();

    // Verify xqua.toml kept comments, [gates], and parses cleanly with xqua-workspace.
    let updated_toml = std::fs::read_to_string(ws.join("xqua.toml")).unwrap();
    assert!(updated_toml.contains("# Top comment preserved"));
    assert!(updated_toml.contains("[gates]"));
    assert!(updated_toml.contains(&sha1));
    xqua_workspace::parse_toml(&updated_toml).expect("xqua-workspace must parse pinned xqua.toml");

    // Re-installing CRLF copy with --name alias produces identical sha256 and already_installed=true.
    let out2 = xqua(
        &home,
        &ws,
        &[
            "loops",
            "install",
            pack_crlf.to_str().unwrap(),
            "--name",
            "team-loops",
            "--json",
        ],
    );
    assert_eq!(out2.status.code(), Some(0));
    let j2 = parse_json(&out2);
    assert_eq!(j2["data"]["sha256"], sha1);
    assert_eq!(j2["data"]["already_installed"], true);
    assert_eq!(j2["data"]["name"], "team-loops");

    // loops ls lists pack with both aliases sorted.
    let ls_out = xqua(&home, &ws, &["loops", "ls", "--json"]);
    assert_eq!(ls_out.status.code(), Some(0));
    let ls_j = parse_json(&ls_out);
    assert_eq!(ls_j["data"]["packs"].as_array().unwrap().len(), 1);
    assert_eq!(
        ls_j["data"]["packs"][0]["aliases"],
        serde_json::json!(["loops", "team-loops"])
    );

    // loops verify passes with exit 0.
    let ver = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(ver.status.code(), Some(0));
    let ver_j = parse_json(&ver);
    assert_eq!(ver_j["ok"], true);
    assert_eq!(ver_j["data"]["verified_count"], 1);
    assert_eq!(ver_j["data"]["failed_count"], 0);
}

#[test]
fn test_tamper_detection_and_immutable_install_guard() {
    let dir = xqua_test_support::scratch("loops-tamper");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack = dir.join("pack");
    std::fs::create_dir_all(&ws).unwrap();
    build_standard_pack(&pack, false);

    let out = xqua(
        &home,
        &ws,
        &["loops", "install", pack.to_str().unwrap(), "--json"],
    );
    assert_eq!(out.status.code(), Some(0));
    let sha = parse_json(&out)["data"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let files_dir = home.join("loops/packs").join(&sha).join("files");

    // 1. Same-length 1-byte flip in rules/core-loop.md -> exit 4, tampered_files reports exact file (L1).
    let target_rule = files_dir.join("rules/core-loop.md");
    let mut perms = std::fs::metadata(&target_rule).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&target_rule, perms).unwrap();
    let orig = std::fs::read(&target_rule).unwrap();
    let mut flipped = orig.clone();
    let last = flipped.len() - 2;
    flipped[last] = if flipped[last] == b'X' { b'Y' } else { b'X' };
    assert_eq!(flipped.len(), orig.len());
    std::fs::write(&target_rule, &flipped).unwrap();

    let v1 = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v1.status.code(), Some(4));
    let v1_j = parse_json(&v1);
    assert_eq!(v1_j["ok"], false);
    assert_eq!(v1_j["data"]["results"][0]["integrity_ok"], false);
    assert_eq!(
        v1_j["data"]["results"][0]["tampered_files"],
        serde_json::json!(["rules/core-loop.md"])
    );

    // Re-running install over tampered pack refuses with loops.store_corrupt (exit 4).
    let reinstall = xqua(
        &home,
        &ws,
        &["loops", "install", pack.to_str().unwrap(), "--json"],
    );
    assert_eq!(reinstall.status.code(), Some(4));
    assert_eq!(
        parse_json(&reinstall)["error"]["code"],
        "loops.store_corrupt"
    );

    // Restore file, then tamper pack.json metadata only (budgets) -> exit 4, loops.store_corrupt (L1).
    std::fs::write(&target_rule, &orig).unwrap();
    let pack_json_path = files_dir.parent().unwrap().join("pack.json");
    let orig_pack_json = std::fs::read(&pack_json_path).unwrap();
    let mut pj_perms = std::fs::metadata(&pack_json_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    pj_perms.set_readonly(false);
    std::fs::set_permissions(&pack_json_path, pj_perms).unwrap();
    let mut pj_val: serde_json::Value = serde_json::from_slice(&orig_pack_json).unwrap();
    pj_val["budgets"]["max_rule_bytes"] = serde_json::json!(999_999);
    std::fs::write(&pack_json_path, serde_json::to_vec(&pj_val).unwrap()).unwrap();
    let v_pj = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v_pj.status.code(), Some(4));
    let v_pj_j = parse_json(&v_pj);
    assert_eq!(v_pj_j["data"]["code"], "loops.store_corrupt");
    assert_eq!(
        v_pj_j["data"]["results"][0]["tampered_files"],
        serde_json::json!(["pack.json"])
    );
    std::fs::write(&pack_json_path, &orig_pack_json).unwrap();

    // Drop rogue extra file -> exit 4, extra_files reports rogue file.
    let rogue = files_dir.join("rules/rogue.md");
    write_file(
        &rogue,
        b"---\ntrigger: always_on\ndescription: x\n---\nrogue\n",
    );
    let v2 = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v2.status.code(), Some(4));
    let v2_j = parse_json(&v2);
    assert_eq!(
        v2_j["data"]["results"][0]["extra_files"],
        serde_json::json!(["rules/rogue.md"])
    );
    std::fs::remove_file(&rogue).unwrap();

    // Plant empty subdir under files/ -> exit 4 (L1).
    let empty_dir = files_dir.join("empty-sub");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let v_empty = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v_empty.status.code(), Some(4));
    std::fs::remove_dir(&empty_dir).unwrap();

    // Delete a payload file -> exit 4, missing_files reports it.
    std::fs::remove_file(&target_rule).unwrap();
    let v3 = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v3.status.code(), Some(4));
    assert_eq!(
        parse_json(&v3)["data"]["results"][0]["missing_files"],
        serde_json::json!(["rules/core-loop.md"])
    );
    std::fs::write(&target_rule, &orig).unwrap();

    // Symlink inside installed store -> exit 4, loops.store_corrupt, reported in symlinks (L5).
    #[cfg(unix)]
    {
        let link = files_dir.join("rules/link.md");
        std::os::unix::fs::symlink("/etc/hosts", &link).unwrap();
        let v4 = xqua(&home, &ws, &["loops", "verify", "--json"]);
        assert_eq!(v4.status.code(), Some(4));
        let v4_j = parse_json(&v4);
        assert_eq!(v4_j["data"]["code"], "loops.store_corrupt");
        assert_eq!(
            v4_j["data"]["results"][0]["symlinks"],
            serde_json::json!(["rules/link.md"])
        );
    }
}

#[test]
fn test_agents_sync_check_drift_healing_and_modes() {
    let dir = xqua_test_support::scratch("loops-sync-drift");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack = dir.join("pack");
    std::fs::create_dir_all(&ws).unwrap();
    build_standard_pack(&pack, false);

    assert_eq!(
        xqua(
            &home,
            &ws,
            &["loops", "install", pack.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(0)
    );

    // Add a workspace-authored rule with CRLF (must be LF-normalized per L6 and preserved).
    write_file(
        &ws.join(".agents/rules/custom-ws.md"),
        b"---\r\ntrigger: always_on\r\ndescription: Custom ws rule\r\n---\r\n\r\n# Custom WS\r\n",
    );

    // Sync claude, cursor, agents-md, copilot.
    let s1 = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--json",
        ],
    );
    assert_eq!(
        s1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&s1.stderr)
    );
    let s1_j = parse_json(&s1);
    assert_eq!(s1_j["ok"], true);
    assert_eq!(s1_j["data"]["in_sync"], true);
    assert!(ws.join(".agents/specs").is_dir());
    assert!(ws.join(".agents/state/.gitignore").is_file());
    assert!(ws.join("AGENTS.md").is_file());
    assert!(ws.join("CLAUDE.md").is_file());
    assert!(ws.join(".github/copilot-instructions.md").is_file());
    assert!(ws.join(".cursor/rules/custom-ws.mdc").is_file());
    assert!(ws.join(".claude/rules/custom-ws.md").is_file());

    // Immediate --check exits 0 with zero drift.
    let chk1 = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--check",
            "--json",
        ],
    );
    assert_eq!(chk1.status.code(), Some(0));
    let chk1_j = parse_json(&chk1);
    assert_eq!(chk1_j["data"]["in_sync"], true);
    assert_eq!(chk1_j["data"]["drift"].as_array().unwrap().len(), 0);

    // Second sync performs zero writes and zero removals.
    let s2 = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--json",
        ],
    );
    assert_eq!(s2.status.code(), Some(0));
    let s2_j = parse_json(&s2);
    assert_eq!(s2_j["data"]["written"].as_array().unwrap().len(), 0);
    assert_eq!(s2_j["data"]["removed"].as_array().unwrap().len(), 0);

    // Introduce modified, missing, extra file, and stale empty subdir (L6).
    write_file(&ws.join(".claude/agents/spec-architect.md"), b"drifted\n");
    std::fs::remove_file(ws.join(".cursor/rules/core-loop.mdc")).unwrap();
    write_file(&ws.join(".cursor/rules/stale.mdc"), b"stale\n");
    std::fs::create_dir_all(ws.join(".cursor/skills/stale-empty-dir")).unwrap();

    // Also edit AGENTS.md (must be preserved in default seed mode).
    write_file(&ws.join("AGENTS.md"), b"# Custom Workspace Agents\n");

    let chk2 = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--check",
            "--json",
        ],
    );
    assert_eq!(chk2.status.code(), Some(2));
    let chk2_j = parse_json(&chk2);
    assert_eq!(chk2_j["ok"], false);
    assert_eq!(chk2_j["data"]["code"], "loops.sync_drift");
    assert_eq!(chk2_j["data"]["in_sync"], false);
    let drift = chk2_j["data"]["drift"].as_array().unwrap();
    assert!(
        drift
            .iter()
            .any(|d| d["kind"] == "modified" && d["path"] == ".claude/agents/spec-architect.md")
    );
    assert!(
        drift
            .iter()
            .any(|d| d["kind"] == "missing" && d["path"] == ".cursor/rules/core-loop.mdc")
    );
    assert!(
        drift
            .iter()
            .any(|d| d["kind"] == "extra" && d["path"] == ".cursor/rules/stale.mdc")
    );
    assert!(
        drift
            .iter()
            .any(|d| d["kind"] == "extra" && d["path"] == ".cursor/skills/stale-empty-dir")
    );
    // Verify --check wrote nothing.
    assert_eq!(
        std::fs::read_to_string(ws.join(".claude/agents/spec-architect.md")).unwrap(),
        "drifted\n"
    );

    // Re-sync heals drift, prunes stale file and empty subdir, preserves custom AGENTS.md + custom-ws.md.
    let s3 = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--json",
        ],
    );
    assert_eq!(s3.status.code(), Some(0));
    assert!(!ws.join(".cursor/rules/stale.mdc").exists());
    assert!(!ws.join(".cursor/skills/stale-empty-dir").exists());
    assert!(ws.join(".agents/rules/custom-ws.md").is_file());
    assert_eq!(
        std::fs::read_to_string(ws.join("AGENTS.md")).unwrap(),
        "# Custom Workspace Agents\n"
    );

    // Managed AGENTS.md mode flags custom AGENTS.md as modified and restores pack copy on sync.
    let chk_m = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "agents-md",
            "--agents-md",
            "managed",
            "--check",
            "--json",
        ],
    );
    assert_eq!(chk_m.status.code(), Some(2));
    let chk_m_j = parse_json(&chk_m);
    assert!(
        chk_m_j["data"]["drift"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["kind"] == "modified" && d["path"] == "AGENTS.md")
    );

    let s_m = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "agents-md",
            "--agents-md",
            "managed",
            "--json",
        ],
    );
    assert_eq!(s_m.status.code(), Some(0));
    assert_eq!(
        std::fs::read_to_string(ws.join("AGENTS.md")).unwrap(),
        "# Workspace Agents\n\nFollow canonical discipline.\n"
    );
}

#[test]
fn test_byte_budgets_on_install_verify_and_sync() {
    let dir = xqua_test_support::scratch("loops-budgets");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let oversized_pack = dir.join("oversized");
    let ok_pack = dir.join("ok-pack");
    std::fs::create_dir_all(&ws).unwrap();

    // 1. Oversized prompt refused on install with zero files stored under loops/packs/.
    build_standard_pack(&oversized_pack, false);
    write_file(&oversized_pack.join("prompts/huge.md"), &vec![b'x'; 20_000]);
    let bad_inst = xqua(
        &home,
        &ws,
        &[
            "loops",
            "install",
            oversized_pack.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(bad_inst.status.code(), Some(2));
    assert_eq!(
        parse_json(&bad_inst)["error"]["code"],
        "loops.budget_exceeded"
    );
    let packs_root = home.join("loops/packs");
    assert!(
        !packs_root.exists() || std::fs::read_dir(&packs_root).unwrap().count() == 0,
        "oversized pack must not be installed"
    );

    // 2. Install valid pack, then tighten [loops.budgets] in xqua.toml.
    build_standard_pack(&ok_pack, false);
    assert_eq!(
        xqua(
            &home,
            &ws,
            &["loops", "install", ok_pack.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(0)
    );
    let mut toml = std::fs::read_to_string(ws.join("xqua.toml")).unwrap();
    toml.push_str("\n[loops.budgets]\nmax_rule_bytes = 10\nmax_agents_md_bytes = 10\n");
    write_file(&ws.join("xqua.toml"), toml.as_bytes());

    // verify exits 2 with loops.budget_exceeded and exact violations.
    let v = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(v.status.code(), Some(2));
    let vj = parse_json(&v);
    assert_eq!(vj["ok"], false);
    assert_eq!(vj["data"]["code"], "loops.budget_exceeded");
    assert!(
        !vj["data"]["results"][0]["budget_violations"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // agents sync --target claude (without agents-md) checks workspace AGENTS.md budget too (L7) and writes 0 files.
    write_file(
        &ws.join("AGENTS.md"),
        b"This workspace AGENTS.md exceeds 10 bytes.\n",
    );
    let sync = xqua(
        &home,
        &ws,
        &["agents", "sync", "--target", "claude", "--json"],
    );
    assert_eq!(sync.status.code(), Some(2));
    let sj = parse_json(&sync);
    assert_eq!(sj["ok"], false);
    assert_eq!(sj["data"]["code"], "loops.budget_exceeded");
    assert!(
        !ws.join("CLAUDE.md").exists(),
        "must write zero files on budget violation"
    );
}

#[test]
fn test_security_attacks_symlinks_case_collision_and_strict_layout() {
    let dir = xqua_test_support::scratch("loops-security");
    let home = dir.join("home");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    // 1. Reserved Windows name in pack source -> loops.invalid_path.
    let win_pack = dir.join("win-pack");
    build_standard_pack(&win_pack, false);
    write_file(
        &win_pack.join("rules/CON.md"),
        b"---\ntrigger: always_on\ndescription: bad\n---\nhi\n",
    );
    let r_win = xqua(
        &home,
        &ws,
        &[
            "loops",
            "install",
            win_pack.to_str().unwrap(),
            "--no-pin",
            "--json",
        ],
    );
    assert_eq!(r_win.status.code(), Some(2));
    assert_eq!(parse_json(&r_win)["error"]["code"], "loops.invalid_path");

    // 2. Non-.md file under rules/ -> loops.invalid_layout (L7).
    let non_md_pack = dir.join("non-md-pack");
    build_standard_pack(&non_md_pack, false);
    write_file(&non_md_pack.join("rules/sneaky.txt"), b"sneaky");
    let r_nmd = xqua(
        &home,
        &ws,
        &[
            "loops",
            "install",
            non_md_pack.to_str().unwrap(),
            "--no-pin",
            "--json",
        ],
    );
    assert_eq!(r_nmd.status.code(), Some(2));
    assert_eq!(parse_json(&r_nmd)["error"]["code"], "loops.invalid_layout");

    // 3. Case collision inside pack (Linux case-sensitive FS) -> loops.case_collision (L6).
    let case_pack = dir.join("case-pack");
    build_standard_pack(&case_pack, false);
    write_file(
        &case_pack.join("rules/Foo.md"),
        b"---\ntrigger: always_on\ndescription: upper\n---\nA\n",
    );
    write_file(
        &case_pack.join("rules/foo.md"),
        b"---\ntrigger: always_on\ndescription: lower\n---\nB\n",
    );
    let r_case = xqua(
        &home,
        &ws,
        &[
            "loops",
            "install",
            case_pack.to_str().unwrap(),
            "--no-pin",
            "--json",
        ],
    );
    assert_eq!(r_case.status.code(), Some(2));
    assert_eq!(parse_json(&r_case)["error"]["code"], "loops.case_collision");

    #[cfg(unix)]
    {
        // 4. Symlink inside pack source -> loops.symlink_forbidden.
        let link_pack = dir.join("link-pack");
        build_standard_pack(&link_pack, false);
        std::os::unix::fs::symlink("/etc/hosts", link_pack.join("rules/evil.md")).unwrap();
        let r_link = xqua(
            &home,
            &ws,
            &[
                "loops",
                "install",
                link_pack.to_str().unwrap(),
                "--no-pin",
                "--json",
            ],
        );
        assert_eq!(r_link.status.code(), Some(2));
        assert_eq!(
            parse_json(&r_link)["error"]["code"],
            "loops.symlink_forbidden"
        );

        // 5. Symlink in workspace .agents/rules/ -> loops.symlink_forbidden with zero writes (L6).
        let clean_pack = dir.join("clean-pack");
        build_standard_pack(&clean_pack, false);
        assert_eq!(
            xqua(
                &home,
                &ws,
                &["loops", "install", clean_pack.to_str().unwrap(), "--json"]
            )
            .status
            .code(),
            Some(0)
        );
        std::fs::create_dir_all(ws.join(".agents/rules")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", ws.join(".agents/rules/exfil.md")).unwrap();
        let r_ws_link = xqua(
            &home,
            &ws,
            &["agents", "sync", "--target", "claude,cursor", "--json"],
        );
        assert_eq!(r_ws_link.status.code(), Some(2));
        assert_eq!(
            parse_json(&r_ws_link)["error"]["code"],
            "loops.symlink_forbidden"
        );
        assert!(!ws.join("CLAUDE.md").exists());
        std::fs::remove_file(ws.join(".agents/rules/exfil.md")).unwrap();

        // 6. Named pipe (FIFO) in pack source and workspace -> refused without blocking (L2).
        let fifo_pack = dir.join("fifo-pack");
        build_standard_pack(&fifo_pack, false);
        let mk1 = Command::new("mkfifo")
            .arg(fifo_pack.join("rules/pipe.md"))
            .status()
            .expect("mkfifo");
        assert!(mk1.success());
        let r_fifo_pack = xqua(
            &home,
            &ws,
            &[
                "loops",
                "install",
                fifo_pack.to_str().unwrap(),
                "--no-pin",
                "--json",
            ],
        );
        assert_eq!(r_fifo_pack.status.code(), Some(2));
        assert_eq!(
            parse_json(&r_fifo_pack)["error"]["code"],
            "loops.invalid_path"
        );

        let mk2 = Command::new("mkfifo")
            .arg(ws.join(".agents/rules/pipe.md"))
            .status()
            .expect("mkfifo");
        assert!(mk2.success());
        let r_fifo_ws = xqua(
            &home,
            &ws,
            &["agents", "sync", "--target", "claude,cursor", "--json"],
        );
        assert_eq!(r_fifo_ws.status.code(), Some(2));
        assert!(!ws.join("CLAUDE.md").exists());
    }
}

#[test]
fn test_intacht_loops_mirror_fixture_and_profiles() {
    let dir = xqua_test_support::scratch("loops-intacht-mirror");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack = dir.join("loops-mirror");
    std::fs::create_dir_all(&ws).unwrap();

    // Mirror InTacht/loops/ plugin.json + agents + rules + skills + loops.workspace.json.
    write_file(
        &pack.join("plugin.json"),
        br#"{
  "name": "loops",
  "displayName": "Loops",
  "version": "1.0.0",
  "description": "Project-agnostic agentic loops.",
  "logo": "assets/logo.svg"
}"#,
    );
    write_file(&pack.join("assets/logo.svg"), b"<svg></svg>\n");
    write_file(
        &pack.join("AGENTS.md"),
        b"# Workspace Agents\n\nAddress Sir.\n",
    );
    write_file(
        &pack.join("rules/core-loop.md"),
        b"---\ntrigger: always_on\ndescription: Core loops discipline\n---\n\n# Core\n",
    );
    write_file(
        &pack.join("agents/spec-architect.md"),
        b"---\nname: spec-architect\ndescription: Spec drafter (readonly).\nreadonly: true\ntools_profile: readonly\n---\n\n# Spec Architect\n",
    );
    write_file(
        &pack.join("agents/cold-verifier.md"),
        b"---\nname: cold-verifier\ndescription: Cold verifier (readonly).\nreadonly: true\ntools_profile: verify\n---\n\n# Cold Verifier\n",
    );
    write_file(
        &pack.join("agents/craft-builder.md"),
        b"---\nname: craft-builder\ndescription: Scoped code writer.\nreadonly: false\ntools_profile: full\n---\n\n# Craft Builder\n",
    );
    write_file(
        &pack.join("skills/loop/SKILL.md"),
        b"---\nname: loop\ndescription: >-\n  Central router\n  across domains.\n---\n\n# Router\n",
    );

    let ws_json = r#"{
  "workspaceName": "InTacht",
  "mode": "multi-repo",
  "defaultProfile": "balanced",
  "style": { "addressUserAs": "Sir", "forbidEmDashes": true },
  "specs": { "dir": ".agents/specs" },
  "orchestration": { "shardThresholdFiles": 8 },
  "cursorModels": {
    "spec-architect": "gemini-4-carbon[reasoning_effort=low]",
    "cold-verifier": "gemini-4-hydrogen[reasoning_effort=high]",
    "craft-builder": "grok-4.7[context=256k,reasoning_effort=medium,fast=false]"
  },
  "profiles": {
    "balanced": {
      "description": "Default balanced routing.",
      "defaultModel": "inherit",
      "models": {
        "spec-architect": "gemini-4-carbon[reasoning_effort=low]",
        "cold-verifier": "gemini-4-hydrogen[reasoning_effort=high]",
        "craft-builder": "grok-4.7[context=256k,reasoning_effort=medium,fast=false]"
      }
    },
    "theory": {
      "description": "Read-only theorem phase.",
      "phase": "theory",
      "allowedSeats": ["spec-architect", "cold-verifier"],
      "forbiddenSeats": ["craft-builder"],
      "defaultModel": "inherit",
      "models": {
        "spec-architect": "gemini-4-carbon[reasoning_effort=low]",
        "cold-verifier": "gemini-4-hydrogen[reasoning_effort=high]"
      }
    },
    "bad-theory": {
      "phase": "theory",
      "allowedSeats": ["spec-architect"],
      "forbiddenSeats": ["craft-builder"],
      "models": {
        "craft-builder": "grok-4.7"
      }
    }
  }
}"#;
    write_file(&ws.join("loops.workspace.json"), ws_json.as_bytes());

    assert_eq!(
        xqua(
            &home,
            &ws,
            &["loops", "install", pack.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        xqua(&home, &ws, &["loops", "verify", "--json"])
            .status
            .code(),
        Some(0)
    );

    // Sync with --profile balanced.
    let s = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md,copilot",
            "--profile",
            "balanced",
            "--json",
        ],
    );
    assert_eq!(
        s.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&s.stderr)
    );
    let sj = parse_json(&s);
    assert_eq!(sj["data"]["active_profile"], "balanced");

    // Verify configure.mjs frontmatter & bindings parity.
    let agy_spec = std::fs::read_to_string(ws.join(".agents/agents/spec-architect.md")).unwrap();
    assert!(agy_spec.contains("tools: [read_file, search_web]"));
    let agy_ver = std::fs::read_to_string(ws.join(".agents/agents/cold-verifier.md")).unwrap();
    assert!(agy_ver.contains("tools: [read_file, run_command, search_web]"));
    let agy_craft = std::fs::read_to_string(ws.join(".agents/agents/craft-builder.md")).unwrap();
    assert!(agy_craft.contains(
        "tools: [read_file, edit_file, write_file, run_command, manage_task, search_web]"
    ));

    let cur_spec = std::fs::read_to_string(ws.join(".cursor/agents/spec-architect.md")).unwrap();
    assert!(cur_spec.contains("model: gemini-4-carbon[reasoning_effort=low]"));
    assert!(cur_spec.contains("readonly: true"));

    let claude_spec = std::fs::read_to_string(ws.join(".claude/agents/spec-architect.md")).unwrap();
    assert!(claude_spec.contains("tools: Read, Grep, Glob, WebSearch"));

    let claude_md = std::fs::read_to_string(ws.join("CLAUDE.md")).unwrap();
    assert!(claude_md.starts_with("@AGENTS.md\n\n# Claude Code Loops Bindings\n"));
    assert!(claude_md.contains("`/loop`"));
    assert!(claude_md.contains("`cold-verifier`, `craft-builder`, `spec-architect`"));

    // Check passes cleanly.
    assert_eq!(
        xqua(
            &home,
            &ws,
            &[
                "agents",
                "sync",
                "--target",
                "claude,cursor,agents-md,copilot",
                "--profile",
                "balanced",
                "--check",
                "--json",
            ]
        )
        .status
        .code(),
        Some(0)
    );

    // Theory profile omits model for forbidden seat craft-builder.
    let s_th = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "cursor",
            "--profile",
            "theory",
            "--json",
        ],
    );
    assert_eq!(s_th.status.code(), Some(0));
    let cur_craft = std::fs::read_to_string(ws.join(".cursor/agents/craft-builder.md")).unwrap();
    assert!(!cur_craft.contains("model:"));

    // Forbidden seat override in bad-theory is refused with loops.forbidden_seat_override (exit 2).
    let s_bad = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "cursor",
            "--profile",
            "bad-theory",
            "--json",
        ],
    );
    assert_eq!(s_bad.status.code(), Some(2));
    assert_eq!(
        parse_json(&s_bad)["error"]["code"],
        "loops.forbidden_seat_override"
    );
}

#[test]
fn test_pack_without_agents_md_skips_projecting_agents_md() {
    let dir = xqua_test_support::scratch("loops-no-agents-md");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack: PathBuf = dir.join("pack");
    std::fs::create_dir_all(&ws).unwrap();

    write_file(
        &pack.join("loop.toml"),
        b"schema = 1\nname = \"minimal\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &pack.join("rules/r.md"),
        b"---\ntrigger: always_on\ndescription: Minimal rule\n---\n\n# Rule\n",
    );

    assert_eq!(
        xqua(
            &home,
            &ws,
            &["loops", "install", pack.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(0)
    );
    let s = xqua(
        &home,
        &ws,
        &["agents", "sync", "--target", "agents-md", "--json"],
    );
    assert_eq!(s.status.code(), Some(0));
    assert!(!ws.join("AGENTS.md").exists());
    assert!(ws.join(".agents/specs").is_dir());
    assert!(ws.join(".agents/rules/r.md").is_file());
    assert_eq!(
        xqua(
            &home,
            &ws,
            &[
                "agents",
                "sync",
                "--target",
                "agents-md",
                "--check",
                "--json"
            ]
        )
        .status
        .code(),
        Some(0)
    );
}

#[test]
fn test_file_replacing_dir_swap_under_check_and_sync() {
    let dir = xqua_test_support::scratch("loops-cli-file-vs-dir");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack = dir.join("pack");
    std::fs::create_dir_all(&ws).unwrap();
    build_standard_pack(&pack, false);

    assert_eq!(
        xqua(
            &home,
            &ws,
            &["loops", "install", pack.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        xqua(
            &home,
            &ws,
            &[
                "agents",
                "sync",
                "--target",
                "claude,cursor,agents-md",
                "--json"
            ]
        )
        .status
        .code(),
        Some(0)
    );

    // Replace managed dir `.claude/rules` and ancestor dir `.agents` with regular files (ENOTDIR on Unix).
    std::fs::remove_dir_all(ws.join(".claude/rules")).unwrap();
    write_file(&ws.join(".claude/rules"), b"not-a-dir");
    std::fs::remove_dir_all(ws.join(".agents")).unwrap();
    write_file(&ws.join(".agents"), b"not-a-dir");

    let chk = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md",
            "--check",
            "--json",
        ],
    );
    assert_eq!(chk.status.code(), Some(2));
    let chk_j = parse_json(&chk);
    assert_eq!(chk_j["ok"], false);
    assert_eq!(chk_j["data"]["code"], "loops.sync_drift");
    assert!(ws.join(".claude/rules").is_file());
    assert!(ws.join(".agents").is_file());

    // Sync heals both file-vs-dir swaps cleanly and subsequent --check exits 0.
    let heal = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md",
            "--json",
        ],
    );
    assert_eq!(
        heal.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&heal.stderr)
    );
    assert!(ws.join(".claude/rules").is_dir());
    assert!(ws.join(".claude/rules/core-loop.md").is_file());
    assert!(ws.join(".agents/specs").is_dir());
    assert!(ws.join(".agents/state/.gitignore").is_file());

    let ok = xqua(
        &home,
        &ws,
        &[
            "agents",
            "sync",
            "--target",
            "claude,cursor,agents-md",
            "--check",
            "--json",
        ],
    );
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(parse_json(&ok)["data"]["in_sync"], true);
}

#[test]
fn test_plugin_json_only_pack_tamper_attribution() {
    let dir = xqua_test_support::scratch("loops-plugin-json-tamper");
    let home = dir.join("home");
    let ws = dir.join("ws");
    let pack = dir.join("pack");
    std::fs::create_dir_all(&ws).unwrap();
    write_file(
        &pack.join("plugin.json"),
        br#"{"name":"loops","version":"1.0.0","description":"Plugin only"}"#,
    );
    write_file(
        &pack.join("rules/core-loop.md"),
        b"---\ntrigger: always_on\ndescription: Core\n---\n\n# Core\n",
    );

    let inst = xqua(
        &home,
        &ws,
        &["loops", "install", pack.to_str().unwrap(), "--json"],
    );
    assert_eq!(inst.status.code(), Some(0));
    let sha = parse_json(&inst)["data"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();

    let plugin_path = home
        .join("loops/packs")
        .join(&sha)
        .join("files/plugin.json");
    let mut perms = std::fs::metadata(&plugin_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&plugin_path, perms).unwrap();
    std::fs::write(
        &plugin_path,
        br#"{"name":"loops","version":"9.9.9","description":"Tampered"}"#,
    )
    .unwrap();

    let ver = xqua(&home, &ws, &["loops", "verify", "--json"]);
    assert_eq!(ver.status.code(), Some(4));
    let vj = parse_json(&ver);
    assert_eq!(
        vj["data"]["results"][0]["tampered_files"],
        serde_json::json!(["plugin.json"])
    );
}
