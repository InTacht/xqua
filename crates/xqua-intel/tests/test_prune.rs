//! Integration tests for `xqua_intel::prune_test_targets_for_filter` and `INDEX_SCHEMA = 5`.

use std::process::Command;

use xqua_home::{Home, MapEnv};
use xqua_intel::{
    INDEX_SCHEMA, PruneCandidateTarget, PruneTargetKind, TestFilterPruneRequest, base_index_key,
    index_workspace, prune_test_targets_for_filter,
};
use xqua_os::Host;

#[test]
fn test_prune_workspace_integration_index_schema_3() {
    let dir = xqua_test_support::scratch("intel-test-prune");
    let home_dir = dir.join("home");
    let host = Host::real();
    let env = MapEnv::new()
        .with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned())
        .with_temp_dir(std::env::temp_dir().join("unrelated-tmp"));
    let home = Home::resolve(&env, &host).expect("home");
    home.ensure(&host).expect("ensure home");

    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("tests")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("src/lib.rs"),
        "/// Doc\n/// ```\n/// assert_eq!(1, 1);\n/// ```\npub fn one() -> u32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn unit_ok() {}\n}\n",
    )
    .unwrap();
    std::fs::write(ws.join("tests/it_a.rs"), "#[test]\nfn alpha_it() {}\n").unwrap();
    std::fs::write(ws.join("tests/it_b.rs"), "#[test]\nfn beta_it() {}\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&ws)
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
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);

    // First index writes INDEX_SCHEMA = 5 base index.
    let rep = index_workspace(&home, &host, &ws, None, false).expect("index");
    assert_eq!(rep.schema, INDEX_SCHEMA);
    assert_eq!(INDEX_SCHEMA, 5);
    let key = rep.index_key.expect("index key");
    let tree_oid = rep.base_tree.expect("tree oid");
    assert_eq!(key, base_index_key(&tree_oid, "."));

    // Downgrade cached index file to `"schema": 1` to prove v1 auto-invalidation.
    let commit_path = home.path("intel/commits").join(format!("{key}.json"));
    let raw = std::fs::read_to_string(&commit_path).unwrap();
    let v1_raw = raw.replacen("\"schema\":5", "\"schema\":1", 1);
    assert_ne!(raw, v1_raw);
    std::fs::write(&commit_path, v1_raw).unwrap();

    let candidates = vec![
        PruneCandidateTarget {
            pkg: "demo".into(),
            kind: PruneTargetKind::Lib,
            name: "demo".into(),
            harness: true,
        },
        PruneCandidateTarget {
            pkg: "demo".into(),
            kind: PruneTargetKind::Test,
            name: "it_a".into(),
            harness: true,
        },
        PruneCandidateTarget {
            pkg: "demo".into(),
            kind: PruneTargetKind::Test,
            name: "it_b".into(),
            harness: true,
        },
    ];

    let plan = prune_test_targets_for_filter(
        &home,
        &host,
        &ws,
        &TestFilterPruneRequest {
            filters: vec!["beta_it".into()],
            include_doctests: true,
            candidates: candidates.clone(),
            ..Default::default()
        },
    )
    .expect("prune after v1 invalidation");
    assert_eq!(plan.kept_targets, vec![candidates[2].clone()]);
    assert_eq!(
        plan.pruned_targets,
        vec![candidates[0].clone(), candidates[1].clone()]
    );
    assert!(plan.kept_doctests.is_empty());

    // Verify base index on disk was rebuilt with schema = 5.
    let rebuilt = std::fs::read_to_string(&commit_path).unwrap();
    assert!(rebuilt.contains("\"schema\":5"));

    // Worktree overlay edit adding `beta_it_new` inside `tests/it_a.rs` is picked up immediately.
    std::fs::write(
        ws.join("tests/it_a.rs"),
        "#[test]\nfn alpha_it() {}\n#[test]\nfn beta_it_new() {}\n",
    )
    .unwrap();
    let overlay_plan = prune_test_targets_for_filter(
        &home,
        &host,
        &ws,
        &TestFilterPruneRequest {
            filters: vec!["beta_it".into()],
            include_doctests: true,
            candidates: candidates.clone(),
            ..Default::default()
        },
    )
    .expect("prune with overlay");
    assert_eq!(
        overlay_plan.kept_targets,
        vec![candidates[1].clone(), candidates[2].clone()]
    );
    assert_eq!(overlay_plan.pruned_targets, vec![candidates[0].clone()]);
}
