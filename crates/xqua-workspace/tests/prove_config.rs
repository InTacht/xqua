//! Schema parsing and validation tests for `[prove]` in `xqua.toml`.

use xqua_cas::canonical_json;
use xqua_os::{ReadPatchMode, SandboxMode};
use xqua_workspace::{
    DEFAULT_PROVE_ALLOWED_AXIOMS, ProveFormalSpec, ProveFuzzEngine, ProveSimKind, ProveSpec,
    ProveTargetKind, RESERVED_TABLES, RustFormalBackend, parse_toml,
};

fn doc(body: &str) -> String {
    format!("[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n{body}")
}

#[test]
fn prove_defaults_and_sim_reserved_table_compat() {
    assert!(RESERVED_TABLES.contains(&"sim"));
    assert!(!RESERVED_TABLES.contains(&"prove"));

    // Legacy xqua.toml with reserved [sim] and no [prove] keeps parsing cleanly.
    let legacy = parse_toml(&doc("[sim]\nfoo = \"bar\"\n")).expect("legacy [sim] preserved");
    assert_eq!(legacy.prove, ProveSpec::default());
    assert!(legacy.prove.formal.forbid_sorry);
    assert_eq!(
        legacy.prove.formal.allowed_axioms,
        DEFAULT_PROVE_ALLOWED_AXIOMS
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>()
    );

    // Empty [prove] uses the same defaults.
    let empty = parse_toml(&doc("[prove]\n")).expect("empty [prove]");
    assert_eq!(empty.prove, ProveSpec::default());
    assert_eq!(empty.prove.formal, ProveFormalSpec::default());
}

#[test]
fn prove_full_schema_tables_and_inline_syntax() {
    let full = parse_toml(&doc("[prove]\n\
         sandbox = \"require\"\n\
         read_patch = \"auto\"\n\
         fail_on_unverified = true\n\
         \n\
         [[prove.fuzz]]\n\
         name = \"fuzz_parser-1\"\n\
         package = \"my-pkg\"\n\
         target_kind = \"lib\"\n\
         target = \"my_pkg\"\n\
         entry = \"fuzz::parse_entry\"\n\
         engine = \"libfuzzer\"\n\
         max_runs = 10000000\n\
         max_input_bytes = 16777216\n\
         timeout_ms = 3600000\n\
         seed = \"0xdeadBEEF01\"\n\
         promote_dir = \"crates/my-pkg/tests/regressions/\"\n\
         inputs = [\"crates/my-pkg/src/**\", \"fuzz/seeds/*\"]\n\
         \n\
         [[prove.fuzz]]\n\
         name = \"fuzz_defaulted\"\n\
         package = \"other\"\n\
         target = \"fuzz_bin\"\n\
         max_runs = 1\n\
         max_input_bytes = 1\n\
         timeout_ms = 100\n\
         seed = \"18446744073709551615\"\n\
         \n\
         [[prove.sim]]\n\
         name = \"sim_ws\"\n\
         package = \"my-pkg\"\n\
         target_kind = \"bin\"\n\
         target = \"dst_node\"\n\
         seeds = 100000\n\
         ticks = 1000000\n\
         nodes = 64\n\
         seed = \"0\"\n\
         check_determinism = false\n\
         \n\
         [[prove.sim]]\n\
         name = \"sim_builtin\"\n\
         kind = \"builtin\"\n\
         suite = \"security\"\n\
         seeds = 1\n\
         ticks = 1\n\
         nodes = 1\n\
         seed = \"0xffffffffffffffff\"\n\
         \n\
         [prove.formal]\n\
         lean_toolchain = \"leanprover/lean4:v4.14.0\"\n\
         lake_dir = \"proofs/lean/\"\n\
         lean_targets = [\"MyProofs\", \"Extra\"]\n\
         forbid_sorry = false\n\
         allowed_axioms = []\n\
         rust_backend = \"anneal\"\n\
         rust_packages = [\"my-pkg\"]\n\
         require_verified = true\n"))
    .expect("full [prove]");

    assert_eq!(full.prove.sandbox, Some(SandboxMode::Require));
    assert_eq!(full.prove.read_patch, Some(ReadPatchMode::Auto));
    assert!(full.prove.fail_on_unverified);

    assert_eq!(full.prove.fuzz.len(), 2);
    let f0 = &full.prove.fuzz[0];
    assert_eq!(f0.name, "fuzz_parser-1");
    assert_eq!(f0.package, "my-pkg");
    assert_eq!(f0.target_kind, ProveTargetKind::Lib);
    assert_eq!(f0.target, "my_pkg");
    assert_eq!(f0.entry.as_deref(), Some("fuzz::parse_entry"));
    assert_eq!(f0.engine, ProveFuzzEngine::Libfuzzer);
    assert_eq!(f0.max_runs, 10_000_000);
    assert_eq!(f0.max_input_bytes, 16_777_216);
    assert_eq!(f0.timeout_ms, 3_600_000);
    assert_eq!(f0.seed.as_deref(), Some("0xdeadBEEF01"));
    assert_eq!(f0.promote_dir, "crates/my-pkg/tests/regressions");
    assert_eq!(
        f0.inputs,
        vec![
            "crates/my-pkg/src/**".to_string(),
            "fuzz/seeds/*".to_string()
        ]
    );

    let f1 = &full.prove.fuzz[1];
    assert_eq!(f1.target_kind, ProveTargetKind::Test);
    assert_eq!(f1.entry, None);
    assert_eq!(f1.engine, ProveFuzzEngine::Native);
    assert_eq!(f1.max_runs, 1);
    assert_eq!(f1.max_input_bytes, 1);
    assert_eq!(f1.timeout_ms, 100);
    assert_eq!(f1.seed.as_deref(), Some("18446744073709551615"));
    assert_eq!(f1.promote_dir, "tests/regressions");
    assert!(f1.inputs.is_empty());

    assert_eq!(full.prove.sim.len(), 2);
    let s0 = &full.prove.sim[0];
    assert_eq!(s0.name, "sim_ws");
    assert_eq!(s0.kind, ProveSimKind::Workspace);
    assert_eq!(s0.package.as_deref(), Some("my-pkg"));
    assert_eq!(s0.target_kind, ProveTargetKind::Bin);
    assert_eq!(s0.target.as_deref(), Some("dst_node"));
    assert_eq!(s0.suite, None);
    assert_eq!(s0.seeds, 100_000);
    assert_eq!(s0.ticks, 1_000_000);
    assert_eq!(s0.nodes, 64);
    assert_eq!(s0.seed.as_deref(), Some("0"));
    assert!(!s0.check_determinism);

    let s1 = &full.prove.sim[1];
    assert_eq!(s1.name, "sim_builtin");
    assert_eq!(s1.kind, ProveSimKind::Builtin);
    assert_eq!(s1.package, None);
    assert_eq!(s1.target_kind, ProveTargetKind::Test);
    assert_eq!(s1.target, None);
    assert_eq!(s1.suite.as_deref(), Some("security"));
    assert_eq!(s1.seeds, 1);
    assert_eq!(s1.ticks, 1);
    assert_eq!(s1.nodes, 1);
    assert_eq!(s1.seed.as_deref(), Some("0xffffffffffffffff"));
    assert!(s1.check_determinism);

    let formal = &full.prove.formal;
    assert_eq!(
        formal.lean_toolchain.as_deref(),
        Some("leanprover/lean4:v4.14.0")
    );
    assert_eq!(formal.lake_dir.as_deref(), Some("proofs/lean"));
    assert_eq!(
        formal.lean_targets,
        vec!["MyProofs".to_string(), "Extra".to_string()]
    );
    assert!(!formal.forbid_sorry);
    assert!(formal.allowed_axioms.is_empty());
    assert_eq!(formal.rust_backend, RustFormalBackend::Anneal);
    assert_eq!(formal.rust_packages, vec!["my-pkg".to_string()]);
    assert!(formal.require_verified);

    // Inline syntax (top-level before [workspace]) + sharing the same target name across fuzz and sim lanes.
    let inline = parse_toml(
        "prove = { sandbox = \"off\", read_patch = \"off\", fuzz = [{ name = \"shared\", package = \"p\", target = \"t\" }], sim = [{ name = \"shared\", kind = \"builtin\" }], formal = { rust_backend = \"smt\" } }\n\
         [workspace]\nschema = 1\nname = \"g\"\nmembers = []\n",
    )
    .expect("inline prove");
    assert_eq!(inline.prove.sandbox, Some(SandboxMode::Off));
    assert_eq!(inline.prove.read_patch, Some(ReadPatchMode::Off));
    assert_eq!(inline.prove.fuzz[0].max_runs, 10_000);
    assert_eq!(inline.prove.fuzz[0].max_input_bytes, 65_536);
    assert_eq!(inline.prove.fuzz[0].timeout_ms, 5_000);
    assert_eq!(inline.prove.sim[0].seeds, 4);
    assert_eq!(inline.prove.sim[0].ticks, 16);
    assert_eq!(inline.prove.sim[0].nodes, 2);
    assert!(inline.prove.sim[0].check_determinism);
    assert_eq!(inline.prove.formal.rust_backend, RustFormalBackend::Smt);
    assert!(inline.prove.formal.forbid_sorry);
    assert_eq!(inline.prove.formal.allowed_axioms.len(), 3);

    // Verify serialization omits None sandbox/read_patch and uses snake_case enums.
    let json = String::from_utf8(canonical_json(&full.prove).expect("json")).expect("utf8");
    assert!(json.contains("\"sandbox\":\"require\""));
    assert!(json.contains("\"read_patch\":\"auto\""));
    assert!(json.contains("\"engine\":\"libfuzzer\""));
    assert!(json.contains("\"rust_backend\":\"anneal\""));

    let default_json =
        String::from_utf8(canonical_json(&ProveSpec::default()).expect("default json"))
            .expect("utf8");
    assert!(!default_json.contains("\"sandbox\""));
    assert!(!default_json.contains("\"read_patch\""));
}

#[test]
fn prove_enums_roundtrip_and_builtin_suites() {
    assert_eq!(
        ProveFuzzEngine::parse("native"),
        Some(ProveFuzzEngine::Native)
    );
    assert_eq!(
        ProveFuzzEngine::parse("libfuzzer"),
        Some(ProveFuzzEngine::Libfuzzer)
    );
    assert_eq!(ProveFuzzEngine::parse("afl"), None);

    assert_eq!(
        ProveSimKind::parse("workspace"),
        Some(ProveSimKind::Workspace)
    );
    assert_eq!(ProveSimKind::parse("builtin"), Some(ProveSimKind::Builtin));
    assert_eq!(ProveSimKind::parse("other"), None);

    assert_eq!(ProveTargetKind::parse("test"), Some(ProveTargetKind::Test));
    assert_eq!(ProveTargetKind::parse("bin"), Some(ProveTargetKind::Bin));
    assert_eq!(ProveTargetKind::parse("lib"), Some(ProveTargetKind::Lib));
    assert_eq!(ProveTargetKind::parse("bench"), None);

    for (raw, expected) in [
        ("none", RustFormalBackend::None),
        ("kani", RustFormalBackend::Kani),
        ("anneal", RustFormalBackend::Anneal),
        ("smt", RustFormalBackend::Smt),
    ] {
        assert_eq!(RustFormalBackend::parse(raw), Some(expected));
        assert_eq!(expected.as_str(), raw);
    }

    for suite in ["qa", "integration", "security", "all"] {
        let cfg = parse_toml(&doc(&format!(
            "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nsuite = \"{suite}\"\n"
        )))
        .expect("valid builtin suite");
        assert_eq!(cfg.prove.sim[0].suite.as_deref(), Some(suite));
    }
}

#[test]
fn prove_duplicate_targets_and_name_validation() {
    let dup_fuzz = parse_toml(&doc(
        "[[prove.fuzz]]\nname = \"dup\"\npackage = \"p\"\ntarget = \"t1\"\n\
         [[prove.fuzz]]\nname = \"dup\"\npackage = \"p\"\ntarget = \"t2\"\n",
    ))
    .expect_err("duplicate fuzz name");
    assert_eq!(dup_fuzz.code, "workspace.prove_duplicate_target");
    assert_eq!(dup_fuzz.exit, 2);

    let dup_sim = parse_toml(&doc("[[prove.sim]]\nname = \"dup\"\nkind = \"builtin\"\n\
         [[prove.sim]]\nname = \"dup\"\nkind = \"builtin\"\n"))
    .expect_err("duplicate sim name");
    assert_eq!(dup_sim.code, "workspace.prove_duplicate_target");
    assert_eq!(dup_sim.exit, 2);

    let too_long = "a".repeat(65);
    for bad_name in ["", "bad.dot", "has space", "a/b", &too_long] {
        let fuzz_err = parse_toml(&doc(&format!(
            "[[prove.fuzz]]\nname = {bad_name:?}\npackage = \"p\"\ntarget = \"t\"\n"
        )))
        .expect_err("invalid fuzz target name");
        assert_eq!(fuzz_err.code, "workspace.invalid_schema");

        let sim_err = parse_toml(&doc(&format!(
            "[[prove.sim]]\nname = {bad_name:?}\nkind = \"builtin\"\n"
        )))
        .expect_err("invalid sim target name");
        assert_eq!(sim_err.code, "workspace.invalid_schema");
    }

    let max_len = "A".repeat(64);
    let ok = parse_toml(&doc(&format!(
        "[[prove.fuzz]]\nname = \"{max_len}\"\npackage = \"p\"\ntarget = \"t\"\n"
    )))
    .expect("64-char name allowed");
    assert_eq!(ok.prove.fuzz[0].name.len(), 64);
}

#[test]
fn prove_paths_and_globs_validation() {
    for bad_dir in [
        "",
        "/",
        "/etc/passwd",
        "a\\b",
        "a//b",
        "a//",
        ".",
        "..",
        "../escape",
        "a/../b",
        "./a",
        "a/*/b",
        "a/?/b",
        "a\tb",
        "a\nb",
    ] {
        let promote_err = parse_toml(&doc(&format!(
            "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\npromote_dir = {bad_dir:?}\n"
        )))
        .expect_err("invalid promote_dir");
        assert_eq!(
            promote_err.code, "workspace.invalid_schema",
            "promote_dir: {bad_dir:?}"
        );

        let lake_err = parse_toml(&doc(&format!("[prove.formal]\nlake_dir = {bad_dir:?}\n")))
            .expect_err("invalid lake_dir");
        assert_eq!(
            lake_err.code, "workspace.invalid_schema",
            "lake_dir: {bad_dir:?}"
        );
    }

    for bad_glob in [
        "", "/abs/**", "a\\b", "a//b", ".", "..", "../up", "foo**bar", "***",
    ] {
        let err = parse_toml(&doc(&format!(
            "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\ninputs = [{bad_glob:?}]\n"
        )))
        .expect_err("invalid inputs glob");
        assert_eq!(err.code, "workspace.invalid_glob", "glob: {bad_glob:?}");
    }
}

#[test]
fn prove_ranges_seeds_and_cross_field_rules() {
    // Range boundaries.
    for bad in [
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nmax_runs = 0\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nmax_runs = 10000001\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nmax_runs = -1\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nmax_input_bytes = 0\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nmax_input_bytes = 16777217\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\ntimeout_ms = 99\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\ntimeout_ms = 3600001\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nseeds = 0\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nseeds = 100001\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nticks = 0\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nticks = 1000001\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nnodes = 0\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nnodes = 65\n",
        // Fuzz lib target requires entry.
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget_kind = \"lib\"\ntarget = \"t\"\n",
        // Sim workspace requires package + target and forbids suite / lib.
        "[[prove.sim]]\nname = \"s\"\nkind = \"workspace\"\ntarget = \"t\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"workspace\"\npackage = \"p\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"workspace\"\npackage = \"p\"\ntarget = \"t\"\nsuite = \"qa\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"workspace\"\npackage = \"p\"\ntarget_kind = \"lib\"\ntarget = \"t\"\n",
        // Sim builtin forbids package / target / lib / unknown suite.
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\npackage = \"p\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\ntarget = \"t\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\ntarget_kind = \"lib\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nsuite = \"fuzz\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nsuite = \"\"\n",
        // Seed parsing (u64 decimal or 0x hex only).
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"0x\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"0xzz\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"+1\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"-1\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \" 42\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"18446744073709551616\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = \"0x10000000000000000\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nseed = 42\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nseed = \"not-a-seed\"\n",
        // Bad types and enum spellings (top-level bare key before [workspace] and [prove] tables).
        "[prove]\nsandbox = \"strict\"\n",
        "[prove]\nread_patch = \"trace\"\n",
        "[prove]\nfail_on_unverified = \"yes\"\n",
        "[prove]\nfuzz = {}\n",
        "[prove]\nsim = \"bad\"\n",
        "[prove]\nformal = []\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"\"\ntarget = \"t\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nengine = \"honggfuzz\"\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\ntarget_kind = \"bench\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"remote\"\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\ncheck_determinism = 1\n",
        "[prove.formal]\nforbid_sorry = \"no\"\n",
        "[prove.formal]\nrust_backend = \"verus\"\n",
        "[prove.formal]\nrequire_verified = 1\n",
        "[prove.formal]\nlean_targets = [\"\"]\n",
        "[prove.formal]\nallowed_axioms = [\"bad\\u0000ax\"]\n",
        "[prove.formal]\nrust_packages = [\"\"]\n",
    ] {
        let err = parse_toml(&doc(bad)).expect_err("invalid [prove] schema");
        assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        assert_eq!(err.exit, 2);
    }

    // Unknown keys fail with workspace.unknown_key.
    for unknown in [
        "[prove]\nextra = true\n",
        "[[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\nextra = 1\n",
        "[[prove.sim]]\nname = \"s\"\nkind = \"builtin\"\nextra = 1\n",
        "[prove.formal]\nextra = 1\n",
    ] {
        let err = parse_toml(&doc(unknown)).expect_err("unknown [prove] key");
        assert_eq!(err.code, "workspace.unknown_key", "case: {unknown}");
        assert_eq!(err.exit, 2);
    }
}
