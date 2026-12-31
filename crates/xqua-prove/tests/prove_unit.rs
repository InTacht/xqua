#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

use xqua_build::Budget;
use xqua_cas::{
    Cas, RootId,
    hash::{hash, hex_encode, is_hex64},
};
use xqua_eco_rust::{
    LeanToolchainPin, LeanToolchainSource, ResolvedLeanToolchain, XquaLock, check_lean_locked,
};
use xqua_home::{Home, MapEnv, ProveConfig};
use xqua_os::{Host, ReadPatchMode, SandboxMode};
use xqua_prove::{
    BuiltinSimOutcome, BuiltinSimQuery, CorpusEntry, CrashArtifact, FormalIndexEntry, FormalReport,
    FuzzTargetReport, MAX_CORPUS_ENTRIES_PER_TARGET, MAX_CRASH_ARTIFACTS_PER_TARGET,
    MAX_EVIDENCE_PROVE_KEYS, MAX_SHRINK_STEPS, ProveCommand, ProveEnv, ProveLane, ProveRequest,
    RustFormalReport, SimTargetReport,
    corpus::{
        commit_fuzz_target, enforce_corpus_cap, enforce_crash_cap, record_formal_certificate,
        workspace_key,
    },
    dst::{run_builtin_dst_target, run_workspace_dst_target},
    formal::{parse_and_audit_lean_json, run_lean_formal},
    parse_prove_argv,
    promote::promote_crash,
    proof_summary::finalize_prove_summary,
    reject_gate_prove_overrides,
    rust_formal::run_rust_formal,
    shrink::{compute_failure_signature, shrink_input},
};
use xqua_workspace::{
    ProveFormalSpec, ProveSimKind, ProveSimSpec, ProveSpec, ProveTargetKind, RustFormalBackend,
    ScopePolicy,
};

fn test_home_and_ws(tag: &str) -> (Home, PathBuf, String) {
    let root = xqua_test_support::scratch(tag);
    let home_dir = root.join("home");
    let ws_root = root.join("ws");
    std::fs::create_dir_all(&home_dir).expect("mkdir home");
    std::fs::create_dir_all(&ws_root).expect("mkdir ws");

    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let ws_key = workspace_key(host.fs, &ws_root).expect("ws_key");
    (home, ws_root, ws_key)
}

fn test_env(ws_root: PathBuf, ws_key: String) -> ProveEnv {
    ProveEnv {
        ws_root,
        ws_key,
        prove_spec: ProveSpec::default(),
        prove_config: ProveConfig::default(),
        scope: ScopePolicy::default(),
        budget: Budget {
            cpu: 2,
            mem_bytes: 1024 * 1024 * 1024,
            mem_per_job: 256 * 1024 * 1024,
            output_bytes: 4 * 1024 * 1024,
        },
        supervisor: None,
        sandbox: SandboxMode::Off,
        read_patch: ReadPatchMode::Off,
        host_triple: "x86_64-unknown-linux-gnu".to_string(),
        xqua_lock: None,
        rust_toolchain: Some("1.97.1".to_string()),
        affected_assumption: None,
        extra_env: BTreeMap::new(),
        withheld_target_dir: None,
    }
}

fn compile_rust_helper(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs = dir.join(format!("{name}.rs"));
    let bin = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&rs, src).expect("write helper rs");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let status = Command::new(rustc)
        .arg(&rs)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("spawn rustc");
    assert!(status.success(), "rustc failed compiling {name}");
    bin
}

#[test]
fn shrinker_ddmin_handles_prefix_len_le_1_and_header_strip() {
    let host = Host::real();

    // Libtest boilerplate headers must be stripped so distinct panics do not collapse.
    let out_a = b"running 1 test\ntest fuzz_a ... FAILED\nfailures:\n---- fuzz_a stdout ----\nthread 'fuzz_a' panicked at src/lib.rs:10:5:\nalpha panic\ntest result: FAILED. 0 passed; 1 failed;\n";
    let out_b = b"running 1 test\ntest fuzz_a ... FAILED\nfailures:\n---- fuzz_a stdout ----\nthread 'fuzz_a' panicked at src/lib.rs:10:5:\nbeta panic\ntest result: FAILED. 0 passed; 1 failed;\n";
    let sig_a = compute_failure_signature(Some(101), None, out_a, b"");
    let sig_b = compute_failure_signature(Some(101), None, out_b, b"");
    assert_ne!(sig_a.tag, sig_b.tag);

    // Multi-byte ddmin + prefix/suffix trim shrinks to minimal trigger `BUG!`.
    let sig = compute_failure_signature(Some(101), None, b"", b"panicked at src/a.rs:1:1:\nboom\n");
    let initial = b"aaaaBUG!extra_trailing_junk_1234567890";
    let min = shrink_input(initial, &sig, MAX_SHRINK_STEPS, 5_000, host.clock, |cand| {
        if cand.windows(4).any(|w| w == b"BUG!") {
            Ok(Some(sig.clone()))
        } else {
            Ok(None)
        }
    })
    .expect("shrink");
    assert_eq!(min, b"BUG!");

    // len == 1 skips Phase 1/2 (no len/2 == 0 spin) and simplifies byte in Phase 3.
    let min_one = shrink_input(b"Z", &sig, MAX_SHRINK_STEPS, 5_000, host.clock, |cand| {
        if cand.len() == 1 {
            Ok(Some(sig.clone()))
        } else {
            Ok(None)
        }
    })
    .expect("shrink len 1");
    assert_eq!(min_one, vec![0x00]);

    // Empty input returns immediately.
    let min_empty = shrink_input(b"", &sig, MAX_SHRINK_STEPS, 5_000, host.clock, |_| {
        panic!("test_fn must not be called for empty input");
    })
    .expect("shrink empty");
    assert!(min_empty.is_empty());
}

#[test]
fn corpus_caps_eviction_and_gc_pinning() {
    // Corpus cap: oldest non-declared-seed entries evicted first; declared seeds retained.
    let mut entries = Vec::new();
    for i in 0..(MAX_CORPUS_ENTRIES_PER_TARGET + 10) {
        let key = hex_encode(&hash("test/corpus", &[&(i as u64).to_le_bytes()]));
        entries.push(CorpusEntry {
            blob_key: key,
            size_bytes: 4,
            cov_digest: format!("{i:016x}"),
            declared_seed: i < 5,
            added_at_ms: i as u64,
        });
    }
    enforce_corpus_cap(&mut entries);
    assert_eq!(entries.len(), MAX_CORPUS_ENTRIES_PER_TARGET);
    assert_eq!(entries.iter().filter(|e| e.declared_seed).count(), 5);
    // Oldest non-declared seeds (5..15) were evicted; 15 remains.
    assert!(entries.iter().any(|e| e.added_at_ms == 15));
    assert!(!entries.iter().any(|e| e.added_at_ms == 5));

    // Crash cap: oldest promoted crashes evicted before unpromoted crashes.
    let mut crashes = Vec::new();
    for i in 0..(MAX_CRASH_ARTIFACTS_PER_TARGET + 4) {
        let blob = hex_encode(&hash("test/crash", &[&(i as u64).to_le_bytes()]));
        crashes.push(CrashArtifact {
            crash_id: format!("c{i:04}"),
            target: "fuzz_t".to_string(),
            raw_blob: blob.clone(),
            minimized_blob: blob,
            raw_size: 4,
            minimized_size: 4,
            minimized_preview_hex: "00000000".to_string(),
            minimized_preview_utf8: Some("....".to_string()),
            failure_sig: format!("sig-{i}"),
            panic_message: None,
            panic_location: None,
            repro_cmd: "cmd".to_string(),
            seed_hex: "0x0000000000000001".to_string(),
            added_at_ms: i as u64,
            promoted_path: (i < 6).then(|| format!("tests/r_{i}.rs")),
        });
    }
    enforce_crash_cap(&mut crashes);
    assert_eq!(crashes.len(), MAX_CRASH_ARTIFACTS_PER_TARGET);
    assert!(!crashes.iter().any(|c| c.crash_id == "c0000"));
    assert!(crashes.iter().any(|c| c.crash_id == "c0004"));
    assert!(crashes.iter().any(|c| c.crash_id == "c0006"));

    // CAS pinning protects corpus and formal blobs across GC sweeps (`gc_grace_secs = 0`).
    let (home, _ws_root, ws_key) = test_home_and_ws("prove-gc");
    let host = Host::real();
    std::fs::write(home.path("config.toml"), "[gc]\ngrace_secs = 0\n").expect("write cfg");
    let cas = Cas::new(&home, &host);

    let seed_blob = cas.put_blob(b"seed-payload").expect("put seed");
    let idx = commit_fuzz_target(
        &home,
        &host,
        &ws_key,
        "fuzz_gc",
        vec![CorpusEntry {
            blob_key: seed_blob.as_str().to_string(),
            size_bytes: 12,
            cov_digest: "0123456789abcdef".to_string(),
            declared_seed: true,
            added_at_ms: 1,
        }],
        Vec::new(),
    )
    .expect("commit fuzz");
    assert!(idx.tree_hash.is_some());

    let olean_blob = cas.put_blob(b"olean-bytes").expect("put olean");
    let olean_manifest = xqua_cas::canonical_json(&serde_json::json!({
        "v": 1,
        "entries": [{
            "path": "Main.olean",
            "kind": "file",
            "size": 11,
            "blob": olean_blob.as_str(),
            "exec": false,
        }]
    }))
    .expect("manifest");
    let olean_tree = cas.put_tree(&olean_manifest).expect("put tree");
    let audit_blob = cas.put_blob(b"{}").expect("put audit");
    let log_blob = cas.put_blob(b"ok").expect("put log");
    let rp_blob = cas.put_blob(b"{}").expect("put rp");
    let cert_key = hex_encode(&hash("test/formal-cert", &[b"k"]));
    record_formal_certificate(
        &home,
        &host,
        &ws_key,
        FormalIndexEntry {
            key: cert_key,
            olean_tree: olean_tree.as_str().to_string(),
            audit_blob: audit_blob.as_str().to_string(),
            audit_size: 2,
            log_blob: log_blob.as_str().to_string(),
            log_size: 2,
            read_patch_blob: rp_blob.as_str().to_string(),
            read_patch_size: 2,
            created_at_ms: 1,
        },
    )
    .expect("record formal");

    assert!(
        cas.root_exists(&RootId::parse(format!("prove-corpus-{ws_key}")).expect("r1"))
            .expect("corpus root")
    );
    assert!(
        cas.root_exists(&RootId::parse(format!("prove-formal-{ws_key}")).expect("r2"))
            .expect("formal root")
    );

    let unpinned_blob = cas.put_blob(b"unpinned-garbage").expect("put unpinned");
    let gc = cas.gc(false).expect("gc");
    assert!(
        gc.removed
            .iter()
            .any(|r| r.contains(unpinned_blob.as_str()))
    );
    assert!(cas.get_blob(&seed_blob).is_ok());
    assert!(cas.get_blob(&olean_blob).is_ok());
    assert!(cas.get_blob(&audit_blob).is_ok());
    assert!(cas.get_blob(&rp_blob).is_ok());
}

#[test]
fn lean_pin_axiom_audit_and_cas_record_missing() {
    let allowed = vec![
        "propext".to_string(),
        "Classical.choice".to_string(),
        "Quot.sound".to_string(),
    ];

    // Clean audit passes.
    let clean = serde_json::json!({
        "schema": "xqua.lean_audit.v1",
        "declarations": [
            {"name": "Main.thm1", "kind": "thm", "axioms": ["propext"], "is_unsafe": false, "implemented_by": false},
            {"name": "Main.helper", "kind": "def", "axioms": [], "is_unsafe": false, "implemented_by": false}
        ]
    });
    let outcome =
        parse_and_audit_lean_json(&serde_json::to_vec(&clean).expect("json"), true, &allowed)
            .expect("clean audit");
    assert_eq!(outcome.theorems_verified, vec!["Main.thm1"]);
    assert_eq!(outcome.axioms_used, vec!["propext"]);
    assert_eq!(outcome.sorry_count, 0);

    // `sorryAx` rejected with exit 4 (`prove.lean_sorry_detected`).
    let with_sorry = serde_json::json!({
        "schema": "xqua.lean_audit.v1",
        "declarations": [
            {"name": "Main.thm_sorry", "kind": "thm", "axioms": ["sorryAx"], "is_unsafe": false, "implemented_by": false}
        ]
    });
    let err = parse_and_audit_lean_json(
        &serde_json::to_vec(&with_sorry).expect("json"),
        true,
        &allowed,
    )
    .expect_err("sorry must fail");
    assert_eq!(err.code, "prove.lean_sorry_detected");
    assert_eq!(err.exit, 4);

    // `forbid_sorry = false` allows `sorryAx` but records `sorry_count > 0`.
    let allowed_sorry = parse_and_audit_lean_json(
        &serde_json::to_vec(&with_sorry).expect("json"),
        false,
        &allowed,
    )
    .expect("sorry allowed");
    assert_eq!(allowed_sorry.sorry_count, 1);

    // Untracked axiom rejected with exit 4 (`prove.lean_untracked_axiom`).
    let untracked = serde_json::json!({
        "schema": "xqua.lean_audit.v1",
        "declarations": [
            {"name": "Main.thm_ax", "kind": "thm", "axioms": ["CustomAxiom"], "is_unsafe": false, "implemented_by": false}
        ]
    });
    let err = parse_and_audit_lean_json(
        &serde_json::to_vec(&untracked).expect("json"),
        true,
        &allowed,
    )
    .expect_err("untracked axiom must fail");
    assert_eq!(err.code, "prove.lean_untracked_axiom");
    assert_eq!(err.exit, 4);

    // `is_unsafe` and `implemented_by` rejected with exit 4 (`prove.lean_unsafe_or_implemented_by`).
    let is_unsafe = serde_json::json!({
        "schema": "xqua.lean_audit.v1",
        "declarations": [
            {"name": "Main.bad_unsafe", "kind": "def", "axioms": [], "is_unsafe": true, "implemented_by": false}
        ]
    });
    let err = parse_and_audit_lean_json(
        &serde_json::to_vec(&is_unsafe).expect("json"),
        true,
        &allowed,
    )
    .expect_err("unsafe must fail");
    assert_eq!(err.code, "prove.lean_unsafe_or_implemented_by");
    assert_eq!(err.exit, 4);

    let impl_by = serde_json::json!({
        "schema": "xqua.lean_audit.v1",
        "declarations": [
            {"name": "Main.bad_impl", "kind": "def", "axioms": [], "is_unsafe": false, "implemented_by": true}
        ]
    });
    let err =
        parse_and_audit_lean_json(&serde_json::to_vec(&impl_by).expect("json"), true, &allowed)
            .expect_err("implemented_by must fail");
    assert_eq!(err.code, "prove.lean_unsafe_or_implemented_by");
    assert_eq!(err.exit, 4);

    // Lean pin verification: missing vs mismatch vs exact match.
    let resolved = ResolvedLeanToolchain {
        host: "x86_64-unknown-linux-gnu".to_string(),
        channel: "leanprover/lean4:v4.14.0".to_string(),
        version: "4.14.0".to_string(),
        lean: PathBuf::from("/opt/lean/bin/lean"),
        lake: PathBuf::from("/opt/lean/bin/lake"),
        lean_hash: "a".repeat(64),
        lake_hash: "b".repeat(64),
        lib_digest: "c".repeat(64),
        lake_version: "Lake 5.0.0".to_string(),
        source: LeanToolchainSource::Elan,
    };
    let err = check_lean_locked(&resolved, None).expect_err("unpinned");
    assert_eq!(err.code, "prove.lean_unpinned");
    assert_eq!(err.exit, 2);

    let mut lock = XquaLock::empty();
    lock.upsert_lean(LeanToolchainPin {
        host: resolved.host.clone(),
        channel: resolved.channel.clone(),
        version: resolved.version.clone(),
        lean_hash: "d".repeat(64),
        lake_hash: resolved.lake_hash.clone(),
        source: "elan".to_string(),
    });
    let err = check_lean_locked(&resolved, Some(&lock)).expect_err("mismatch");
    assert_eq!(err.code, "prove.lean_toolchain_mismatch");
    assert_eq!(err.exit, 4);

    // `cas.record_missing` error code contract.
    let (home, ws_root, ws_key) = test_home_and_ws("lean-missing");
    let host = Host::real();
    let cas = Cas::new(&home, &host);
    let err = cas.get_record(&"f".repeat(64)).expect_err("missing record");
    assert_eq!(err.code, "cas.record_missing");

    // `run_lean_formal` with missing toolchain: honest `unverified` in umbrella mode, `prove.lean_missing` under `--require`.
    let mut env = test_env(ws_root, ws_key.clone());
    env.extra_env.insert("PATH".to_string(), String::new());
    let spec = ProveFormalSpec {
        lean_targets: vec!["Main".to_string()],
        ..ProveFormalSpec::default()
    };
    let mut opts = xqua_prove::FormalRunOptions::default();
    if std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p).all(|d| !d.join("lean").exists() && !d.join("elan").exists())
        })
        .unwrap_or(true)
    {
        let rep = run_lean_formal(&home, &host, &env, &ws_key, &spec, &opts)
            .expect("umbrella missing lean succeeds honestly");
        assert!(!rep.lean_available);
        assert!(rep.lean_passed);
        assert!(
            rep.unverified
                .contains(&"formal:lean:toolchain_missing".to_string())
        );

        opts.require = true;
        let err = run_lean_formal(&home, &host, &env, &ws_key, &spec, &opts)
            .expect_err("require missing lean fails closed");
        assert_eq!(err.code, "prove.lean_missing");
        assert_eq!(err.exit, 2);
    }
}

#[test]
fn dst_seed_determinism_and_nondeterminism_catch() {
    let (home, ws_root, ws_key) = test_home_and_ws("prove-dst");
    let host = Host::real();
    let env = test_env(ws_root.clone(), ws_key);

    // Built-in DST pass and failure mapping.
    let mut seen_query: Option<BuiltinSimQuery> = None;
    let query = BuiltinSimQuery {
        suite: Some("qa".to_string()),
        seed: Some("0x42".to_string()),
        seeds: Some(2),
        ticks: Some(8),
        nodes: Some(2),
        check_determinism: Some(true),
    };
    let rep = run_builtin_dst_target(&env, None, &query, &mut |q| {
        seen_query = Some(q.clone());
        Ok(BuiltinSimOutcome {
            exit: 0,
            check_determinism: true,
            backend: "instrumented".to_string(),
            seeds: 2,
            ticks: 8,
            nodes: 2,
            root_seed_hex: "0x0000000000000042".to_string(),
            suites_passed: vec!["qa".to_string()],
            suites_failed: Vec::new(),
            rng_trace_digests: BTreeMap::from([("qa".to_string(), "a".repeat(64))]),
            repro_banner: None,
        })
    })
    .expect("builtin pass");
    assert!(rep.passed);
    assert_eq!(seen_query.as_ref().expect("q").ticks, Some(8));

    let fail_rep = run_builtin_dst_target(&env, None, &query, &mut |_| {
        Ok(BuiltinSimOutcome {
            exit: 1,
            check_determinism: true,
            backend: "instrumented".to_string(),
            seeds: 2,
            ticks: 8,
            nodes: 2,
            root_seed_hex: "0x0000000000000042".to_string(),
            suites_passed: Vec::new(),
            suites_failed: vec!["qa".to_string()],
            rng_trace_digests: BTreeMap::new(),
            repro_banner: None,
        })
    })
    .expect("builtin fail");
    assert!(!fail_rep.passed);
    assert_eq!(fail_rep.failed_seeds.len(), 1);
    assert!(fail_rep.repro_banner.is_some());

    // Workspace DST helper compiled with rustc.
    let helper_dir = xqua_test_support::scratch("dst-helper");
    let det_bin = compile_rust_helper(
        &helper_dir,
        "det_dst",
        r#"
        fn main() {
            let seed = std::env::var("XQUA_SIM_SEED").unwrap_or_default();
            let ticks = std::env::var("XQUA_SIM_TICKS").unwrap_or_default();
            let nodes = std::env::var("XQUA_SIM_NODES").unwrap_or_default();
            let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
            std::fs::write(&trace_out, format!("{seed}:{ticks}:{nodes}")).unwrap();
            if seed == "0x0000000000000099" {
                eprintln!("invariant broken for seed {seed}");
                std::process::exit(1);
            }
        }
        "#,
    );

    let spec = ProveSimSpec {
        name: "dst_det".to_string(),
        kind: ProveSimKind::Workspace,
        package: Some("demo".to_string()),
        target_kind: ProveTargetKind::Bin,
        target: Some("det_dst".to_string()),
        suite: None,
        seeds: 3,
        ticks: 16,
        nodes: 2,
        seed: Some("0x10".to_string()),
        check_determinism: true,
    };
    let ok_rep = run_workspace_dst_target(
        &home, &host, &env, &spec, &det_bin, None, None, None, None, None,
    )
    .expect("deterministic pass");
    assert!(ok_rep.passed);
    assert_eq!(ok_rep.seeds_passed, 3);
    assert_eq!(ok_rep.rng_trace_digests.len(), 3);

    // Deterministic invariant failure on seed 0x99 records repro_cmd and failed_seeds.
    let fail_dst = run_workspace_dst_target(
        &home,
        &host,
        &env,
        &spec,
        &det_bin,
        Some("0x99"),
        Some(1),
        None,
        None,
        None,
    )
    .expect("deterministic failure returns report");
    assert!(!fail_dst.passed);
    assert_eq!(fail_dst.failed_seeds.len(), 1);
    assert_eq!(
        fail_dst.failed_seeds[0].repro_cmd,
        "xqua prove sim --target dst_det --seed 0x0000000000000099 --ticks 16 --nodes 2"
    );

    // Nondeterministic binary diverges between run 1 and run 2 -> `prove.nondeterminism_detected` (exit 4).
    let counter_file = helper_dir.join("nondet_counter.txt");
    std::fs::write(&counter_file, "0").expect("counter");
    let nondet_src = format!(
        r#"
        fn main() {{
            let counter_path = std::path::Path::new({:?});
            let cur: u64 = std::fs::read_to_string(counter_path).unwrap().trim().parse().unwrap();
            std::fs::write(counter_path, (cur + 1).to_string()).unwrap();
            let trace_out = std::env::var("XQUA_SIM_TRACE_OUT").unwrap();
            std::fs::write(&trace_out, format!("run-{{cur}}")).unwrap();
        }}
        "#,
        counter_file.to_string_lossy()
    );
    let nondet_bin = compile_rust_helper(&helper_dir, "nondet_dst", &nondet_src);
    let err = run_workspace_dst_target(
        &home,
        &host,
        &env,
        &spec,
        &nondet_bin,
        Some("0x1"),
        Some(1),
        None,
        None,
        Some(true),
    )
    .expect_err("nondeterminism must fail");
    assert_eq!(err.code, "prove.nondeterminism_detected");
    assert_eq!(err.exit, 4);
}

#[test]
fn finalize_prove_summary_gates_and_rust_formal_missing() {
    let (home, ws_root, ws_key) = test_home_and_ws("prove-summary");
    let host = Host::real();
    let mut env = test_env(ws_root.clone(), ws_key.clone());
    env.affected_assumption = Some("affected:base=HEAD,widened=none".to_string());

    // Gate override refusal and CLI parsing.
    let gate_err = reject_gate_prove_overrides(&[
        "xqua".to_string(),
        "prove".to_string(),
        "formal".to_string(),
        "--allow-unpinned".to_string(),
    ])
    .expect_err("gate must forbid --allow-unpinned");
    assert_eq!(gate_err.code, "gate.override_forbidden");

    let parsed = parse_prove_argv(
        &[
            "xqua".to_string(),
            "prove".to_string(),
            "sim".to_string(),
            "--target".to_string(),
            "dst_a".to_string(),
            "--seed".to_string(),
            "0xdeadbeef".to_string(),
        ],
        false,
    )
    .expect("parse argv");
    assert!(matches!(
        parsed.command,
        ProveCommand::Sim {
            target: Some(_),
            ..
        }
    ));

    // Rust formal missing backend: honest unverified when !require, fail closed when require.
    let formal_spec = ProveFormalSpec {
        rust_backend: RustFormalBackend::Kani,
        ..ProveFormalSpec::default()
    };
    env.extra_env.insert("PATH".to_string(), String::new());
    if std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .all(|d| !d.join("cargo-kani").exists() && !d.join("kani").exists())
        })
        .unwrap_or(true)
    {
        let opt = run_rust_formal(&home, &host, &env, &formal_spec, None, false)
            .expect("missing kani non-required");
        let rf = opt.expect("some report");
        assert!(!rf.available);
        assert!(rf.passed);
        assert_eq!(rf.obligations_unverified, vec!["formal:kani:tool_missing"]);

        let err = run_rust_formal(&home, &host, &env, &formal_spec, None, true)
            .expect_err("missing kani required");
        assert_eq!(err.code, "prove.formal_backend_missing");
        assert_eq!(err.exit, 2);
    }

    // `finalize_prove_summary` witness collection, cap check, and posture consistency.
    let cert_key = "a".repeat(64);
    let olean_tree = "b".repeat(64);
    let audit_blob = "c".repeat(64);
    let log_blob = "d".repeat(64);
    let rp_blob = "e".repeat(64);

    let fuzz_report = FuzzTargetReport {
        target: "f1".to_string(),
        package: "pkg".to_string(),
        engine: "native".to_string(),
        runs_executed: 100,
        passed: true,
        corpus_tree: Some("1".repeat(64)),
        sandbox: "landlock-v4".to_string(),
        net_enforced: true,
        read_patch_status: "verified".to_string(),
        read_patch_backend: "seccomp-trace-v1".to_string(),
        ..FuzzTargetReport::default()
    };
    let sim_report = SimTargetReport {
        target: "s1".to_string(),
        kind: "workspace".to_string(),
        passed: true,
        check_determinism: true,
        seeds_total: 4,
        seeds_passed: 4,
        ticks: 16,
        nodes: 2,
        sandbox: "landlock-v4".to_string(),
        net_enforced: true,
        read_patch_status: "verified".to_string(),
        read_patch_backend: "seccomp-trace-v1".to_string(),
        ..SimTargetReport::default()
    };
    let formal_report = FormalReport {
        lean_configured: true,
        lean_available: true,
        lean_passed: true,
        replayed: true,
        toolchain: Some("lean:4.14.0".to_string()),
        theorems_verified_count: 2,
        theorems_verified: vec!["T1".to_string(), "T2".to_string()],
        axioms_used: vec!["propext".to_string()],
        sorry_count: 0,
        cert_record: Some(cert_key.clone()),
        olean_tree: Some(olean_tree.clone()),
        audit_blob: Some(audit_blob.clone()),
        log_blob: Some(log_blob.clone()),
        read_patch_blob: Some(rp_blob.clone()),
        read_patch_status: "verified".to_string(),
        read_patch_backend: "seccomp-trace-v1".to_string(),
        sandbox: "landlock-v4".to_string(),
        net_enforced: true,
        rust_formal: Some(RustFormalReport {
            backend: "kani".to_string(),
            available: false,
            passed: true,
            obligations_unverified: vec!["formal:kani:tool_missing".to_string()],
            ..RustFormalReport::default()
        }),
        ..FormalReport::default()
    };

    let req = ProveRequest {
        command: ProveCommand::Run {
            lanes: Vec::new(),
            target: None,
            seed: None,
        },
        session: None,
        affected: true,
        base: Some("HEAD".to_string()),
        require: false,
        sandbox: None,
        read_patch: None,
        no_cache: false,
        json: true,
        in_gate: false,
    };

    let (summary, roots, proof) = finalize_prove_summary(
        &env,
        &req,
        &[ProveLane::Fuzz, ProveLane::Sim, ProveLane::Formal],
        &[fuzz_report],
        &[sim_report],
        Some(&formal_report),
        &[],
        42,
    )
    .expect("finalize summary");
    assert!(summary.passed);
    assert!(summary.formal_replayed);
    assert_eq!(summary.formal_theorems_verified, 2);
    assert!(
        proof
            .replayed_verified
            .contains(&"prove:formal:replayed_verified".to_string())
    );
    assert!(proof.proven.contains(&"formal:lean:theorems=2".to_string()));
    assert!(proof.proven.contains(&"fuzz:f1:bounded".to_string()));
    assert!(proof.proven.contains(&"sim:s1:dst_checked".to_string()));
    assert!(
        proof
            .unverified
            .contains(&"scope:affected_subset".to_string())
    );
    assert!(
        proof
            .unverified
            .contains(&"formal:kani:tool_missing".to_string())
    );
    assert_eq!(proof.toolchain.as_deref(), Some("lean:4.14.0+rust:1.97.1"));
    assert!(proof.witness_digest.as_deref().is_some_and(is_hex64));
    assert!(roots.records.contains(&cert_key));
    assert!(roots.trees.contains(&olean_tree));

    // Witness cap enforcement (`MAX_EVIDENCE_PROVE_KEYS`).
    let mut big_sim = SimTargetReport {
        target: "big".to_string(),
        kind: "builtin".to_string(),
        passed: true,
        ..Default::default()
    };
    for i in 0..=MAX_EVIDENCE_PROVE_KEYS {
        big_sim
            .read_patch_blobs
            .push(hex_encode(&hash("test/cap", &[&(i as u64).to_le_bytes()])));
    }
    let (_, cap_roots, cap_proof) = finalize_prove_summary(
        &env,
        &req,
        &[ProveLane::Sim],
        &[],
        &[big_sim],
        None,
        &[],
        10,
    )
            .expect("cap summary");
    assert!(cap_roots.witness_cap_exceeded);
    assert_eq!(
        cap_roots.records.len() + cap_roots.trees.len() + cap_roots.blobs.len(),
        MAX_EVIDENCE_PROVE_KEYS
    );
    assert!(
        cap_proof
            .unverified
            .contains(&"prove:witness_cap_exceeded".to_string())
    );

    // Promote protected-path guard check.
    let cas = Cas::new(&home, &host);
    let min_blob = cas.put_blob(b"BUG!").expect("blob");
    commit_fuzz_target(
        &home,
        &host,
        &ws_key,
        "fuzz_prot",
        Vec::new(),
        vec![CrashArtifact {
            crash_id: "deadbeef12345678".to_string(),
            target: "fuzz_prot".to_string(),
            raw_blob: min_blob.as_str().to_string(),
            minimized_blob: min_blob.as_str().to_string(),
            raw_size: 4,
            minimized_size: 4,
            minimized_preview_hex: "42554721".to_string(),
            minimized_preview_utf8: Some("BUG!".to_string()),
            failure_sig: "sig".to_string(),
            panic_message: None,
            panic_location: None,
            repro_cmd: "cmd".to_string(),
            seed_hex: "0x0000000000000001".to_string(),
            added_at_ms: 1,
            promoted_path: None,
        }],
    )
    .expect("commit crash");

    let scope = ScopePolicy {
        protected: vec!["tests/protected/**".to_string()],
        ..Default::default()
    };
    let prot_err = promote_crash(
        &home,
        &host,
        &ws_root,
        &ws_key,
        &ProveSpec::default(),
        &scope,
        "deadbeef12345678",
        Some("fuzz_prot"),
        Some("tests/protected/reg.rs"),
        false,
    )
    .expect_err("protected path must be refused");
    assert_eq!(prot_err.code, "prove.promote_protected_path");
    assert_eq!(prot_err.exit, 2);
}
