//! The bridge lock chain on real lock paths: root publish (20) is released
//! before the vendor hold (21) and the build-dir hold (27), and one execution
//! (28, 35, 50, 60) runs while both are held. Requesting 21 under 27 fails.
//! `test_bridge_lock_order_real_path` drives the real `plan`, `preflight_gc`,
//! `prepare`, `Scheduler::execute`, and `finish` for a dev run and for an
//! in-process gate followed by its seal (70, then 80 and 90), all on one
//! thread under the always-on rank tracker.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{collections::BTreeMap, fs};

use xqua_bridge::{BridgeContext, Purpose, parse_bridge_argv};
use xqua_build::{
    ActionSpec, Budget, Mount, ProcessOutcome, RelPath, RunRequest, Scheduler, Sink, Stream,
    default_env, resolve_tool,
};
use xqua_cas::{Cas, RootId};
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, LockMode, RealFs, lock_with};
use xqua_record::{EventLog, EvidenceBody, EvidenceLog};

struct NullSink;

impl Sink for NullSink {
    fn data(&mut self, _stream: Stream, _bytes: &[u8]) {}
}

#[test]
fn test_bridge_lock_order() {
    let dir = xqua_test_support::scratch("bridge-lock-order");
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let cas = Cas::new(&home, &host);
    let fs = RealFs;
    let vendor_lock = xqua_bridge::vendor_lock_path(&home, "0123456789abcdef");
    let build_lock = xqua_bridge::build_lock_path(&home, "fedcba9876543210");

    // 20: the vendor root is retained and released before 21 is requested.
    let blob = cas.put_blob(b"vendored").expect("blob");
    cas.retain(
        &RootId::parse("vendor-0123456789abcdef").expect("root"),
        &[blob.to_string()],
    )
    .expect("retain");
    let vendor = lock_with(&fs, &vendor_lock, LockMode::Shared, None, host.clock).expect("21");
    let build = lock_with(&fs, &build_lock, LockMode::Exclusive, None, host.clock).expect("27");

    // 28, 35, 50, 60: one scheduler execution under 21 and 27.
    let env = default_env(&BTreeMap::new());
    let path = env.get("PATH").cloned().unwrap_or_default();
    let spec = ActionSpec {
        tool: resolve_tool("sh", &path).expect("sh"),
        argv: vec!["sh".into(), "-c".into(), "true".into()],
        cwd: RelPath::parse(".").expect("cwd"),
        inputs: BTreeMap::new(),
        env,
        host: "test-host".into(),
        target: "test-target".into(),
        outputs: Vec::new(),
    };
    let scheduler = Scheduler::new(
        &home,
        &host,
        Budget {
            cpu: 1,
            mem_bytes: 1 << 30,
            mem_per_job: 1 << 30,
            output_bytes: 1 << 20,
        },
    );
    let outcome = scheduler
        .execute(RunRequest {
            spec,
            workdir: dir.clone(),
            session: "s".into(),
            checkout: "c".into(),
            no_cache: true,
            cancel: None,
            slot_wait: xqua_build::SlotWait::Deadline,
            base_env: Default::default(),
            scratch: None,
            inherit: Vec::new(),
            sandbox: None,
            sink: Box::new(NullSink),
            read_patch: xqua_os::ReadPatchMode::Auto,
            read_patch_allowed_ro: Vec::new(),
            read_patch_root: None,
            crate_reads: None,
            staged_snapshots: None,
            looks: None,
        })
        .expect("execution under 21 and 27");
    assert_eq!(outcome.record().outcome, ProcessOutcome::Exited { exit: 0 });

    // Descending: 21 while holding 27 is an invariant failure, not a wait.
    let other = xqua_bridge::vendor_lock_path(&home, "aaaaaaaaaaaaaaaa");
    let error = lock_with(&fs, &other, LockMode::Shared, None, host.clock)
        .err()
        .expect("21 under 27 must fail");
    assert_eq!(error.code, "lock.order");
    // So is 20 (a root publish) while a vendor hold is live.
    drop(build);
    let error = cas
        .retain(
            &RootId::parse("vendor-late").expect("root"),
            &[blob.to_string()],
        )
        .expect_err("20 under 21 must fail");
    assert_eq!(error.code, "lock.order");
    drop(vendor);
    cas.retain(
        &RootId::parse("vendor-late").expect("root"),
        &[blob.to_string()],
    )
    .expect("20 after the holds drop");
}

/// A path-only workspace on the pinned toolchain: no registry package, so no
/// fetch is needed, and every bridge step still runs for real.
fn path_only_workspace(dir: &std::path::Path) -> std::path::PathBuf {
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src")).expect("ws");
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"lockapp\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(ws.join("src/lib.rs"), "pub fn lockapp() {}\n").expect("lib");
    fs::write(
        ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"lockapp\"\nversion = \"0.1.0\"\n",
    )
    .expect("lock");
    fs::write(
        ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n",
    )
    .expect("toolchain");
    fs::canonicalize(&ws).expect("canonical ws")
}

#[test]
fn test_bridge_lock_order_real_path() {
    let dir = xqua_test_support::scratch("bridge-lock-order-real");
    let home_dir = dir.join("home");
    fs::create_dir_all(&home_dir).expect("home dir");
    fs::write(home_dir.join("config.toml"), "[gc]\ngrace_secs = 0\n").expect("config");
    let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
    let host = Host::real();
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    let cas = Cas::new(&home, &host);
    let fs_seam = RealFs;
    let root = path_only_workspace(&dir);
    let argv: Vec<String> = ["xqua", "build", "--via", "cargo"]
        .iter()
        .map(|arg| arg.to_string())
        .collect();
    let args = parse_bridge_argv(&argv).expect("argv").expect("bridge");
    let blob = cas.put_blob(b"probe").expect("blob");

    for purpose in [Purpose::Dev, Purpose::Gate] {
        let ctx = BridgeContext {
            root: root.clone(),
            cwd_rel: RelPath::parse(".").expect("cwd"),
            checkout_id: xqua_bridge::fallback_checkout_id(&root),
            session: Some("0123456789abcdef0123456789abcdef".to_string()),
            purpose,
        };
        let plan = xqua_bridge::plan(&host, &home, &cas, &ctx, &args).expect("plan");
        let vendor_id = plan.vendor_id.clone();
        xqua_bridge::preflight_gc(&host, &home, &cas, &plan).expect("preflight gc");
        let prepared = xqua_bridge::prepare(&host, &home, &cas, plan).expect("prepare");

        // The tracker sees the real holds: 20 under 21 and 27, and another
        // vendor lock (21) under 27, are both refused, never waited on.
        let error = cas
            .retain(&RootId::parse("probe").expect("root"), &[blob.to_string()])
            .expect_err("20 under the bridge holds");
        assert_eq!(error.code, "lock.order", "{purpose:?}");
        let other = xqua_bridge::vendor_lock_path(&home, "ffffffffffffffffffffffffffffffff");
        let error = lock_with(&fs_seam, &other, LockMode::Shared, None, host.clock)
            .err()
            .expect("21 under 27");
        assert_eq!(error.code, "lock.order", "{purpose:?}");

        // 28, 35, 50, 60: the real cargo action under 21 and 27.
        let mut inputs = BTreeMap::new();
        inputs.insert(
            Mount::parse("worktree").expect("mount"),
            xqua_build::tree_from_paths(
                host.fs,
                &cas,
                &root,
                &[RelPath::parse("Cargo.toml").expect("path")],
            )
            .expect("tree"),
        );
        let spec = prepared.action_spec(inputs);
        let config = home.config(&host).expect("config");
        let outcome = Scheduler::new(&home, &host, Budget::from_config(&config))
            .execute(RunRequest {
                spec,
                workdir: root.clone(),
                session: "s".into(),
                checkout: "c".into(),
                no_cache: true,
                cancel: None,
                slot_wait: xqua_build::SlotWait::Deadline,
                base_env: Default::default(),
                scratch: None,
                inherit: Vec::new(),
                sandbox: None,
                sink: Box::new(NullSink),
                read_patch: xqua_os::ReadPatchMode::Auto,
                read_patch_allowed_ro: Vec::new(),
                read_patch_root: None,
                crate_reads: None,
                staged_snapshots: None,
                looks: None,
            })
            .expect("cargo under 21 and 27");
        assert_eq!(
            outcome.record().outcome,
            ProcessOutcome::Exited { exit: 0 },
            "{purpose:?}"
        );
        let receipt = prepared
            .finish(&host, &home, &cas, outcome.record())
            .expect("finish");
        assert_eq!(receipt.value["purpose"], purpose.as_str());
        assert_eq!(receipt.value["vendor_id"], vendor_id.as_str());

        // Everything is released: 20 is legal again.
        cas.retain(&RootId::parse("probe").expect("root"), &[blob.to_string()])
            .expect("20 after finish");

        // The seal: action evidence (80, 90), and for a gate the session lock
        // (70) then gate evidence (80, 90), then the event (90).
        let evidence = EvidenceLog::new(&home, &host);
        let body = |kind: &str| EvidenceBody {
            v: 1,
            kind: kind.to_string(),
            ..EvidenceBody::default()
        };
        evidence.append(body("action")).expect("action evidence");
        if purpose == Purpose::Gate {
            let session_lock = home
                .path("sessions")
                .join("0123456789abcdef0123456789abcdef")
                .join(".lock");
            fs::create_dir_all(session_lock.parent().expect("parent")).expect("session dir");
            let held = lock_with(
                &fs_seam,
                &session_lock,
                LockMode::Exclusive,
                None,
                host.clock,
            )
            .expect("70");
            evidence
                .append(body("gate"))
                .expect("gate evidence under 70");
            drop(held);
        }
        EventLog::new(&home, &host)
            .append(
                "build.completed",
                Default::default(),
                Default::default(),
                serde_json::json!({}),
            )
            .expect("event");
    }
}
