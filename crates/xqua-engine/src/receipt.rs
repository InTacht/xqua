//! The engine receipt and owner file.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_bridge::{CrateHold, Note, Purpose};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write, replace_unsynced};

use crate::{
    TestCacheRoots, TestSummary,
    exec::{UnitReport, WhyRerunEntry},
    keys,
    plan::EnginePlan,
};

/// `build/engine/owners/<enginekey>.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Owner {
    pub(crate) v: u32,
    pub(crate) checkout_id: String,
    pub(crate) root: String,
    pub(crate) toolchain_id: String,
    pub(crate) target: String,
    pub(crate) last_used_ms: u64,
    pub(crate) bytes: u64,
}

pub(crate) fn owner_path(home: &Home, enginekey: &str) -> PathBuf {
    home.path("build/engine/owners")
        .join(format!("{enginekey}.json"))
}

pub(crate) fn read_owner_bytes(home: &Home, enginekey: &str) -> Option<u64> {
    std::fs::read(owner_path(home, enginekey))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Owner>(&bytes).ok())
        .map(|owner| owner.bytes)
}

/// Summed file bytes below `dir` (symlinks not followed).
pub(crate) fn tree_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

/// Everything the receipt records.
pub(crate) struct Facts<'a> {
    pub(crate) plan: &'a EnginePlan,
    pub(crate) vendor: &'a CrateHold,
    pub(crate) units: &'a [UnitReport],
    pub(crate) executed: usize,
    pub(crate) fresh: usize,
    pub(crate) racy: usize,
    pub(crate) pruned: bool,
    pub(crate) noop_ms: u64,
    pub(crate) coordinator_ms: u64,
    pub(crate) started_at: u64,
    pub(crate) ended_at: u64,
    pub(crate) exit: i32,
    pub(crate) state: &'static str,
    pub(crate) diagnosis: Option<&'a str>,
    pub(crate) gc_notes: &'a [Note],
    pub(crate) worker_ranks: &'a [u8],
    pub(crate) shared_hits: usize,
    pub(crate) shared_published: usize,
    pub(crate) executed_portable: usize,
    pub(crate) store_bytes: u64,
    pub(crate) store_bytes_source: &'static str,
    pub(crate) shared_from: &'a [Value],
    pub(crate) tests: Option<&'a TestSummary>,
    pub(crate) clippy_driver: Option<(&'a Path, &'a str)>,
    pub(crate) jobserver: &'static str,
    pub(crate) sandbox: &'a str,
    pub(crate) diagnostics: &'a xqua_build::DiagnosticsReport,
    pub(crate) incremental: Value,
    pub(crate) read_patch_mode: &'a str,
    pub(crate) read_patch_backend: &'a str,
    pub(crate) read_patch_verified: usize,
    pub(crate) read_patch_untraced: usize,
    pub(crate) read_patch_truncated: usize,
    pub(crate) external_path_deps: usize,
    pub(crate) why_rerun: Option<&'a [WhyRerunEntry]>,
    pub(crate) remote: Option<&'a crate::remote::RemoteRunStats>,
    pub(crate) test_cache_roots: Option<&'a TestCacheRoots>,
    pub(crate) splice: SpliceReceiptSummary,
}

/// Summary of differential binary splicer activity in this run.
#[derive(Clone, Debug, Default)]
pub(crate) struct SpliceReceiptSummary {
    pub(crate) spliced: usize,
    pub(crate) baseline: usize,
    pub(crate) fallback: usize,
    pub(crate) reasons: Vec<String>,
}

/// A written receipt.
pub(crate) struct Written {
    pub(crate) value: Value,
    pub(crate) path: PathBuf,
    pub(crate) notes: Vec<Note>,
}

#[derive(Serialize)]
struct ReceiptFlags<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    host: &'a Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    target: &'a Vec<String>,
}

#[derive(Serialize)]
struct ReceiptLinker<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
}

const BYTE_WALK_INTERVAL_MS: u64 = 60_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TargetBytesStamp {
    v: u32,
    last_checked_ms: u64,
    bytes: u64,
}

fn target_bytes_stamp_path(home: &Home, target_dir: &Path) -> PathBuf {
    let key = keys::key(
        "xqua/target-bytes/v1",
        &[target_dir.to_string_lossy().as_bytes()],
    );
    home.path("build/engine/owners")
        .join(format!("target-{}.json", &key[..16]))
}

/// Cached byte total for `target_dir`. Avoids walking potentially large mixed
/// target directories on every single-file edit while staying exact whenever
/// the directory is unmeasured, near/over budget, or due for periodic refresh.
fn cached_target_bytes(
    host: &Host<'_>,
    home: &Home,
    target_dir: &Path,
    now_ms: u64,
    budget: u64,
) -> u64 {
    let stamp_path = target_bytes_stamp_path(home, target_dir);
    let prev = std::fs::read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<TargetBytesStamp>(&bytes).ok())
        .filter(|s| s.v == 1);
    if let Some(prev) = prev
        && prev.bytes <= budget
        && prev.bytes.saturating_mul(2) <= budget
        && now_ms.saturating_sub(prev.last_checked_ms) < BYTE_WALK_INTERVAL_MS
    {
        return prev.bytes;
    }
    let bytes = tree_bytes(target_dir);
    let stamp = TargetBytesStamp {
        v: 1,
        last_checked_ms: now_ms,
        bytes,
    };
    let _ = replace_unsynced(host.fs, &home.cas_tmp(), &stamp_path, &keys::canon(&stamp));
    bytes
}

/// Rewrite the owner file, then write the receipt view unsynced (the
/// authoritative receipt frame is committed through the journal).
pub(crate) fn write(
    host: &Host<'_>,
    home: &Home,
    facts: &Facts<'_>,
    _confirmed: &xqua_cas::Confirmed,
) -> Result<Written> {
    let plan = facts.plan;
    let config = home.config(host)?;
    let engine_budget = config.effective_engine_dir_budget_bytes();
    let path = owner_path(home, &plan.enginekey);
    let previous = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Owner>(&bytes).ok());
    let mut owner = Owner {
        v: 1,
        checkout_id: plan.ctx.checkout_id.clone(),
        root: plan.inputs.workspace_root.to_string_lossy().into_owned(),
        toolchain_id: plan.inputs.toolchain.identity.id.clone(),
        target: plan.target.clone(),
        last_used_ms: facts.ended_at,
        bytes: 0,
    };
    // A run that executed nothing wrote no artifact: the durable owner file
    // keeps its byte count and only its mtime is refreshed (GC
    // takes the later of `last_used_ms` and the mtime). Anything else, or a
    // failed refresh, rewrites it.
    let refreshed = match &previous {
        Some(prev) if facts.executed == 0 && !facts.pruned => {
            owner.bytes = prev.bytes;
            owner.last_used_ms = prev.last_used_ms;
            *prev == owner
                && std::fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|file| file.set_modified(std::time::SystemTime::now()))
                    .is_ok()
        }
        _ => false,
    };
    if !refreshed {
        let reuse_prev_bytes = previous.as_ref().is_some_and(|prev| {
            !facts.pruned
                && prev.bytes > 0
                && prev.bytes.saturating_mul(2) <= engine_budget
                && facts.ended_at.saturating_sub(prev.last_used_ms) < BYTE_WALK_INTERVAL_MS
        });
        if reuse_prev_bytes {
            owner.bytes = previous.as_ref().map_or(0, |p| p.bytes);
        } else if facts.executed > 0 || facts.pruned || owner.bytes == 0 {
            owner.bytes = tree_bytes(&plan.engine_dir);
        }
        owner.last_used_ms = facts.ended_at;
        let payload = keys::canon(&owner);
        let write_res = if plan.ctx.purpose == Purpose::Dev && previous.is_some() && !facts.pruned {
            replace_unsynced(host.fs, &home.cas_tmp(), &path, &payload)
        } else {
            atomic_write(host.fs, &home.cas_tmp(), &path, &payload, FileMode::Private)
        };
        write_res.map_err(|e| Error::from_io("engine.owner", e))?;
    }
    let bytes = owner.bytes;
    let value = json!({
        "v": 1,
        "engine": "native",
        "sub": plan.args.mode.as_str(),
        "argv": plan.args.argv,
        "purpose": plan.ctx.purpose.as_str(),
        "session": plan.ctx.session,
        "checkout_id": plan.ctx.checkout_id,
        "root": plan.ctx.root.to_string_lossy(),
        "rustc_vv": plan.inputs.toolchain.version.full,
        "toolchain_id": plan.inputs.toolchain.identity.id,
        "target": plan.target,
        "profile": plan.profile.dir(),
        "jobs": plan.jobs,
        "jobserver": facts.jobserver,
        "sandbox": facts.sandbox,
        "enginekey": plan.enginekey,
        "engine_dir": plan.engine_dir.to_string_lossy(),
        "engine_bytes": bytes,
        "vendor_id": plan.inputs.vendor_id,
        "files_digest": facts.vendor.files_digest(),
        "vendor_verify_ms": facts.vendor.verify_ms(),
        "crates_write_ms": facts.vendor.times().write_ms,
        "crates_wait_ms": facts.vendor.times().wait_ms,
        "crates_check_ms": facts.vendor.times().check_ms,
        "vendor_verify": facts.vendor.verify().as_str(),
        "toolchain_probe": plan.inputs.toolchain_probe.as_str(),
        "rustc_env": plan.rustc_reads,
        "gc_notes": facts.gc_notes.iter().map(|n| json!({"kind": n.kind, "data": n.data})).collect::<Vec<_>>(),
        "units": facts.units,
        "executed": facts.executed,
        "fresh": facts.fresh,
        "racy": facts.racy,
        "noop_ms": facts.noop_ms,
        "coordinator_ms": facts.coordinator_ms,
        "started_at": facts.started_at,
        "ended_at": facts.ended_at,
        "outcome": {"state": facts.state, "exit": facts.exit},
        "diagnosis": facts.diagnosis,
        "incremental": facts.incremental,
        "worker_ranks": facts.worker_ranks,
    });
    let shared_gc: Vec<Value> = facts
        .gc_notes
        .iter()
        .filter(|n| {
            n.kind == "build.shared_gc"
                || n.data.get("kind").and_then(Value::as_str) == Some("shared")
        })
        .map(|n| json!({"kind": n.kind, "data": n.data}))
        .collect();
    let mut value = value;
    if let Some(map) = value.as_object_mut() {
        map.insert(
            "dev_codegen".into(),
            json!({
                "requested": plan.dev_codegen.requested.as_str(),
                "active": plan.dev_codegen.active.as_str(),
                "why_llvm": plan.dev_codegen.why_llvm,
            }),
        );
        map.insert(
            "link_splice".into(),
            json!({
                "requested": plan.link_splice.requested.as_str(),
                "active": plan.link_splice.active.as_str(),
                "why_off": plan.link_splice.why_off,
                "spliced": facts.splice.spliced,
                "baseline": facts.splice.baseline,
                "fallback": facts.splice.fallback,
                "reasons": facts.splice.reasons,
            }),
        );
        map.insert("shared_hits".into(), json!(facts.shared_hits));
        map.insert("shared_published".into(), json!(facts.shared_published));
        map.insert("executed_portable".into(), json!(facts.executed_portable));
        map.insert("store_bytes".into(), json!(facts.store_bytes));
        map.insert("store_bytes_source".into(), json!(facts.store_bytes_source));
        let io = xqua_os::io_stats();
        map.insert(
            "io".into(),
            json!({
                "fsyncs": io.fsyncs,
                "flushes": io.flushes,
                "flush_ms": io.flush_ms,
                "dirs_read": io.dirs_read,
            }),
        );
        map.insert("shared_gc".into(), Value::Array(shared_gc));
        map.insert("shared_from".into(), json!(facts.shared_from));
        if let Some(tests) = facts.tests {
            map.insert("tests".into(), json!(tests));
        }
        if let Some(roots) = facts.test_cache_roots {
            map.insert("test_cache_roots".into(), json!(roots));
        }
        map.insert("diagnostics".into(), json!(facts.diagnostics));
        map.insert("read_patch_mode".into(), json!(facts.read_patch_mode));
        map.insert("read_patch_backend".into(), json!(facts.read_patch_backend));
        map.insert(
            "read_patch_verified".into(),
            json!(facts.read_patch_verified),
        );
        map.insert(
            "read_patch_untraced".into(),
            json!(facts.read_patch_untraced),
        );
        map.insert(
            "read_patch_truncated".into(),
            json!(facts.read_patch_truncated),
        );
        map.insert(
            "workspace_root".into(),
            json!(plan.inputs.workspace_root.to_string_lossy()),
        );
        map.insert(
            "target_dir".into(),
            json!(plan.target_dir().to_string_lossy()),
        );
        map.insert("target_dir_source".into(), json!(plan.target_dir_source()));
        map.insert("external_path_deps".into(), json!(facts.external_path_deps));
        if let Some(why_rerun) = facts.why_rerun {
            map.insert("why_rerun".into(), json!(why_rerun));
        }
        if let Some(remote) = facts.remote {
            map.insert("remote".into(), json!(remote));
        }
        if let Some((path, file_hash)) = facts.clippy_driver {
            map.insert(
                "clippy_driver".into(),
                json!({"path": path.to_string_lossy(), "file_hash": file_hash}),
            );
        }
        if !plan.flags.host_rustflags.is_empty() || !plan.flags.target_rustflags.is_empty() {
            map.insert(
                "rustflags".into(),
                json!(ReceiptFlags {
                    host: &plan.flags.host_rustflags,
                    target: &plan.flags.target_rustflags,
                }),
            );
        }
        if plan.flags.host_linker.is_some() || plan.flags.target_linker.is_some() {
            map.insert(
                "linker".into(),
                json!(ReceiptLinker {
                    host: plan.flags.host_linker.as_ref().map(|l| l.arg.as_str()),
                    target: plan.flags.target_linker.as_ref().map(|l| l.arg.as_str()),
                }),
            );
        }
        if !plan.args.crate_types.is_empty() {
            map.insert("crate_types".into(), json!(plan.args.crate_types));
        }
        if !plan.args.rustc_args.is_empty() {
            map.insert("rustc_args".into(), json!(plan.args.rustc_args));
        }
    }
    let path = home.path("build/receipts").join(format!(
        "engine-{}-{}.json",
        plan.enginekey, facts.started_at
    ));
    replace_unsynced(host.fs, &home.cas_tmp(), &path, &keys::canon(&value))
        .map_err(|e| Error::from_io("engine.receipt", e))?;
    let mut notes = Vec::new();
    let target_dir = plan.target_dir();
    let target_bytes = cached_target_bytes(
        host,
        home,
        target_dir,
        facts.ended_at,
        config.build_target_budget_bytes,
    );
    if target_bytes > config.build_target_budget_bytes {
        notes.push(Note {
            kind: "build.target_over_budget",
            data: json!({
                "target_dir": target_dir.to_string_lossy(),
                "bytes": target_bytes,
                "budget": config.build_target_budget_bytes,
            }),
        });
    }
    Ok(Written { value, path, notes })
}
