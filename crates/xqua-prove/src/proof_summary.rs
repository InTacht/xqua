//! Unified Anneal-style `ProveProofSummary`, CAS `ProveRoots`, and `ProveSummary` builder.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use xqua_cas::{
    canonical_json,
    hash::{DOMAIN_BLOB, hash_bytes, hex_encode, is_hex64},
};
use xqua_os::Result;

use crate::model::{
    FormalReport, FuzzTargetReport, MAX_EVIDENCE_PROVE_KEYS, ModelOutcomeStatus, ModelTargetReport,
    ProveEnv, ProveLane, ProveProofSummary, ProveRequest, ProveRoots, ProveSummary,
    SimTargetReport,
};

const DISALLOWED_FORMAL_PROVEN_ASSUMPTIONS: &[&str] = &[
    "lean:sorry_allowed",
    "lean:unpinned",
    "network:true",
    "sandbox:off",
    "sandbox:unsupported",
    "sandbox:windows-restricted-v1",
    "sandbox:windows-restricted-v2",
    "sandbox:landlock-v1",
    "sandbox:landlock-v2",
    "sandbox:landlock-v3",
];

fn insert_hex64(set: &mut BTreeSet<String>, candidate: Option<&str>) {
    if let Some(val) = candidate
        && is_hex64(val)
    {
        set.insert(val.to_string());
    }
}

fn push_unique(list: &mut Vec<String>, value: impl Into<String>) {
    let val = value.into();
    if !list.contains(&val) {
        list.push(val);
    }
}

fn record_traced_posture(
    sandbox: &str,
    net_enforced: bool,
    read_patch_status: &str,
    read_patch_backend: &str,
    impurities: &[String],
    assumptions: &mut Vec<String>,
    unverified: &mut Vec<String>,
) {
    if sandbox != "in_process" {
        if !net_enforced {
            push_unique(assumptions, "network:true");
        }
        if matches!(
            sandbox,
            "off"
                | "unsupported"
                | "windows-restricted-v1"
                | "windows-restricted-v2"
                | "landlock-v1"
                | "landlock-v2"
                | "landlock-v3"
        ) {
            push_unique(assumptions, format!("sandbox:{sandbox}"));
        }
        if read_patch_status == "off" {
            push_unique(assumptions, "readpatch:off");
        } else if read_patch_status == "truncated" {
            push_unique(unverified, "readpatch:unverified");
        }
        if read_patch_backend == "off" {
            push_unique(assumptions, "readpatch_backend:off");
        } else if read_patch_backend == "unsupported" {
            push_unique(assumptions, "readpatch_backend:unsupported");
        }
    }
    for imp in impurities {
        push_unique(unverified, format!("impurity:{imp}"));
    }
}

/// Aggregate lane reports into unified [`ProveSummary`], [`ProveRoots`] (capped at
/// [`MAX_EVIDENCE_PROVE_KEYS`]), and Anneal-style [`ProveProofSummary`].
#[allow(clippy::too_many_arguments)]
pub fn finalize_prove_summary(
    env: &ProveEnv,
    request: &ProveRequest,
    lanes_executed: &[ProveLane],
    fuzz_reports: &[FuzzTargetReport],
    sim_reports: &[SimTargetReport],
    formal_report: Option<&FormalReport>,
    model_reports: &[ModelTargetReport],
    duration_ms: u64,
) -> Result<(ProveSummary, ProveRoots, ProveProofSummary)> {
    let mut record_keys: BTreeSet<String> = BTreeSet::new();
    let mut blob_keys: BTreeSet<String> = BTreeSet::new();
    let mut tree_keys: BTreeSet<String> = BTreeSet::new();

    let mut executed: Vec<String> = Vec::new();
    let mut replayed_verified: Vec<String> = Vec::new();
    let mut assumptions: Vec<String> = Vec::new();
    let mut unverified: Vec<String> = Vec::new();
    let mut witnesses: BTreeMap<String, String> = BTreeMap::new();
    let mut proven: Vec<String> = Vec::new();
    let mut assumed: Vec<String> = Vec::new();

    if request.affected {
        push_unique(&mut unverified, "scope:affected_subset");
        if let Some(aff) = &env.affected_assumption {
            push_unique(&mut assumptions, aff.clone());
        }
    } else if let Some(aff) = &env.affected_assumption {
        push_unique(&mut assumptions, aff.clone());
    }

    for fuzz in fuzz_reports {
        push_unique(&mut executed, format!("prove:fuzz:{}", fuzz.target));
        insert_hex64(&mut tree_keys, fuzz.corpus_tree.as_deref());
        insert_hex64(&mut blob_keys, fuzz.read_patch_blob.as_deref());
        if let Some(tree) = &fuzz.corpus_tree
            && is_hex64(tree)
        {
            witnesses.insert(format!("fuzz_corpus_{}", fuzz.target), tree.clone());
        }
        for crash in &fuzz.crashes {
            insert_hex64(&mut blob_keys, Some(&crash.raw_blob));
            insert_hex64(&mut blob_keys, Some(&crash.minimized_blob));
        }
        record_traced_posture(
            &fuzz.sandbox,
            fuzz.net_enforced,
            &fuzz.read_patch_status,
            &fuzz.read_patch_backend,
            &fuzz.impurities,
            &mut assumptions,
            &mut unverified,
        );
        push_unique(
            &mut assumed,
            format!("fuzz:{}:bounded_runs={}", fuzz.target, fuzz.runs_executed),
        );
        if fuzz.passed {
            push_unique(&mut proven, format!("fuzz:{}:bounded", fuzz.target));
        }
    }

    for sim in sim_reports {
        push_unique(&mut executed, format!("prove:sim:{}", sim.target));
        for blob in &sim.read_patch_blobs {
            insert_hex64(&mut blob_keys, Some(blob));
        }
        for fail in &sim.failed_seeds {
            insert_hex64(&mut blob_keys, fail.stdout_blob.as_deref());
            insert_hex64(&mut blob_keys, fail.stderr_blob.as_deref());
        }
        record_traced_posture(
            &sim.sandbox,
            sim.net_enforced,
            &sim.read_patch_status,
            &sim.read_patch_backend,
            &sim.impurities,
            &mut assumptions,
            &mut unverified,
        );
        if sim.kind == "builtin" {
            push_unique(&mut assumptions, "sim:in_process");
        }
        if !sim.check_determinism {
            push_unique(&mut assumptions, "sim:check_determinism=false");
        }
        push_unique(
            &mut assumed,
            format!(
                "sim:{}:seeds={}:ticks={}:nodes={}",
                sim.target, sim.seeds_total, sim.ticks, sim.nodes
            ),
        );
        if sim.passed {
            push_unique(&mut proven, format!("sim:{}:dst_checked", sim.target));
        }
    }

    if let Some(formal) = formal_report {
        if formal.lean_configured {
            insert_hex64(&mut record_keys, formal.cert_record.as_deref());
            insert_hex64(&mut tree_keys, formal.olean_tree.as_deref());
            insert_hex64(&mut blob_keys, formal.audit_blob.as_deref());
            insert_hex64(&mut blob_keys, formal.log_blob.as_deref());
            insert_hex64(&mut blob_keys, formal.read_patch_blob.as_deref());

            if let Some(cert) = &formal.cert_record
                && is_hex64(cert)
            {
                witnesses.insert("formal_cert_record".to_string(), cert.clone());
            }
            if let Some(tree) = &formal.olean_tree
                && is_hex64(tree)
            {
                witnesses.insert("formal_olean_tree".to_string(), tree.clone());
            }
            if let Some(audit) = &formal.audit_blob
                && is_hex64(audit)
            {
                witnesses.insert("formal_audit_blob".to_string(), audit.clone());
            }

            if formal.lean_available {
                if formal.replayed && formal.lean_passed {
                    push_unique(&mut replayed_verified, "prove:formal:replayed_verified");
                } else {
                    push_unique(&mut executed, "prove:formal:lean");
                }
                record_traced_posture(
                    &formal.sandbox,
                    formal.net_enforced,
                    &formal.read_patch_status,
                    &formal.read_patch_backend,
                    &[],
                    &mut assumptions,
                    &mut unverified,
                );
            }
            for assumption in &formal.assumptions {
                push_unique(&mut assumptions, assumption.clone());
            }
            for item in &formal.unverified {
                push_unique(&mut unverified, item.clone());
            }
            for ax in &formal.axioms_used {
                push_unique(&mut assumed, format!("lean:axiom:{ax}"));
            }

            let formal_assumptions_ok = !assumptions
                .iter()
                .any(|a| DISALLOWED_FORMAL_PROVEN_ASSUMPTIONS.contains(&a.as_str()));

            if formal.lean_available
                && formal.lean_passed
                && formal.sorry_count == 0
                && formal.untracked_axioms.is_empty()
                && !formal.theorems_verified.is_empty()
            {
                if formal_assumptions_ok {
                    push_unique(
                        &mut proven,
                        format!("formal:lean:theorems={}", formal.theorems_verified_count),
                    );
                } else {
                    push_unique(&mut unverified, "formal:lean:untrusted_posture");
                }
            }
        }

        if let Some(rf) = &formal.rust_formal {
            insert_hex64(&mut blob_keys, rf.log_blob.as_deref());
            insert_hex64(&mut blob_keys, rf.read_patch_blob.as_deref());
            if rf.available {
                push_unique(&mut executed, format!("prove:formal:{}", rf.backend));
                record_traced_posture(
                    &rf.sandbox,
                    rf.net_enforced,
                    &rf.read_patch_status,
                    &rf.read_patch_backend,
                    &rf.impurities,
                    &mut assumptions,
                    &mut unverified,
                );
            }
            for ob in &rf.obligations_assumed {
                push_unique(&mut assumed, ob.clone());
            }
            for ob in &rf.obligations_unverified {
                push_unique(&mut unverified, ob.clone());
            }
            let formal_assumptions_ok = !assumptions
                .iter()
                .any(|a| DISALLOWED_FORMAL_PROVEN_ASSUMPTIONS.contains(&a.as_str()));
            if rf.available && rf.passed && !rf.obligations_verified.is_empty() {
                if formal_assumptions_ok {
                    for ob in &rf.obligations_verified {
                        let label = if ob.starts_with("formal:") {
                            ob.clone()
                        } else {
                            format!("formal:{ob}")
                        };
                        push_unique(&mut proven, label);
                    }
                } else {
                    push_unique(
                        &mut unverified,
                        format!("formal:{}:untrusted_posture", rf.backend),
                    );
                }
            }
        }
    }

    for model in model_reports {
        if model.replayed && model.passed {
            push_unique(
                &mut replayed_verified,
                format!("prove:model:{}:replayed_verified", model.target),
            );
        } else {
            push_unique(&mut executed, format!("prove:model:{}", model.target));
        }
        insert_hex64(&mut record_keys, model.cert_record.as_deref());
        insert_hex64(&mut blob_keys, model.trace_blob.as_deref());
        insert_hex64(&mut blob_keys, model.read_patch_blob.as_deref());
        if let Some(cert) = &model.cert_record
            && is_hex64(cert)
        {
            witnesses.insert(format!("model_cert_{}", model.target), cert.clone());
        }
        record_traced_posture(
            &model.sandbox,
            model.net_enforced,
            &model.read_patch_status,
            &model.read_patch_backend,
            &model.impurities,
            &mut assumptions,
            &mut unverified,
        );
        match model.status {
            ModelOutcomeStatus::Exhaustive => {
                push_unique(
                    &mut assumed,
                    format!(
                        "model:{}:max_states={}:max_depth={}:deadlock={}",
                        model.target,
                        model.max_states_bound,
                        model.max_depth_bound,
                        model.check_deadlock
                    ),
                );
                if model.passed {
                    push_unique(&mut proven, format!("model:{}:exhaustive", model.target));
                }
            }
            ModelOutcomeStatus::Bounded => {
                push_unique(
                    &mut assumed,
                    format!(
                        "model:{}:bounded:states={}:depth={}",
                        model.target, model.max_states_bound, model.max_depth_bound
                    ),
                );
                if model.passed {
                    push_unique(&mut proven, format!("model:{}:bounded", model.target));
                }
            }
            ModelOutcomeStatus::Counterexample => {}
        }
    }

    let mut records: Vec<String> = record_keys.into_iter().collect();
    let mut trees: Vec<String> = tree_keys.into_iter().collect();
    let mut blobs: Vec<String> = blob_keys.into_iter().collect();
    let total_keys = records.len() + trees.len() + blobs.len();
    let witness_cap_exceeded = total_keys > MAX_EVIDENCE_PROVE_KEYS;
    if witness_cap_exceeded {
        let mut remaining = MAX_EVIDENCE_PROVE_KEYS;
        records.truncate(remaining);
        remaining = remaining.saturating_sub(records.len());
        trees.truncate(remaining);
        remaining = remaining.saturating_sub(trees.len());
        blobs.truncate(remaining);
        push_unique(&mut unverified, "prove:witness_cap_exceeded");
    }

    let roots = ProveRoots {
        records,
        blobs,
        trees,
        witness_cap_exceeded,
    };

    let witness_digest = if !proven.is_empty()
        || !roots.records.is_empty()
        || !roots.blobs.is_empty()
        || !roots.trees.is_empty()
        || !witnesses.is_empty()
    {
        let payload = canonical_json(&json!({
            "records": &roots.records,
            "blobs": &roots.blobs,
            "trees": &roots.trees,
            "witnesses": &witnesses,
            "proven": &proven,
        }))?;
        Some(hex_encode(&hash_bytes(DOMAIN_BLOB, &payload)))
    } else {
        None
    };

    let mut tc_parts = Vec::new();
    if let Some(lean_tc) = formal_report.and_then(|f| f.toolchain.as_deref()) {
        tc_parts.push(lean_tc.to_string());
    }
    if let Some(rust_tc) = &env.rust_toolchain {
        let label = if rust_tc.starts_with("rust:") {
            rust_tc.clone()
        } else {
            format!("rust:{rust_tc}")
        };
        tc_parts.push(label);
    }
    let toolchain = (!tc_parts.is_empty()).then(|| tc_parts.join("+"));

    let passed = fuzz_reports.iter().all(|r| r.passed)
        && sim_reports.iter().all(|r| r.passed)
        && model_reports.iter().all(|r| r.passed)
        && formal_report
            .is_none_or(|f| f.lean_passed && f.rust_formal.as_ref().is_none_or(|rf| rf.passed));

    let summary = ProveSummary {
        passed,
        lanes_executed: lanes_executed.to_vec(),
        fuzz_targets: fuzz_reports.len(),
        fuzz_crashes: fuzz_reports.iter().map(|r| r.crashes.len()).sum(),
        sim_targets: sim_reports.len(),
        sim_failures: sim_reports.iter().filter(|r| !r.passed).count(),
        formal_theorems_verified: formal_report.map_or(0, |f| f.theorems_verified_count),
        formal_replayed: formal_report.is_some_and(|f| f.replayed),
        model_targets: model_reports.len(),
        model_counterexamples: model_reports
            .iter()
            .filter(|r| r.status == ModelOutcomeStatus::Counterexample)
            .count(),
        unverified_count: unverified.len(),
        duration_ms,
    };

    let proof = ProveProofSummary {
        executed,
        replayed_verified,
        assumptions,
        unverified,
        witnesses,
        proven,
        assumed,
        witness_digest,
        toolchain,
    };

    Ok((summary, roots, proof))
}
