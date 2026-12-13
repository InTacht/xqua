//! Pure read-only, lock-free, integer-only session telemetry aggregation.

use std::collections::BTreeMap;

use serde_json::Value;
use xqua_cas::Cas;
use xqua_home::Home;
use xqua_os::{Host, Result};
use xqua_record::{EventLog, EvidenceLog, Receipts};

use crate::{
    model::{
        BuildStats, EventStats, EvidenceStats, SessionId, SessionKind, SessionRecord, SessionStats,
        SessionStatsSummary, SnapshotStats, TestStats,
    },
    record::SessionFiles,
    snapshot::{OverlayEntry, parse_overlay_manifest},
};

pub(crate) fn compute_stats(
    home: &Home,
    host: &Host<'_>,
    files: &SessionFiles<'_>,
    id: &SessionId,
    record: &SessionRecord,
) -> Result<SessionStats> {
    let cas = Cas::new(home, host);
    let snapshots = collect_snapshot_stats(files, &cas, id, record)?;
    let (builds, tests) = collect_build_and_test_stats(home, host, id)?;
    let evidence = collect_evidence_stats(home, host, id, record.kind)?;
    let events = collect_event_stats(home, host, id)?;

    Ok(SessionStats {
        session: SessionStatsSummary {
            id: record.id.clone(),
            slug: record.slug.clone(),
            kind: record.kind,
            state: record.state,
            workspace: record.workspace.clone(),
            repos: record.repos.len(),
            created_at: record.created_at.clone(),
            updated_at: record.updated_at.clone(),
            forked_from: record.forked_from.clone(),
        },
        snapshots,
        builds,
        tests,
        evidence,
        events,
    })
}

fn collect_snapshot_stats(
    files: &SessionFiles<'_>,
    cas: &Cas<'_>,
    id: &SessionId,
    record: &SessionRecord,
) -> Result<SnapshotStats> {
    let snaps = files.list_snapshots(id)?;
    let count = snaps.len() as u64;
    let mut blob_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let mut fallback_bytes: u64 = 0;

    for snap in &snaps {
        for repo_snap in &snap.repos {
            let Some(tree_hash) = &repo_snap.overlay_tree else {
                continue;
            };
            match cas.get_tree(tree_hash) {
                Ok(bytes) => {
                    for entry in parse_overlay_manifest(&bytes)? {
                        if let OverlayEntry::File { blob, size, .. } = entry {
                            blob_sizes.insert(blob.as_str().to_string(), size);
                        }
                    }
                }
                Err(err) if record.state.is_terminal() && err.code == "cas.missing" => {
                    fallback_bytes = fallback_bytes.saturating_add(repo_snap.overlay_bytes);
                }
                Err(err) => return Err(err),
            }
        }
    }

    let unique_overlay_blobs = blob_sizes.len() as u64;
    let unique_bytes = blob_sizes.values().copied().fold(0u64, u64::saturating_add);
    Ok(SnapshotStats {
        count,
        unique_overlay_blobs,
        overlay_bytes: unique_bytes.saturating_add(fallback_bytes),
    })
}

fn collect_build_and_test_stats(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
) -> Result<(BuildStats, TestStats)> {
    let receipts = Receipts::new(home, host).list_readonly()?;
    let mut builds = BuildStats {
        total_runs: 0,
        succeeded: 0,
        failed: 0,
        units_total: 0,
        units_executed: 0,
        units_fresh: 0,
        units_shared_hits: 0,
        units_racy: 0,
        cache_hit_rate_ppm: 0,
        total_duration_ms: 0,
        read_patch_verified: 0,
        read_patch_untraced: 0,
        read_patch_truncated: 0,
    };
    let mut tests = TestStats {
        runs: 0,
        suites: 0,
        passed: 0,
        failed: 0,
        ignored: 0,
        doctests_passed: 0,
        doctests_failed: 0,
    };

    for (_path, receipt) in receipts {
        if receipt.get("session").and_then(Value::as_str) != Some(id.as_str()) {
            continue;
        }
        builds.total_runs = builds.total_runs.saturating_add(1);
        let outcome_exit = receipt
            .get("outcome")
            .and_then(|o| o.get("exit"))
            .and_then(Value::as_i64);
        if outcome_exit == Some(0) {
            builds.succeeded = builds.succeeded.saturating_add(1);
        } else {
            builds.failed = builds.failed.saturating_add(1);
        }

        let units_len = receipt
            .get("units")
            .and_then(Value::as_array)
            .map(|arr| arr.len() as u64)
            .unwrap_or(0);
        builds.units_total = builds.units_total.saturating_add(units_len);
        builds.units_executed = builds
            .units_executed
            .saturating_add(json_u64(&receipt, "executed"));
        builds.units_fresh = builds
            .units_fresh
            .saturating_add(json_u64(&receipt, "fresh"));
        builds.units_shared_hits = builds
            .units_shared_hits
            .saturating_add(json_u64(&receipt, "shared_hits"));
        builds.units_racy = builds.units_racy.saturating_add(json_u64(&receipt, "racy"));

        let started_at = json_u64(&receipt, "started_at");
        let ended_at = json_u64(&receipt, "ended_at");
        builds.total_duration_ms = builds
            .total_duration_ms
            .saturating_add(ended_at.saturating_sub(started_at));

        builds.read_patch_verified = builds
            .read_patch_verified
            .saturating_add(json_u64(&receipt, "read_patch_verified"));
        builds.read_patch_untraced = builds
            .read_patch_untraced
            .saturating_add(json_u64(&receipt, "read_patch_untraced"));
        builds.read_patch_truncated = builds
            .read_patch_truncated
            .saturating_add(json_u64(&receipt, "read_patch_truncated"));

        if let Some(t) = receipt.get("tests").and_then(Value::as_object) {
            let no_run = t.get("no_run").and_then(Value::as_bool) == Some(true);
            let suites = t.get("suites").and_then(Value::as_u64).unwrap_or(0);
            let passed = t.get("passed").and_then(Value::as_u64).unwrap_or(0);
            let failed = t.get("failed").and_then(Value::as_u64).unwrap_or(0);
            let ignored = t.get("ignored").and_then(Value::as_u64).unwrap_or(0);
            let doctests_passed = t
                .get("doctests_passed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let doctests_failed = t
                .get("doctests_failed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if !no_run
                && (outcome_exit == Some(0)
                    || suites > 0
                    || doctests_passed.saturating_add(doctests_failed) > 0)
            {
                tests.runs = tests.runs.saturating_add(1);
                tests.suites = tests.suites.saturating_add(suites);
                tests.passed = tests.passed.saturating_add(passed);
                tests.failed = tests.failed.saturating_add(failed);
                tests.ignored = tests.ignored.saturating_add(ignored);
                tests.doctests_passed = tests.doctests_passed.saturating_add(doctests_passed);
                tests.doctests_failed = tests.doctests_failed.saturating_add(doctests_failed);
            }
        }
    }

    let hits = builds.units_fresh.saturating_add(builds.units_shared_hits);
    let denom = hits.saturating_add(builds.units_executed);
    builds.cache_hit_rate_ppm = if denom == 0 {
        0
    } else {
        ((u128::from(hits) * 1_000_000) / u128::from(denom)).min(1_000_000) as u32
    };

    Ok((builds, tests))
}

fn collect_evidence_stats(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    kind: SessionKind,
) -> Result<EvidenceStats> {
    let records = EvidenceLog::new(home, host).records_readonly()?;
    let mut stats = EvidenceStats {
        total: 0,
        actions: 0,
        gates: 0,
        approvals: 0,
        signed_approvals: 0,
    };

    for ev in records {
        let is_actor = ev.body.actor.session == id.as_str();
        let is_subject = ev.body.subject.session == id.as_str();
        if !is_actor && !is_subject {
            continue;
        }
        stats.total = stats.total.saturating_add(1);
        match ev.body.kind.as_str() {
            "action" if is_actor => {
                stats.actions = stats.actions.saturating_add(1);
            }
            "gate" if is_actor => {
                stats.gates = stats.gates.saturating_add(1);
            }
            "approval" => {
                let counted = match kind {
                    SessionKind::Work => is_subject,
                    SessionKind::Review => is_actor,
                };
                if counted {
                    stats.approvals = stats.approvals.saturating_add(1);
                    if ev.body.body.get("signature").is_some_and(Value::is_object) {
                        stats.signed_approvals = stats.signed_approvals.saturating_add(1);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(stats)
}

fn collect_event_stats(home: &Home, host: &Host<'_>, id: &SessionId) -> Result<EventStats> {
    let events = EventLog::new(home, host).read_all_readonly()?;
    let mut total = 0u64;
    for event in events {
        if event.actor.session == id.as_str() || event.subject.session == id.as_str() {
            total = total.saturating_add(1);
        }
    }
    Ok(EventStats { total })
}

fn json_u64(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}
