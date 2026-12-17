//! `xqua session new|ls|open|status|snapshot|snapshots|restore|fork|stats|gate|land|reconcile|abandon|recover|lease`.

use std::collections::BTreeSet;

use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_session::{
    ForkRequest, LeaseClaim, LeaseEntry, LeaseFilter, LeaseView, NewSession, Recovery,
    RepoReconcile, SessionFiles, SessionId, SessionKind, SessionNamespace, SessionRecord,
    SessionSnapshot, SessionStats, SessionSummary, Sessions,
};

use crate::output::Output;

/// `xqua session` arguments.
#[derive(Args, Debug)]
pub struct SessionArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: SessionCmd,
}

/// `xqua session` subcommands.
#[derive(Subcommand, Debug)]
pub enum SessionCmd {
    /// Create a work or review session.
    New {
        /// Workspace name; required for a work session, and for a review
        /// session that approves that workspace's gate evidence.
        #[arg(long)]
        workspace: Option<String>,
        /// Session slug, `[a-z0-9][a-z0-9-]{0,39}`.
        #[arg(long)]
        slug: String,
        /// Member label to include; repeat for several. Empty means every member.
        #[arg(long = "repo")]
        repos: Vec<String>,
        /// `work` or `review`.
        #[arg(long, default_value = "work")]
        kind: String,
        /// Base branch or `commit:<hex>`; defaults to the workspace pin.
        #[arg(long)]
        base: Option<String>,
        /// Swarm namespace, `[a-z0-9][a-z0-9-]{0,39}`; defaults to `default`.
        #[arg(long)]
        namespace: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List sessions, including pending-new and alloc-only orphans.
    Ls {
        /// Only sessions in this namespace.
        #[arg(long)]
        namespace: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// created -> active.
    Open {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show one session.
    Status {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Capture an O(1) CAS snapshot of session worktrees.
    Snapshot {
        /// Session id.
        id: String,
        /// Optional snapshot id (`[a-z0-9][a-z0-9_-]{0,63}`).
        #[arg(long = "id", value_name = "SNAP_ID")]
        snapshot_id: Option<String>,
        /// Optional human label.
        #[arg(long)]
        label: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List snapshots for a session.
    Snapshots {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Restore an active session's worktrees to a committed snapshot.
    Restore {
        /// Session id.
        id: String,
        /// Snapshot id.
        snapshot_id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Fork a session from a live worktree or snapshot.
    Fork {
        /// Source session id.
        id: String,
        /// Child session slug, `[a-z0-9][a-z0-9-]{0,39}`.
        #[arg(long)]
        slug: String,
        /// Optional source snapshot id; defaults to live worktrees.
        #[arg(long = "from-snapshot", value_name = "SNAP_ID")]
        from_snapshot: Option<String>,
        /// Immediately open the forked session (created -> active).
        #[arg(long)]
        open: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show read-only integer telemetry for a session.
    Stats {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// active -> gated after checking every required gate.
    Gate {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// gated -> landed with fast-forward refs.
    Land {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// gated -> landed after verifying the gated commit or tree reached the pin.
    Reconcile {
        /// Session id.
        id: String,
        /// Fetch each repository's primary source before reconciling.
        #[arg(long)]
        fetch: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Abandon a session and clean up.
    Abandon {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Resume the pending target, or clear a settled pending marker.
    Recover {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Claim, release, or list repo-relative path leases.
    Lease {
        /// Lease subcommand.
        #[command(subcommand)]
        cmd: LeaseCmd,
    },
}

/// `xqua session lease` subcommands.
#[derive(Subcommand, Debug)]
pub enum LeaseCmd {
    /// Claim paths (`a/b.rs`, `a/b/**`, `**`) in one repository, all or nothing.
    Claim {
        /// Session id.
        id: String,
        /// Lease path; repeat for several.
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Repository id or worktree label; required for multi-repo sessions.
        #[arg(long)]
        repo: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Release held paths; no `--path` and no `--repo` releases everything.
    Release {
        /// Session id.
        id: String,
        /// Held lease path; repeat for several.
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Repository id or worktree label.
        #[arg(long)]
        repo: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List leases across sessions.
    Ls {
        /// Only leases held by sessions in this namespace.
        #[arg(long)]
        namespace: Option<String>,
        /// Only leases in this repository id.
        #[arg(long)]
        repo: Option<String>,
        /// Only leases held by this session.
        #[arg(long)]
        session: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl SessionArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            SessionCmd::New { .. } => "session.new",
            SessionCmd::Ls { .. } => "session.ls",
            SessionCmd::Open { .. } => "session.open",
            SessionCmd::Status { .. } => "session.status",
            SessionCmd::Snapshot { .. } => "session.snapshot",
            SessionCmd::Snapshots { .. } => "session.snapshots",
            SessionCmd::Restore { .. } => "session.restore",
            SessionCmd::Fork { .. } => "session.fork",
            SessionCmd::Stats { .. } => "session.stats",
            SessionCmd::Gate { .. } => "session.gate",
            SessionCmd::Land { .. } => "session.land",
            SessionCmd::Reconcile { .. } => "session.reconcile",
            SessionCmd::Abandon { .. } => "session.abandon",
            SessionCmd::Recover { .. } => "session.recover",
            SessionCmd::Lease {
                cmd: LeaseCmd::Claim { .. },
            } => "session.lease.claim",
            SessionCmd::Lease {
                cmd: LeaseCmd::Release { .. },
            } => "session.lease.release",
            SessionCmd::Lease {
                cmd: LeaseCmd::Ls { .. },
            } => "session.lease.ls",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            SessionCmd::New { json, .. }
            | SessionCmd::Ls { json, .. }
            | SessionCmd::Open { json, .. }
            | SessionCmd::Status { json, .. }
            | SessionCmd::Snapshot { json, .. }
            | SessionCmd::Snapshots { json, .. }
            | SessionCmd::Restore { json, .. }
            | SessionCmd::Fork { json, .. }
            | SessionCmd::Stats { json, .. }
            | SessionCmd::Gate { json, .. }
            | SessionCmd::Land { json, .. }
            | SessionCmd::Reconcile { json, .. }
            | SessionCmd::Abandon { json, .. }
            | SessionCmd::Recover { json, .. }
            | SessionCmd::Lease {
                cmd:
                    LeaseCmd::Claim { json, .. }
                    | LeaseCmd::Release { json, .. }
                    | LeaseCmd::Ls { json, .. },
            } => json,
        }
    }
}

/// Run `xqua session`.
pub fn run(home: &Home, host: &Host<'_>, args: &SessionArgs) -> Result<Output> {
    let sessions = Sessions::new(home, host);
    match &args.cmd {
        SessionCmd::New {
            workspace,
            slug,
            repos,
            kind,
            base,
            namespace,
            ..
        } => new(
            &sessions,
            workspace.clone(),
            slug,
            repos,
            kind,
            base.as_ref(),
            namespace.as_deref(),
        ),
        SessionCmd::Ls { namespace, .. } => list(&sessions, namespace.as_deref()),
        SessionCmd::Open { id, .. } => {
            let id = SessionId::parse(id.clone())?;
            record_output(sessions.open(id.as_str())?)
        }
        SessionCmd::Status { id, .. } => status(&sessions, id),
        SessionCmd::Snapshot {
            id,
            snapshot_id,
            label,
            ..
        } => {
            let id = session_id(id)?;
            let snap = sessions.snapshot(id.as_str(), snapshot_id.as_deref(), label.as_deref())?;
            Ok(snapshot_output(&snap))
        }
        SessionCmd::Snapshots { id, .. } => {
            let id = session_id(id)?;
            let snaps = sessions.snapshots(id.as_str())?;
            Ok(snapshots_output(&id, &snaps))
        }
        SessionCmd::Restore {
            id, snapshot_id, ..
        } => {
            let id = session_id(id)?;
            record_output(sessions.restore(id.as_str(), snapshot_id)?)
        }
        SessionCmd::Fork {
            id,
            slug,
            from_snapshot,
            open,
            ..
        } => {
            let id = session_id(id)?;
            let request = ForkRequest {
                slug: slug.clone(),
                from_snapshot: from_snapshot.clone(),
                open: *open,
            };
            record_output(sessions.fork(id.as_str(), request)?)
        }
        SessionCmd::Stats { id, .. } => {
            let id = session_id(id)?;
            let stats = sessions.stats(id.as_str())?;
            Ok(stats_output(&stats))
        }
        SessionCmd::Gate { id, .. } => {
            let id = SessionId::parse(id.clone())?;
            record_output(sessions.gate(id.as_str())?)
        }
        SessionCmd::Land { id, .. } => {
            let id = SessionId::parse(id.clone())?;
            record_output(sessions.land(id.as_str())?)
        }
        SessionCmd::Reconcile { id, fetch, .. } => {
            let id = SessionId::parse(id.clone())?;
            let (record, reconciled) = sessions.reconcile(id.as_str(), *fetch)?;
            reconcile_output(record, reconciled)
        }
        SessionCmd::Abandon { id, .. } => {
            let id = SessionId::parse(id.clone())?;
            record_output(sessions.abandon(id.as_str())?)
        }
        SessionCmd::Recover { id, .. } => recover(&sessions, id),
        SessionCmd::Lease { cmd } => lease(home, host, &sessions, cmd),
    }
}

fn lease(home: &Home, host: &Host<'_>, sessions: &Sessions<'_>, cmd: &LeaseCmd) -> Result<Output> {
    match cmd {
        LeaseCmd::Claim {
            id, paths, repo, ..
        } => {
            let id = session_id(id)?;
            let claim = LeaseClaim {
                repo: repo.clone(),
                paths: paths.clone(),
            };
            let outcome = sessions.lease_claim(id.as_str(), &claim)?;
            let namespace = SessionFiles::new(home, host)
                .read(&id)?
                .map_or_else(SessionNamespace::default_ns, |record| record.namespace);
            let data = json!({
                "session": id.as_str(),
                "namespace": namespace.as_str(),
                "repo_id": outcome.repo_id,
                "epoch": outcome.epoch,
                "claimed": outcome.claimed,
                "already_held": outcome.already_held,
                "subsumed": outcome.subsumed,
                "reaped": outcome.reaped.iter().map(lease_entry_json).collect::<Vec<_>>(),
            });
            let human = format!(
                "{} repo={} epoch={} claimed={} already_held={} subsumed={} reaped={}",
                id,
                outcome.repo_id,
                outcome.epoch,
                outcome.claimed.len(),
                outcome.already_held.len(),
                outcome.subsumed.len(),
                outcome.reaped.len()
            );
            Ok(Output::new(data, human))
        }
        LeaseCmd::Release {
            id, paths, repo, ..
        } => {
            let id = session_id(id)?;
            let outcome = sessions.lease_release(id.as_str(), repo.as_deref(), paths)?;
            let data = json!({
                "session": id.as_str(),
                "repo_ids": outcome.repo_ids,
                "released": outcome.released,
                "not_held": outcome.not_held,
            });
            let human = format!(
                "{} released={} not_held={}",
                id,
                outcome.released.len(),
                outcome.not_held.len()
            );
            Ok(Output::new(data, human))
        }
        LeaseCmd::Ls {
            namespace,
            repo,
            session,
            ..
        } => {
            let filter = LeaseFilter {
                namespace: namespace.clone().map(SessionNamespace::parse).transpose()?,
                repo_id: repo.clone(),
                session: session.as_deref().map(session_id).transpose()?,
            };
            let views = sessions.leases(&filter)?;
            Ok(leases_output(&views))
        }
    }
}

fn leases_output(views: &[LeaseView]) -> Output {
    let human = views
        .iter()
        .map(|view| {
            format!(
                "{} {} {} {} ns={}{}",
                view.repo_id,
                view.entry.path.spelling(),
                view.entry.session_id,
                view.entry.slug,
                view.entry.namespace,
                if view.stale { " stale" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Output::new(json!({ "leases": leases_json(views) }), human)
}

fn leases_json(views: &[LeaseView]) -> Vec<Value> {
    views
        .iter()
        .map(|view| {
            let mut value = lease_entry_json(&view.entry);
            if let Some(map) = value.as_object_mut() {
                map.insert("repo_id".to_string(), json!(view.repo_id));
                map.insert("stale".to_string(), json!(view.stale));
            }
            value
        })
        .collect()
}

fn lease_entry_json(entry: &LeaseEntry) -> Value {
    json!({
        "path": entry.path.spelling(),
        "session": entry.session_id.as_str(),
        "slug": entry.slug,
        "namespace": entry.namespace.as_str(),
        "seq": entry.seq,
        "claimed_at": entry.claimed_at,
    })
}

fn session_id(id: &str) -> Result<SessionId> {
    SessionId::parse(id.to_string())
}

fn new(
    sessions: &Sessions<'_>,
    workspace: Option<String>,
    slug: &str,
    repos: &[String],
    kind: &str,
    base: Option<&String>,
    namespace: Option<&str>,
) -> Result<Output> {
    let kind = match kind {
        "work" => SessionKind::Work,
        "review" => SessionKind::Review,
        other => {
            return Err(Error::usage(
                "session.bad_kind",
                format!("--kind is work or review, not {other}"),
            ));
        }
    };
    let request = NewSession {
        workspace,
        slug: slug.to_string(),
        repos: repos.to_vec(),
        kind,
        base: base.cloned(),
        namespace: namespace
            .map(SessionNamespace::parse)
            .transpose()?
            .unwrap_or_else(SessionNamespace::default_ns),
    };
    record_output(sessions.create(&request)?)
}

fn list(sessions: &Sessions<'_>, namespace: Option<&str>) -> Result<Output> {
    let namespace = namespace.map(SessionNamespace::parse).transpose()?;
    let mut rows = sessions.list()?;
    if let Some(namespace) = &namespace {
        rows.retain(|row| &row.namespace == namespace);
    }
    let data = json!({
        "sessions": rows.iter().map(summary_json).collect::<Vec<_>>(),
    });
    let human = rows
        .iter()
        .map(|row| {
            let mut line = format!("{} {} {} repos={}", row.id, row.state, row.slug, row.repos);
            if !row.namespace.is_default() {
                line.push_str(&format!(" ns={}", row.namespace));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

fn status(sessions: &Sessions<'_>, id: &str) -> Result<Output> {
    let id = session_id(id)?;
    let status = sessions.status(id.as_str())?;
    let repo_ids: BTreeSet<&str> = status
        .record
        .repos
        .iter()
        .map(|repo| repo.repo_id.as_str())
        .collect();
    let mut leases = Vec::new();
    for repo_id in repo_ids {
        leases.extend(sessions.leases(&LeaseFilter {
            namespace: None,
            repo_id: Some(repo_id.to_string()),
            session: Some(id.clone()),
        })?);
    }
    let repos: Vec<Value> = status
        .repos
        .iter()
        .map(|repo| {
            json!({
                "repo_id": repo.repo_id,
                "worktree": repo.worktree,
                "clean": repo.clean,
            })
        })
        .collect();
    let pending = status
        .pending
        .as_ref()
        .map(|pending| pending.target.as_str());
    let data = json!({
        "record": record_json(&status.record),
        "pending": pending,
        "repos": repos,
        "cleanup_pending": status.cleanup_pending,
        "leases": leases_json(&leases),
    });
    let human = format!(
        "{} {} pending={} cleanup_pending={} leases={}",
        status.record.id,
        status.record.state.as_str(),
        pending.unwrap_or("none"),
        status.cleanup_pending,
        leases.len()
    );
    Ok(Output::new(data, human))
}

fn recover(sessions: &Sessions<'_>, id: &str) -> Result<Output> {
    let id = session_id(id)?;
    match sessions.recover(id.as_str())? {
        Recovery::Completed(completed) => record_output(completed),
        Recovery::RemovedPendingNew { id } => Ok(Output::new(
            json!({"id": id, "removed": true, "reason": "pending-new"}),
            format!("removed pending-new session {id}"),
        )),
    }
}

fn reconcile_output(record: SessionRecord, reconciled: Vec<RepoReconcile>) -> Result<Output> {
    let mut data = record_json(&record);
    let reconciled_json: Vec<Value> = reconciled
        .iter()
        .map(|entry| {
            json!({
                "repo_id": entry.repo_id(),
                "pin": entry.pin(),
                "verification": entry.mode().as_str(),
                "commit_ancestry": entry.commit_ancestry(),
                "session_commit": entry.session_commit(),
                "session_tree": entry.session_tree(),
                "matched_commit": entry.matched_commit(),
                "matched_tree": entry.session_tree(),
                "target_commit": entry.target_commit(),
            })
        })
        .collect();
    if let Some(obj) = data.as_object_mut() {
        obj.insert("mode".to_string(), json!("reconcile"));
        obj.insert("reconciled".to_string(), Value::Array(reconciled_json));
    }
    let modes: Vec<&str> = reconciled
        .iter()
        .map(|entry| entry.mode().as_str())
        .collect();
    let mut human = format!(
        "{} {} {} repos={}",
        record.id,
        record.state.as_str(),
        record.slug,
        record.repos.len()
    );
    if !modes.is_empty() {
        human.push_str(&format!(" mode={}", modes.join(",")));
    }
    Ok(Output::new(data, human))
}

fn record_output(record: SessionRecord) -> Result<Output> {
    let mut human = format!(
        "{} {} {} repos={}",
        record.id,
        record.state.as_str(),
        record.slug,
        record.repos.len()
    );
    if let Some(origin) = &record.forked_from {
        human.push_str(&format!(" forked_from={}", origin.session_id));
        if let Some(snap) = &origin.snapshot_id {
            human.push_str(&format!("@{snap}"));
        }
    }
    let high_risk = record.listed_high_risk_paths();
    if !high_risk.is_empty() {
        human.push_str(&format!(" high_risk={}", high_risk.len()));
    }
    Ok(Output::new(record_json(&record), human))
}

fn snapshot_output(snap: &SessionSnapshot) -> Output {
    let dirty: usize = snap.repos.iter().map(|r| r.dirty_files).sum();
    let bytes: u64 = snap.repos.iter().map(|r| r.overlay_bytes).sum();
    let label = snap.label.as_deref().unwrap_or("-");
    let human = format!(
        "{} session={} repos={} dirty={} overlay_bytes={} label={}",
        snap.id,
        snap.session_id,
        snap.repos.len(),
        dirty,
        bytes,
        label
    );
    Output::new(snapshot_json(snap), human)
}

fn snapshots_output(id: &SessionId, snaps: &[SessionSnapshot]) -> Output {
    let data = json!({
        "session_id": id.as_str(),
        "snapshots": snaps.iter().map(snapshot_json).collect::<Vec<_>>(),
    });
    let human = snaps
        .iter()
        .map(|snap| {
            let dirty: usize = snap.repos.iter().map(|r| r.dirty_files).sum();
            let bytes: u64 = snap.repos.iter().map(|r| r.overlay_bytes).sum();
            let label = snap.label.as_deref().unwrap_or("-");
            format!(
                "{} created_at={} repos={} dirty={} overlay_bytes={} label={}",
                snap.id,
                snap.created_at,
                snap.repos.len(),
                dirty,
                bytes,
                label
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Output::new(data, human)
}

fn stats_output(stats: &SessionStats) -> Output {
    let mut session_obj = Map::new();
    session_obj.insert("id".to_string(), json!(stats.session.id));
    session_obj.insert("slug".to_string(), json!(stats.session.slug));
    session_obj.insert("kind".to_string(), json!(stats.session.kind.as_str()));
    session_obj.insert("state".to_string(), json!(stats.session.state.as_str()));
    session_obj.insert("workspace".to_string(), json!(stats.session.workspace));
    session_obj.insert("repos".to_string(), json!(stats.session.repos));
    session_obj.insert("created_at".to_string(), json!(stats.session.created_at));
    session_obj.insert("updated_at".to_string(), json!(stats.session.updated_at));
    if let Some(origin) = &stats.session.forked_from {
        session_obj.insert(
            "forked_from".to_string(),
            json!({
                "session_id": origin.session_id,
                "snapshot_id": origin.snapshot_id,
            }),
        );
    }
    let data = json!({
        "session": Value::Object(session_obj),
        "snapshots": {
            "count": stats.snapshots.count,
            "unique_overlay_blobs": stats.snapshots.unique_overlay_blobs,
            "overlay_bytes": stats.snapshots.overlay_bytes,
        },
        "builds": {
            "total_runs": stats.builds.total_runs,
            "succeeded": stats.builds.succeeded,
            "failed": stats.builds.failed,
            "units_total": stats.builds.units_total,
            "units_executed": stats.builds.units_executed,
            "units_fresh": stats.builds.units_fresh,
            "units_shared_hits": stats.builds.units_shared_hits,
            "units_racy": stats.builds.units_racy,
            "cache_hit_rate_ppm": stats.builds.cache_hit_rate_ppm,
            "total_duration_ms": stats.builds.total_duration_ms,
            "read_patch_verified": stats.builds.read_patch_verified,
            "read_patch_untraced": stats.builds.read_patch_untraced,
            "read_patch_truncated": stats.builds.read_patch_truncated,
        },
        "tests": {
            "runs": stats.tests.runs,
            "suites": stats.tests.suites,
            "passed": stats.tests.passed,
            "failed": stats.tests.failed,
            "ignored": stats.tests.ignored,
            "doctests_passed": stats.tests.doctests_passed,
            "doctests_failed": stats.tests.doctests_failed,
            "suites_executed": stats.tests.suites_executed,
            "suites_replayed_verified": stats.tests.suites_replayed_verified,
            "suites_pruned": stats.tests.suites_pruned,
            "suites_quarantined": stats.tests.suites_quarantined,
            "test_cache_hit_rate_ppm": stats.tests.test_cache_hit_rate_ppm,
        },
        "evidence": {
            "total": stats.evidence.total,
            "actions": stats.evidence.actions,
            "gates": stats.evidence.gates,
            "approvals": stats.evidence.approvals,
            "signed_approvals": stats.evidence.signed_approvals,
        },
        "events": {
            "total": stats.events.total,
        },
    });
    let human = format!(
        "session={} slug={} state={} repos={}\n\
         snapshots: count={} unique_blobs={} overlay_bytes={}\n\
         builds: runs={} ok={} fail={} units={} exec={} fresh={} shared_hits={} hit_rate_ppm={} duration_ms={}\n\
         tests: runs={} suites={} executed={} replayed_verified={} pruned={} quarantined={} hit_rate_ppm={} passed={} failed={} ignored={} doctests={}/{}\n\
         evidence: total={} actions={} gates={} approvals={} signed={}\n\
         events: total={}",
        stats.session.id,
        stats.session.slug,
        stats.session.state.as_str(),
        stats.session.repos,
        stats.snapshots.count,
        stats.snapshots.unique_overlay_blobs,
        stats.snapshots.overlay_bytes,
        stats.builds.total_runs,
        stats.builds.succeeded,
        stats.builds.failed,
        stats.builds.units_total,
        stats.builds.units_executed,
        stats.builds.units_fresh,
        stats.builds.units_shared_hits,
        stats.builds.cache_hit_rate_ppm,
        stats.builds.total_duration_ms,
        stats.tests.runs,
        stats.tests.suites,
        stats.tests.suites_executed,
        stats.tests.suites_replayed_verified,
        stats.tests.suites_pruned,
        stats.tests.suites_quarantined,
        stats.tests.test_cache_hit_rate_ppm,
        stats.tests.passed,
        stats.tests.failed,
        stats.tests.ignored,
        stats.tests.doctests_passed,
        stats
            .tests
            .doctests_passed
            .saturating_add(stats.tests.doctests_failed),
        stats.evidence.total,
        stats.evidence.actions,
        stats.evidence.gates,
        stats.evidence.approvals,
        stats.evidence.signed_approvals,
        stats.events.total,
    );
    Output::new(data, human)
}

fn snapshot_json(snap: &SessionSnapshot) -> Value {
    let mut map = Map::new();
    map.insert("schema".to_string(), json!(snap.schema));
    map.insert("id".to_string(), json!(snap.id));
    map.insert("session_id".to_string(), json!(snap.session_id));
    if let Some(label) = &snap.label {
        map.insert("label".to_string(), json!(label));
    }
    map.insert("created_at".to_string(), json!(snap.created_at));
    map.insert(
        "repos".to_string(),
        Value::Array(
            snap.repos
                .iter()
                .map(|repo| {
                    json!({
                        "repo_id": repo.repo_id,
                        "head_commit": repo.head_commit,
                        "head_tree": repo.head_tree,
                        "overlay_tree": repo.overlay_tree.as_ref().map(|t| t.as_str()),
                        "deleted": repo.deleted,
                        "dirty_files": repo.dirty_files,
                        "overlay_bytes": repo.overlay_bytes,
                    })
                })
                .collect(),
        ),
    );
    Value::Object(map)
}

fn record_json(record: &SessionRecord) -> Value {
    let mut value = json!({
        "id": record.id,
        "slug": record.slug,
        "kind": record.kind.as_str(),
        "state": record.state.as_str(),
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "workspace": record.workspace,
        "namespace": record.namespace.as_str(),
        "required_gates": record.required_gates,
        "protected_globs": record.protected_globs,
        "high_risk_globs": record.high_risk_globs,
        "high_risk_paths": record.listed_high_risk_paths(),
        "extra_approval_required": record.extra_approval_required(),
        "signing_required": record.signing_required,
        "trusted_keys": record.trusted_keys,
        "landed_repos": record.landed_repos,
        "repos": record.repos.iter().map(|repo| json!({
            "repo_id": repo.repo_id,
            "checkout_id": repo.checkout_id,
            "base_ref": repo.base_ref,
            "base_commit": repo.base_commit,
            "commit": repo.commit,
            "branch": repo.branch,
            "worktree": repo.worktree,
            "tree": repo.tree,
            "high_risk_paths": repo.high_risk_paths,
        })).collect::<Vec<_>>(),
    });
    if let Some(origin) = &record.forked_from
        && let Some(map) = value.as_object_mut()
    {
        map.insert(
            "forked_from".to_string(),
            json!({
                "session_id": origin.session_id,
                "snapshot_id": origin.snapshot_id,
            }),
        );
    }
    value
}

fn summary_json(summary: &SessionSummary) -> Value {
    json!({
        "id": summary.id,
        "slug": summary.slug,
        "kind": summary.kind.as_str(),
        "state": summary.state,
        "pending": summary.pending,
        "workspace": summary.workspace,
        "namespace": summary.namespace.as_str(),
        "repos": summary.repos,
    })
}
