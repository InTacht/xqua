//! `xqua session new|ls|open|status|exec|snapshot|snapshots|restore|fork|stats|gate|land|reconcile|abandon|recover|lease|queue`.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};
use xqua_build::{
    Budget, CancelToken, EphemeralRequest, EphemeralStdio, IN_ACTION_ENV, Scheduler, default_env,
    parse_env,
};
use xqua_home::Home;
use xqua_os::{Error, Host, Result, SandboxMode};
use xqua_record::{Actor, EventLog, Subject};
use xqua_session::{
    ForkRequest, GateFailure, HelpLand, LeaseClaim, LeaseEntry, LeaseFilter, LeaseView, NewSession,
    QueueFilter, QueuePhase, QueueStep, QueueView, Recovery, RepoReconcile, SessionFiles,
    SessionId, SessionKind, SessionNamespace, SessionRecord, SessionSnapshot, SessionStats,
    SessionSummary, Sessions,
};
use xqua_workspace::{QueueApprovals, Workspaces};

use crate::{fmt::TempDirGuard, grants, output::Output, run, task::SignalBridge};

/// Sleep between blocked steps of `queue step --wait`.
const QUEUE_POLL_MS: u64 = 500;
/// The `queue step --wait` ceiling.
const MAX_QUEUE_WAIT_SECS: u64 = 3_600;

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
        /// Base branch, `commit:<hex>`, or per-repo `<repo>=<ref>` (repeatable).
        /// Defaults to each member's workspace pin.
        #[arg(long = "base")]
        bases: Vec<String>,
        /// Swarm namespace, `[a-z0-9][a-z0-9-]{0,39}`; defaults to `default`.
        #[arg(long)]
        namespace: Option<String>,
        /// Optional human-readable label persisted on the session record and events.
        #[arg(long)]
        label: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List sessions, including pending-new and alloc-only orphans.
    #[command(visible_alias = "list")]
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
    /// Launch an arbitrary program confined to a session worktree inside xqua's OS sandbox.
    Exec {
        /// Session id; defaults to the session whose worktree contains the working directory.
        #[arg(long)]
        session: Option<String>,
        /// Repository id or worktree label; required for multi-repo sessions outside a worktree.
        #[arg(long)]
        repo: Option<String>,
        /// Sandbox mode: auto, require, or off.
        #[arg(long, value_name = "MODE")]
        sandbox: Option<String>,
        /// Allow network access outside the run.
        #[arg(long)]
        network: bool,
        /// Let the program read and execute PATH. Repeatable.
        #[arg(long = "ro-path", value_name = "PATH")]
        ro_path: Vec<OsString>,
        /// Let the program read, write, and execute PATH. Repeatable.
        #[arg(long = "rw-path", value_name = "PATH")]
        rw_path: Vec<OsString>,
        /// Declare an environment value, `K=V`. Repeatable.
        #[arg(long = "env", value_name = "K=V")]
        envs: Vec<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
        /// Program and arguments, after `--`.
        #[arg(
            last = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        command: Vec<String>,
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
    /// Delete one snapshot from a session.
    #[command(name = "snapshot-rm")]
    SnapshotRm {
        /// Session id.
        id: String,
        /// Snapshot id.
        snapshot_id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Prune old snapshots from a session, keeping the newest `--keep` entries.
    #[command(name = "snapshot-prune")]
    SnapshotPrune {
        /// Session id.
        id: String,
        /// Number of newest snapshots to keep.
        #[arg(long, default_value_t = 0)]
        keep: usize,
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
        /// Keep session branches that have unlanded commits in the mirror repo.
        #[arg(long)]
        keep_branch: bool,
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
    /// Enter, drive, leave, or list the per-(repo, pin) merge queue.
    Queue {
        /// Queue subcommand.
        #[command(subcommand)]
        cmd: QueueCmd,
    },
}

/// `xqua session queue` subcommands.
#[derive(Subcommand, Debug)]
pub enum QueueCmd {
    /// Enter a gated work session into its lane(s).
    Enter {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Drive the entry: rebase, run required gates, await approvals, land.
    Step {
        /// Session id.
        id: String,
        /// Keep stepping until landed, up to this long (`<n>s`, `<n>m`, `<n>ms`; max 3600s).
        #[arg(long, value_name = "DUR", default_value = "0s")]
        wait: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Remove the entry or its ejected tombstone.
    Leave {
        /// Session id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List queue entries.
    Ls {
        /// Only entries in this repository id.
        #[arg(long)]
        repo: Option<String>,
        /// Only entries of sessions in this namespace.
        #[arg(long)]
        namespace: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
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
            SessionCmd::Exec { .. } => "session.exec",
            SessionCmd::Snapshot { .. } => "session.snapshot",
            SessionCmd::Snapshots { .. } => "session.snapshots",
            SessionCmd::SnapshotRm { .. } => "session.snapshot.rm",
            SessionCmd::SnapshotPrune { .. } => "session.snapshot.prune",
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
            SessionCmd::Queue {
                cmd: QueueCmd::Enter { .. },
            } => "session.queue.enter",
            SessionCmd::Queue {
                cmd: QueueCmd::Step { .. },
            } => "session.queue.step",
            SessionCmd::Queue {
                cmd: QueueCmd::Leave { .. },
            } => "session.queue.leave",
            SessionCmd::Queue {
                cmd: QueueCmd::Ls { .. },
            } => "session.queue.ls",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            SessionCmd::New { json, .. }
            | SessionCmd::Ls { json, .. }
            | SessionCmd::Open { json, .. }
            | SessionCmd::Status { json, .. }
            | SessionCmd::Exec { json, .. }
            | SessionCmd::Snapshot { json, .. }
            | SessionCmd::Snapshots { json, .. }
            | SessionCmd::SnapshotRm { json, .. }
            | SessionCmd::SnapshotPrune { json, .. }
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
            }
            | SessionCmd::Queue {
                cmd:
                    QueueCmd::Enter { json, .. }
                    | QueueCmd::Step { json, .. }
                    | QueueCmd::Leave { json, .. }
                    | QueueCmd::Ls { json, .. },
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
            bases,
            namespace,
            label,
            ..
        } => new(
            &sessions,
            workspace.clone(),
            slug,
            repos,
            kind,
            bases,
            namespace.as_deref(),
            label.as_deref(),
        ),
        SessionCmd::Ls { namespace, .. } => list(&sessions, namespace.as_deref()),
        SessionCmd::Open { id, .. } => {
            let id = SessionId::parse(id.clone())?;
            record_output(sessions.open(id.as_str())?)
        }
        SessionCmd::Status { id, .. } => status(&sessions, id),
        SessionCmd::Exec {
            session,
            repo,
            sandbox,
            network,
            ro_path,
            rw_path,
            envs,
            json,
            command,
        } => exec_in_session(
            home,
            host,
            session.as_deref(),
            repo.as_deref(),
            sandbox.as_deref(),
            *network,
            ro_path,
            rw_path,
            envs,
            *json,
            command,
        ),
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
        SessionCmd::SnapshotRm {
            id, snapshot_id, ..
        } => {
            let id = session_id(id)?;
            sessions.remove_snapshot(id.as_str(), snapshot_id)?;
            let data = json!({
                "session": id.as_str(),
                "snapshot_id": snapshot_id,
                "removed": true,
            });
            let human = format!("removed snapshot {snapshot_id} from {}", id.as_str());
            Ok(Output::new(data, human))
        }
        SessionCmd::SnapshotPrune { id, keep, .. } => {
            let id = session_id(id)?;
            let removed = sessions.prune_snapshots(id.as_str(), *keep)?;
            let data = json!({
                "session": id.as_str(),
                "keep": keep,
                "removed": removed,
            });
            let human = format!(
                "pruned {} snapshot(s) from {} (kept {})",
                removed.len(),
                id.as_str(),
                keep
            );
            Ok(Output::new(data, human))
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
            let pre_status = sessions.status(id.as_str())?;
            if pre_status.record.kind == SessionKind::Work
                && !pre_status.record.workspace.is_empty()
            {
                let ws = Workspaces::new(home, host).load(&pre_status.record.workspace)?;
                if ws.laws.effective_taint() == xqua_workspace::LawEnforcement::Deny
                    || ws.laws.effective_check_mutation() == xqua_workspace::LawEnforcement::Deny
                {
                    for repo in &pre_status.record.repos {
                        let ctx = crate::run::Context {
                            session: Some(pre_status.record.clone()),
                            repo_id: repo.repo_id.clone(),
                            worktree: PathBuf::from(&repo.worktree),
                            checkout: repo.checkout_id.clone(),
                            gate_workspace: Some(ws.clone()),
                        };
                        let (_, report) = crate::laws::evaluate_laws(
                            home,
                            host,
                            &ctx,
                            std::path::Path::new(&repo.worktree),
                            None,
                            false,
                        )?;
                        crate::laws::enforce_laws_report(&report)?;
                    }
                }
                if ws.capabilities.enforce == xqua_workspace::CapabilityEnforcement::Deny {
                    for repo in &pre_status.record.repos {
                        let ctx = crate::run::Context {
                            session: Some(pre_status.record.clone()),
                            repo_id: repo.repo_id.clone(),
                            worktree: PathBuf::from(&repo.worktree),
                            checkout: repo.checkout_id.clone(),
                            gate_workspace: Some(ws.clone()),
                        };
                        let (_, report) = crate::capabilities::evaluate_capabilities(
                            home,
                            host,
                            &ctx,
                            std::path::Path::new(&repo.worktree),
                            None,
                        )?;
                        crate::capabilities::enforce_capabilities_report(&report)?;
                    }
                }
            }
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
        SessionCmd::Abandon {
            id, keep_branch, ..
        } => {
            let id = SessionId::parse(id.clone())?;
            let record = sessions.abandon_with(id.as_str(), *keep_branch)?;
            let unlanded: Vec<&str> = record
                .repos
                .iter()
                .filter(|r| r.commit != r.base_commit)
                .map(|r| r.branch.as_str())
                .collect();
            if !unlanded.is_empty() && !*keep_branch {
                eprintln!(
                    "warning: session.abandon dropped unlanded commits on {}; re-run with --keep-branch to preserve session branches",
                    unlanded.join(", ")
                );
            }
            let mut out = record_output(record.clone())?;
            if *keep_branch && !unlanded.is_empty() {
                if let Some(obj) = out.data.as_object_mut() {
                    obj.insert("kept_branches".to_string(), json!(unlanded));
                }
                out.human
                    .push_str(&format!(" kept_branches={}", unlanded.join(",")));
            }
            Ok(out)
        }
        SessionCmd::Recover { id, .. } => recover(&sessions, id),
        SessionCmd::Lease { cmd } => lease(home, host, &sessions, cmd),
        SessionCmd::Queue { cmd } => queue(home, host, &sessions, cmd),
    }
}

fn queue(home: &Home, host: &Host<'_>, sessions: &Sessions<'_>, cmd: &QueueCmd) -> Result<Output> {
    match cmd {
        QueueCmd::Enter { id, .. } => {
            let id = session_id(id)?;
            Ok(queue_view_output(&sessions.queue_enter(id.as_str())?))
        }
        QueueCmd::Step { id, wait, .. } => {
            let id = session_id(id)?;
            queue_step(
                home,
                host,
                &id,
                Some(parse_wait(wait)?),
                &HelpLand::Any,
                true,
            )
        }
        QueueCmd::Leave { id, .. } => {
            let id = session_id(id)?;
            Ok(queue_view_output(&sessions.queue_leave(id.as_str())?))
        }
        QueueCmd::Ls {
            repo, namespace, ..
        } => {
            let filter = QueueFilter {
                namespace: namespace.clone().map(SessionNamespace::parse).transpose()?,
                repo_id: repo.clone(),
                session: None,
            };
            let views = sessions.queue_ls(&filter)?;
            let human = views
                .iter()
                .map(queue_view_human)
                .collect::<Vec<_>>()
                .join("\n");
            Ok(Output::new(
                json!({ "queue": views.iter().map(queue_view_json).collect::<Vec<_>>() }),
                human,
            ))
        }
    }
}

/// `--wait` as nanoseconds: `<n>`, `<n>s`, `<n>m`, or `<n>ms`, at most 3600s.
fn parse_wait(text: &str) -> Result<u64> {
    let bad = || {
        Error::usage(
            "queue.bad_wait",
            format!("--wait is <n>s, <n>m, or <n>ms up to 3600s, not {text:?}"),
        )
    };
    let (digits, unit_ns) = if let Some(rest) = text.strip_suffix("ms") {
        (rest, 1_000_000)
    } else if let Some(rest) = text.strip_suffix('s') {
        (rest, 1_000_000_000)
    } else if let Some(rest) = text.strip_suffix('m') {
        (rest, 60_000_000_000)
    } else {
        (text, 1_000_000_000)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let wait_ns = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit_ns))
        .ok_or_else(bad)?;
    if wait_ns > MAX_QUEUE_WAIT_SECS * 1_000_000_000 {
        return Err(bad());
    }
    Ok(wait_ns)
}

/// Drive `id`'s queue entry under its drive lock. `wait: None` runs one step
/// (MCP). `Some(0)` steps until a step repeats; `Some(ns)` steps until
/// landed, sleeping [`QUEUE_POLL_MS`] while blocked, and fails
/// `queue.wait_timeout` at the deadline. Gates run between `queue_step` and
/// `queue_gated` with no ranked lock held, so the home deadline is renewed
/// before each locked call.
pub(crate) fn queue_step(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    wait: Option<u64>,
    help: &HelpLand,
    allow_auto_start: bool,
) -> Result<Output> {
    let drive = Sessions::new(home, host)
        .queue_drive(id.as_str())?
        .ok_or_else(|| {
            Error::operational(
                "queue.busy",
                format!("another caller is driving the queue entry of session {id}"),
            )
        })?;
    let deadline = host.clock.mono_ns().saturating_add(wait.unwrap_or(0));
    let mut helped = None;
    let mut last = None;
    let step = loop {
        interrupted(id)?;
        // A positive `--wait` starts no further step once the host clock is past
        // the deadline. The poll sleep below is the only wall-time call.
        if matches!(wait, Some(wait_ns) if wait_ns > 0) && host.clock.mono_ns() >= deadline {
            return Err(Error::operational(
                "queue.wait_timeout",
                format!("session {id} did not land within --wait"),
            ));
        }
        let renewed = home.renew_lock_deadline(host.clock.mono_ns());
        let (mut step, helped_now) = Sessions::new(&renewed, host).queue_step(&drive, help)?;
        helped = helped_now.or(helped);
        if let QueueStep::RunGates { head, heads, gates } = step {
            let failure = run_queue_gates(home, host, id, &heads, &gates, allow_auto_start)?;
            let renewed = home.renew_lock_deadline(host.clock.mono_ns());
            step = Sessions::new(&renewed, host).queue_gated(&drive, &head, &heads, failure)?;
        }
        let Some(wait_ns) = wait else {
            break step;
        };
        if matches!(step, QueueStep::Landed { .. }) {
            break step;
        }
        let rendered = step_json(&step);
        let repeated = last.as_ref() == Some(&rendered);
        last = Some(rendered);
        if !repeated {
            continue;
        }
        if wait_ns == 0 {
            break step;
        }
        std::thread::sleep(Duration::from_millis(QUEUE_POLL_MS));
    };
    drop(drive);
    queue_step_output(home, host, id, &step, helped.as_ref())
}

/// Refuse to go on after Ctrl-C or a termination signal. The flag decides, not the
/// exit code, because a gate can exit 130 by itself.
fn interrupted(id: &SessionId) -> Result<()> {
    if xqua_os::termination_requested() {
        return Err(Error::operational(
            xqua_build::RUN_CANCELLED,
            format!("the queue step of session {id} was interrupted; the next step continues it"),
        ));
    }
    Ok(())
}

/// Run `gates` in declared order across active session worktrees in ascending
/// `repo_id` order; the first non-zero exit is the failure handed to `queue_gated`.
/// After an interrupt nothing is handed over, so the next step runs the gates again.
fn run_queue_gates(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    heads: &[(String, String)],
    gates: &[String],
    allow_auto_start: bool,
) -> Result<Option<GateFailure>> {
    let record = session_record(home, host, id)?;
    if record.repos.is_empty() {
        return Err(Error::usage(
            "queue.multi_repo_unsupported",
            format!("session {id} has no repository"),
        ));
    }
    let mut active_repos: Vec<&xqua_session::RepoRecord> = if heads.is_empty() {
        record
            .repos
            .iter()
            .filter(|repo| !record.landed_repos.contains(&repo.repo_id))
            .collect()
    } else {
        let mut selected = Vec::with_capacity(heads.len());
        for (repo_id, _) in heads {
            if record.landed_repos.contains(repo_id) {
                continue;
            }
            let repo = record
                .repos
                .iter()
                .find(|repo| repo.repo_id == *repo_id)
                .ok_or_else(|| {
                    Error::invariant(
                        "session.record_corrupt",
                        format!("session {id} is missing repository {repo_id}"),
                    )
                })?;
            selected.push(repo);
        }
        selected
    };
    active_repos.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
    let workspace = Workspaces::new(home, host).load(&record.workspace)?;
    for name in gates {
        let spec = workspace.gate(name).ok_or_else(|| {
            Error::usage(
                "gate.undeclared",
                format!("the workspace does not declare gate {name}"),
            )
        })?;
        let args = run::gate_run_args(id.as_str(), spec, false);
        for repo in &active_repos {
            let worktree = PathBuf::from(&repo.worktree);
            let renewed = home.renew_lock_deadline(host.clock.mono_ns());
            let ran = run::run_in_with_daemon(&renewed, host, &args, &worktree, allow_auto_start);
            interrupted(id)?;
            let exit = ran?.exit_code();
            if exit != 0 {
                return Ok(Some(GateFailure {
                    gate: name.clone(),
                    exit,
                }));
            }
        }
    }
    Ok(None)
}

fn session_record(home: &Home, host: &Host<'_>, id: &SessionId) -> Result<SessionRecord> {
    SessionFiles::new(home, host)
        .read(id)?
        .ok_or_else(|| Error::usage("session.not_found", format!("session {id} does not exist")))
}

/// The session's queue entry, looked up per repo it holds (lock-free).
fn session_queue_view(
    sessions: &Sessions<'_>,
    record: &SessionRecord,
    id: &SessionId,
) -> Result<Option<QueueView>> {
    let repo_ids: BTreeSet<&str> = record
        .repos
        .iter()
        .map(|repo| repo.repo_id.as_str())
        .collect();
    for repo_id in repo_ids {
        let mut views = sessions.queue_ls(&QueueFilter {
            namespace: None,
            repo_id: Some(repo_id.to_string()),
            session: Some(id.clone()),
        })?;
        if !views.is_empty() {
            return Ok(Some(views.swap_remove(0)));
        }
    }
    Ok(None)
}

fn queue_step_output(
    home: &Home,
    host: &Host<'_>,
    id: &SessionId,
    step: &QueueStep,
    helped: Option<&SessionId>,
) -> Result<Output> {
    let record = session_record(home, host, id)?;
    let view = session_queue_view(&Sessions::new(home, host), &record, id)?;
    let first = record.repos.first();
    let mut data = Map::new();
    data.insert("session".to_string(), json!(id.as_str()));
    data.insert(
        "repo_id".to_string(),
        json!(view.as_ref().map_or_else(
            || first.map(|repo| repo.repo_id.as_str()),
            |view| Some(view.repo_id.as_str())
        )),
    );
    data.insert(
        "pin".to_string(),
        json!(view.as_ref().map_or_else(
            || first.map(|repo| repo.base_ref.as_str()),
            |view| Some(view.entry.pin.as_str())
        )),
    );
    data.insert(
        "position".to_string(),
        json!(view.as_ref().and_then(|view| view.position)),
    );
    match &view {
        Some(view) => insert_phase(&mut data, &view.entry.phase),
        None => {
            data.insert("phase".to_string(), Value::Null);
        }
    }
    if let Some(base) = view.as_ref().and_then(|view| phase_base(&view.entry.phase)) {
        data.insert("spec_base".to_string(), json!(base));
    }
    data.extend(step_json(step));
    if let Some(helped) = helped {
        data.insert("helped_land".to_string(), json!(helped.as_str()));
    }
    data.insert(
        "carry".to_string(),
        json!(
            matches!(record.queue_approvals, QueueApprovals::CarryDisjoint)
                && record
                    .repos
                    .iter()
                    .any(|repo| repo.approval_origin.is_some())
        ),
    );
    let human = format!(
        "{} step={} phase={} position={}{}",
        id,
        data["step"].as_str().unwrap_or("-"),
        data["phase"].as_str().unwrap_or("-"),
        data["position"],
        helped.map_or_else(String::new, |helped| format!(" helped_land={helped}"))
    );
    Ok(Output::new(Value::Object(data), human))
}

fn step_json(step: &QueueStep) -> Map<String, Value> {
    let value = match step {
        QueueStep::Waiting { ahead, position } => {
            json!({"step": "waiting", "ahead": ahead.as_str(), "position": position})
        }
        QueueStep::RunGates { head, heads, gates } => {
            if heads.len() > 1 {
                let heads_json: Vec<Value> = heads
                    .iter()
                    .map(|(repo_id, h)| json!({"repo_id": repo_id, "head": h}))
                    .collect();
                json!({"step": "run_gates", "head": head, "heads": heads_json, "gates": gates})
            } else {
                json!({"step": "run_gates", "head": head, "gates": gates})
            }
        }
        QueueStep::AwaitingApproval { head } => json!({"step": "awaiting_approval", "head": head}),
        QueueStep::Ready { head, position } => {
            json!({"step": "ready", "head": head, "position": position})
        }
        QueueStep::Landed { commit } => json!({"step": "landed", "landed_commit": commit}),
        QueueStep::Retry => json!({"step": "retry"}),
    };
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn phase_name(phase: &QueuePhase) -> &'static str {
    match phase {
        QueuePhase::Waiting => "waiting",
        QueuePhase::Rebasing { .. } => "rebasing",
        QueuePhase::Gating { .. } => "gating",
        QueuePhase::Approval { .. } => "approval",
        QueuePhase::Ready { .. } => "ready",
        QueuePhase::Ejected { .. } => "ejected",
    }
}

fn insert_phase(map: &mut Map<String, Value>, phase: &QueuePhase) {
    let mut put = |key: &str, value: &str| {
        map.insert(key.to_string(), json!(value));
    };
    put("phase", phase_name(phase));
    match phase {
        QueuePhase::Waiting => {}
        QueuePhase::Rebasing { from, onto } => {
            put("from", from);
            put("onto", onto);
        }
        QueuePhase::Gating { base, head }
        | QueuePhase::Approval { base, head }
        | QueuePhase::Ready { base, head } => {
            put("base", base);
            put("head", head);
        }
        QueuePhase::Ejected { reason } => put("reason", reason),
    }
}

fn phase_base(phase: &QueuePhase) -> Option<&str> {
    match phase {
        QueuePhase::Gating { base, .. }
        | QueuePhase::Approval { base, .. }
        | QueuePhase::Ready { base, .. } => Some(base),
        QueuePhase::Waiting | QueuePhase::Rebasing { .. } | QueuePhase::Ejected { .. } => None,
    }
}

fn queue_view_json(view: &QueueView) -> Value {
    let entry = &view.entry;
    let mut map = Map::new();
    map.insert("session".to_string(), json!(entry.session_id.as_str()));
    map.insert("slug".to_string(), json!(entry.slug));
    map.insert("namespace".to_string(), json!(entry.namespace.as_str()));
    map.insert("repo_id".to_string(), json!(view.repo_id));
    map.insert("pin".to_string(), json!(entry.pin));
    map.insert("seq".to_string(), json!(entry.seq));
    map.insert("position".to_string(), json!(view.position));
    map.insert("stale".to_string(), json!(view.stale));
    insert_phase(&mut map, &entry.phase);
    if let Some(group) = &entry.group {
        map.insert(
            "group".to_string(),
            json!({"ticket": group.ticket, "repos": group.repos}),
        );
    }
    Value::Object(map)
}

fn queue_view_human(view: &QueueView) -> String {
    format!(
        "{} {} {} {} seq={} position={} phase={} ns={}{}",
        view.repo_id,
        view.entry.pin,
        view.entry.session_id,
        view.entry.slug,
        view.entry.seq,
        view.position
            .map_or_else(|| "-".to_string(), |position| position.to_string()),
        phase_name(&view.entry.phase),
        view.entry.namespace,
        if view.stale { " stale" } else { "" }
    )
}

fn queue_view_output(view: &QueueView) -> Output {
    Output::new(queue_view_json(view), queue_view_human(view))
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

#[allow(clippy::too_many_arguments)]
fn new(
    sessions: &Sessions<'_>,
    workspace: Option<String>,
    slug: &str,
    repos: &[String],
    kind: &str,
    bases: &[String],
    namespace: Option<&str>,
    label: Option<&str>,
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
    let (base, repo_bases) = parse_bases(bases)?;
    let request = NewSession {
        workspace,
        slug: slug.to_string(),
        repos: repos.to_vec(),
        kind,
        base,
        repo_bases,
        namespace: namespace
            .map(SessionNamespace::parse)
            .transpose()?
            .unwrap_or_else(SessionNamespace::default_ns),
        label: label.map(str::to_string),
    };
    record_output(sessions.create(&request)?)
}

fn parse_bases(raw: &[String]) -> Result<(Option<String>, BTreeMap<String, String>)> {
    let mut uniform: Option<String> = None;
    let mut per_repo: BTreeMap<String, String> = BTreeMap::new();
    for entry in raw {
        if let Some((repo, target)) = entry.split_once('=') {
            if repo.is_empty() || target.is_empty() {
                return Err(Error::usage(
                    "session.bad_base",
                    format!("per-repo --base must be <repo>=<ref>, not {entry:?}"),
                ));
            }
            if per_repo
                .insert(repo.to_string(), target.to_string())
                .is_some()
            {
                return Err(Error::usage(
                    "session.bad_base",
                    format!("duplicate --base for repository {repo}"),
                ));
            }
        } else {
            if entry.is_empty() {
                return Err(Error::usage("session.bad_base", "--base must not be empty"));
            }
            if uniform.replace(entry.clone()).is_some() {
                return Err(Error::usage(
                    "session.bad_base",
                    "only one uniform --base <ref> may be provided; use --base <repo>=<ref> for per-repo bases",
                ));
            }
        }
    }
    Ok((uniform, per_repo))
}

#[allow(clippy::too_many_arguments)]
fn exec_in_session(
    home: &Home,
    host: &Host<'_>,
    session_arg: Option<&str>,
    repo_arg: Option<&str>,
    sandbox_arg: Option<&str>,
    network: bool,
    ro_path: &[OsString],
    rw_path: &[OsString],
    envs: &[String],
    json_mode: bool,
    command: &[String],
) -> Result<Output> {
    if command.is_empty() {
        return Err(Error::usage(
            "session.empty_command",
            "xqua session exec needs a program after --",
        ));
    }
    let mode = match sandbox_arg {
        Some(text) => SandboxMode::parse(text).ok_or_else(|| {
            Error::usage(
                "session.bad_sandbox",
                "sandbox must be auto, require, or off",
            )
        })?,
        None => SandboxMode::Auto,
    };
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("session.cwd", e))?;
    let record = match session_arg {
        Some(raw) => {
            let id = SessionId::parse(raw.to_string())?;
            session_record(home, host, &id)?
        }
        None => {
            let context = run::resolve_context(home, host, None, &cwd)?;
            context.session.ok_or_else(|| {
                Error::usage(
                    "session.required",
                    "pass --session <id> or run inside a session worktree",
                )
            })?
        }
    };
    if record.kind != SessionKind::Work || record.repos.is_empty() {
        return Err(Error::usage(
            "session.no_worktree",
            format!("session {} has no worktree to execute in", record.id),
        ));
    }
    if record.state.is_terminal() {
        return Err(Error::usage(
            "session.not_active",
            format!(
                "session {} is in terminal state {}",
                record.id,
                record.state.as_str()
            ),
        ));
    }
    let repo_record = select_exec_repo(host, &record, repo_arg, &cwd)?;
    let worktree = PathBuf::from(&repo_record.worktree);
    if host.fs.metadata(&worktree).is_err() {
        return Err(Error::operational(
            "session.worktree_missing",
            format!("session worktree {} does not exist", worktree.display()),
        ));
    }
    let context = run::Context {
        session: Some(record.clone()),
        repo_id: repo_record.repo_id.clone(),
        worktree: worktree.clone(),
        checkout: repo_record.checkout_id.clone(),
        gate_workspace: None,
    };
    let grant_specs = grants::specs_from_flags(ro_path, rw_path)?;
    let roots = grants::Roots::find(home, host, &context, std::slice::from_ref(&worktree))?;
    let path_grants = grants::resolve_typed(home, host, &roots, &grant_specs)?;

    let mut declared = BTreeMap::new();
    for text in envs {
        let (name, value) = parse_env(text)?;
        declared.insert(name, value);
    }
    let mut env = default_env(&declared);
    let tool = run::resolve_action_tool(&command[0], &worktree, &mut env, &declared)?;

    let scratch = TempDirGuard::new(home, host)?;
    let tmp = scratch.path().to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        xqua_os::env_upsert(&mut env, "TEMP", tmp.clone());
        xqua_os::env_upsert(&mut env, "TMP", tmp.clone());
    }
    xqua_os::env_upsert(&mut env, "TMPDIR", tmp);
    xqua_os::env_upsert(&mut env, IN_ACTION_ENV, "1".to_string());

    let mut sandbox = run::action_sandbox(&worktree, &tool.tool_path, mode, network);
    if let Some(policy) = &mut sandbox {
        policy.rw_paths.push(scratch.path().to_path_buf());
        policy.own_pty = !json_mode;
    }

    let config = home.config(host)?;
    let budget = Budget::for_jobs(&config, None);
    budget.export_unkeyed_env(&mut env, None);
    let mut scheduler = Scheduler::new(home, host, budget).with_leftovers_killed();
    if let Ok(exe) = std::env::current_exe() {
        scheduler = scheduler.with_supervisor(exe);
    }
    xqua_os::install_termination_flag();
    let cancel = CancelToken::new();
    let _signals = SignalBridge::new(cancel.clone());
    let stdio = if json_mode {
        EphemeralStdio::PipedInheritStdin
    } else {
        EphemeralStdio::InheritForeground
    };
    let outcome = scheduler.run_ephemeral_granted(
        EphemeralRequest {
            program: tool.tool_path,
            argv: command.to_vec(),
            workdir: worktree.clone(),
            env,
            cancel: Some(cancel),
            sandbox,
            stdio,
            sink: if json_mode {
                Box::new(crate::build::EnvelopeSink)
            } else {
                Box::new(run::CliSink)
            },
        },
        path_grants.as_ref(),
    )?;
    drop(scratch);

    let exit = outcome.outcome.exit_code();
    let events = EventLog::new(home, host);
    let actor = Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: record.id.clone(),
        role: "session".to_string(),
        tool: "xqua".to_string(),
    };
    let subject = Subject {
        session: record.id.clone(),
        repos: record.subject_repos(),
    };
    let mut event_data = json!({
        "session": record.id,
        "repo_id": repo_record.repo_id,
        "argv": command,
        "exit": exit,
        "state": outcome.outcome.as_str(),
        "sandbox": outcome.sandbox,
    });
    if let Some(label) = &record.label {
        event_data["label"] = json!(label);
    }
    let _ = events.append("session.exec", actor, subject, event_data);

    let mut data = json!({
        "session": record.id,
        "repo_id": repo_record.repo_id,
        "worktree": repo_record.worktree,
        "argv": command,
        "exit": exit,
        "state": outcome.outcome.as_str(),
        "sandbox": outcome.sandbox,
        "network": network,
        "own_loopback": outcome.own_loopback,
        "duration_ms": outcome.duration_ms,
        "stdout": String::from_utf8_lossy(&outcome.stdout),
        "stderr": String::from_utf8_lossy(&outcome.stderr),
        "stdout_truncated": outcome.stdout_truncated,
        "stderr_truncated": outcome.stderr_truncated,
    });
    if let Some(label) = &record.label {
        data["label"] = json!(label);
    }
    if let Some(path_grants) = &path_grants {
        grants::warn_unenforced("session.exec", &outcome.sandbox);
        data["path_grants"] = grants::to_json(path_grants, &outcome.sandbox);
    }
    if exit != 0 {
        if json_mode {
            crate::output::print_data("session.exec", false, data);
        }
        std::process::exit(exit);
    }
    Ok(Output::new(data, String::new()))
}

fn select_exec_repo<'a>(
    host: &Host<'_>,
    record: &'a SessionRecord,
    repo_arg: Option<&str>,
    cwd: &Path,
) -> Result<&'a xqua_session::RepoRecord> {
    if let Some(name) = repo_arg {
        return record
            .repos
            .iter()
            .find(|repo| {
                repo.repo_id == name
                    || Path::new(&repo.worktree)
                        .file_name()
                        .and_then(|part| part.to_str())
                        == Some(name)
            })
            .ok_or_else(|| {
                Error::usage(
                    "session.repo_unknown",
                    format!("session {} has no repository {name}", record.id),
                )
            });
    }
    if record.repos.len() == 1 {
        return Ok(&record.repos[0]);
    }
    let canon_cwd = crate::build::canon_simplified(host, cwd);
    if let Some(found) = record.repos.iter().find(|repo| {
        let wt = crate::build::canon_simplified(host, Path::new(&repo.worktree));
        canon_cwd.starts_with(&wt)
    }) {
        return Ok(found);
    }
    Err(Error::usage(
        "session.repo_required",
        format!(
            "session {} has multiple repositories; pass --repo <name>",
            record.id
        ),
    ))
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
            if let Some(label) = &row.label {
                line.push_str(&format!(" label={label}"));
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
    let queue = session_queue_view(sessions, &status.record, &id)?;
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
        "queue": queue.as_ref().map(queue_view_json),
    });
    let human = format!(
        "{} {} pending={} cleanup_pending={} leases={} queue={}",
        status.record.id,
        status.record.state.as_str(),
        pending.unwrap_or("none"),
        status.cleanup_pending,
        leases.len(),
        queue
            .as_ref()
            .map_or("none", |view| phase_name(&view.entry.phase))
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
    if let Some(label) = &record.label {
        human.push_str(&format!(" label={label}"));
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
        "law_globs": record.law_globs,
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
    if let Some(label) = &record.label
        && let Some(map) = value.as_object_mut()
    {
        map.insert("label".to_string(), json!(label));
    }
    value
}

fn summary_json(summary: &SessionSummary) -> Value {
    let mut value = json!({
        "id": summary.id,
        "slug": summary.slug,
        "kind": summary.kind.as_str(),
        "state": summary.state,
        "pending": summary.pending,
        "workspace": summary.workspace,
        "namespace": summary.namespace.as_str(),
        "repos": summary.repos,
    });
    if let Some(label) = &summary.label
        && let Some(map) = value.as_object_mut()
    {
        map.insert("label".to_string(), json!(label));
    }
    value
}
