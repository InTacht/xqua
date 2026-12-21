//! `xqua evidence ls|show|verify|approve`.
//!
//! An approval is a second sealed record by a different review session over
//! the exact gate evidence id. A session can never approve its own gate.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::{
    Actor, Approval, CommandSpec, EventLog, Evidence, EvidenceBody, EvidenceLog, Gate, KeyStore,
};
use xqua_session::{SessionId, SessionKind, SessionState, Sessions};

use crate::output::Output;

/// `xqua evidence` arguments.
#[derive(Args, Debug)]
pub struct EvidenceArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: EvidenceCmd,
}

/// `xqua evidence` subcommands.
#[derive(Subcommand, Debug)]
pub enum EvidenceCmd {
    /// List chain-present evidence records.
    Ls {
        /// Only records for this session.
        #[arg(long)]
        session: Option<String>,
        /// Only records of this kind.
        #[arg(long)]
        kind: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show one record.
    Show {
        /// Evidence id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Verify the chain, optionally from one record.
    Verify {
        /// Start at this record id.
        #[arg(long)]
        from: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Approve one gate evidence record from a different review session.
    Approve {
        /// Gate evidence id.
        gate_id: String,
        /// Review session id.
        #[arg(long)]
        session: String,
        /// Optional 16 lowercase hex local signing key id.
        #[arg(long = "sign-key", value_name = "KEY_ID")]
        sign_key: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl EvidenceArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            EvidenceCmd::Ls { .. } => "evidence.ls",
            EvidenceCmd::Show { .. } => "evidence.show",
            EvidenceCmd::Verify { .. } => "evidence.verify",
            EvidenceCmd::Approve { .. } => "evidence.approve",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            EvidenceCmd::Ls { json, .. }
            | EvidenceCmd::Show { json, .. }
            | EvidenceCmd::Verify { json, .. }
            | EvidenceCmd::Approve { json, .. } => *json,
        }
    }
}

/// Run `xqua evidence`.
pub fn run(home: &Home, host: &Host<'_>, args: &EvidenceArgs) -> Result<Output> {
    let log = EvidenceLog::new(home, host);
    match &args.cmd {
        EvidenceCmd::Ls { session, kind, .. } => list(&log, session.as_deref(), kind.as_deref()),
        EvidenceCmd::Show { id, .. } => show(&log, id),
        EvidenceCmd::Verify { from, .. } => verify(&log, from.as_deref()),
        EvidenceCmd::Approve {
            gate_id,
            session,
            sign_key,
            ..
        } => approve(home, host, &log, gate_id, session, sign_key.as_deref()),
    }
}

fn gate_name_of(record: &Evidence) -> Option<&str> {
    if record.body.kind != "gate" {
        return None;
    }
    record
        .body
        .body
        .get("gate_name")
        .and_then(serde_json::Value::as_str)
}

fn list(log: &EvidenceLog<'_>, session: Option<&str>, kind: Option<&str>) -> Result<Output> {
    let records = log.records()?;
    let rows: Vec<&Evidence> = records
        .iter()
        .filter(|record| {
            session.is_none_or(|id| record.body.actor.session == id)
                && kind.is_none_or(|kind| record.body.kind == kind)
        })
        .collect();
    let data = json!({
        "records": rows.iter().map(|record| {
            let mut row = serde_json::Map::new();
            row.insert("id".to_string(), json!(record.id));
            row.insert("seq".to_string(), json!(record.seq));
            row.insert("kind".to_string(), json!(record.body.kind));
            row.insert("session".to_string(), json!(record.body.actor.session));
            row.insert("exit".to_string(), json!(record.body.exit));
            if let Some(gate_name) = gate_name_of(record) {
                row.insert("gate_name".to_string(), json!(gate_name));
            }
            serde_json::Value::Object(row)
        }).collect::<Vec<_>>(),
    });
    let human = rows
        .iter()
        .map(|record| match gate_name_of(record) {
            Some(gate_name) => format!(
                "{} {} {} gate={} exit={}",
                record.id, record.seq, record.body.kind, gate_name, record.body.exit
            ),
            None => format!(
                "{} {} {} exit={}",
                record.id, record.seq, record.body.kind, record.body.exit
            ),
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

fn show(log: &EvidenceLog<'_>, id: &str) -> Result<Output> {
    let records = log.records()?;
    let record = records
        .iter()
        .find(|record| record.id == id)
        .ok_or_else(|| {
            Error::operational(
                "evidence.not_found",
                format!("{id} is not chain-present evidence"),
            )
        })?;
    let value = serde_json::to_value(record)
        .map_err(|e| Error::operational("evidence.encode", e.to_string()))?;
    Ok(Output::new(
        value.clone(),
        serde_json::to_string_pretty(&value).unwrap_or_default(),
    ))
}

fn verify(log: &EvidenceLog<'_>, from: Option<&str>) -> Result<Output> {
    let report = log.verify()?;
    if let Some(from) = from {
        let records = log.records()?;
        if !records.iter().any(|record| record.id == from) {
            return Err(Error::operational(
                "evidence.not_found",
                format!("{from} is not chain-present evidence"),
            ));
        }
    }
    let data = json!({
        "checked": report.checked,
        "orphans": report.orphans,
        "journal_segments": report.journal_segments,
        "journal_gaps": report.journal_gaps,
        "signatures_verified": report.signatures_verified,
        "proof_checked": report.proof_checked,
        "replayed_verified_records": report.replayed_verified_records,
        "replayed_confined_records": report.replayed_confined_records,
        "unverified_records": report.unverified_records,
        "ok": report.orphans.is_empty(),
    });
    let human = format!(
        "checked={} orphans={} journal_segments={} journal_gaps={} signatures_verified={} proof_checked={} replayed_verified_records={} replayed_confined_records={} unverified_records={}",
        report.checked,
        report.orphans.len(),
        report.journal_segments,
        report.journal_gaps,
        report.signatures_verified,
        report.proof_checked,
        report.replayed_verified_records,
        report.replayed_confined_records,
        report.unverified_records,
    );
    Ok(Output::new(data, human))
}

fn approve(
    home: &Home,
    host: &Host<'_>,
    log: &EvidenceLog<'_>,
    gate_id: &str,
    reviewer: &str,
    sign_key: Option<&str>,
) -> Result<Output> {
    let reviewer = SessionId::parse(reviewer.to_string())?;
    let records = log.records()?;
    let gate = records
        .iter()
        .find(|record| record.id == gate_id)
        .ok_or_else(|| {
            Error::operational(
                "evidence.not_found",
                format!("{gate_id} is not chain-present evidence"),
            )
        })?;
    if gate.body.kind != "gate" || gate.body.exit != 0 {
        return Err(Error::usage(
            "evidence.not_a_gate",
            format!("{gate_id} is not a passing gate record"),
        ));
    }

    let gate_view = Gate {
        id: gate.id.clone(),
        actor: gate.body.actor.clone(),
        subject: gate.body.subject.clone(),
    };
    // Separation of duty first, so the author's own session is refused as a
    // self approval even before its kind is considered.
    Approval::new(&gate_view, reviewer.as_str())
        .map_err(|error| Error::invariant("evidence.self_approval", error.to_string()))?;

    let sessions = Sessions::new(home, host);
    // `status` fails when the reviewer session does not exist.
    let status = sessions.status(reviewer.as_str())?;
    if status.record.kind != SessionKind::Review {
        return Err(Error::usage(
            "evidence.review_required",
            format!("session {} is not a review session", reviewer),
        ));
    }
    if !matches!(
        status.record.state,
        SessionState::Created | SessionState::Active
    ) {
        return Err(Error::usage(
            "evidence.review_state",
            format!(
                "session {} is {} and cannot review",
                reviewer,
                status.record.state.as_str()
            ),
        ));
    }
    // The review session must be scoped to the gate author's workspace and
    // must have reviewed the exact repository commits the gate subject names.
    let author = sessions.load(&gate.body.actor.session)?;
    if status.record.workspace.is_empty() || status.record.workspace != author.workspace {
        return Err(Error::usage(
            "evidence.workspace_mismatch",
            format!(
                "review session {} is not scoped to the gate's workspace",
                reviewer
            ),
        ));
    }
    if gate.body.subject.repos.is_empty() {
        return Err(Error::usage(
            "evidence.review_subject",
            "the gate has no repository subject to approve",
        ));
    }
    for repo in &gate.body.subject.repos {
        let reviewed = status
            .record
            .reviewed
            .iter()
            .any(|entry| entry.repo_id == repo.repo_id && entry.commit == repo.commit);
        if !reviewed {
            return Err(Error::usage(
                "evidence.review_subject",
                format!(
                    "review session {} did not review repository {} at commit {}",
                    reviewer, repo.repo_id, repo.commit
                ),
            ));
        }
    }

    // Sign with KeyStore before acquiring event/evidence locks (ranks 80/90).
    let signature = match sign_key {
        Some(key_id) => Some(KeyStore::new(home, host).sign_approval(
            key_id,
            gate_id,
            reviewer.as_str(),
            &gate.body.subject,
        )?),
        None => None,
    };

    let actor = Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: reviewer.as_str().to_string(),
        role: "review".to_string(),
        tool: "xqua".to_string(),
    };
    let events = EventLog::new(home, host);
    events
        .append(
            "evidence.approve.requested",
            actor.clone(),
            gate.body.subject.clone(),
            json!({"gate": gate_id}),
        )
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!(
                    "approval aborted, requested event failed: {}",
                    error.message
                ),
            )
        })?;

    let mut argv = vec![
        "evidence".to_string(),
        "approve".to_string(),
        gate_id.to_string(),
    ];
    let body_payload = match &signature {
        Some(sig) => {
            argv.push("--sign-key".to_string());
            argv.push(sig.key_id.clone());
            json!({"gate": gate_id, "signature": sig})
        }
        None => json!({"gate": gate_id}),
    };
    let now = host.clock.wall_ms();
    let body = EvidenceBody {
        v: 1,
        kind: "approval".to_string(),
        actor: actor.clone(),
        subject: gate.body.subject.clone(),
        command: CommandSpec {
            tool: "xqua".to_string(),
            argv,
            cwd: String::new(),
        },
        inputs: json!({"gate": gate_id}),
        outputs: json!([]),
        exit: 0,
        started_at: now,
        ended_at: now,
        body: body_payload,
        proof: None,
    };
    let approval = log.append(body)?;
    let (completed_data, data, human) = match &signature {
        Some(sig) => (
            json!({"gate": gate_id, "approval": approval.id, "key_id": sig.key_id}),
            json!({"gate": gate_id, "approval": approval.id, "key_id": sig.key_id}),
            format!(
                "approved {gate_id} by {} key={}",
                reviewer.as_str(),
                sig.key_id
            ),
        ),
        None => (
            json!({"gate": gate_id, "approval": approval.id}),
            json!({"gate": gate_id, "approval": approval.id}),
            format!("approved {gate_id} by {}", reviewer.as_str()),
        ),
    };
    events
        .append(
            "evidence.approve.completed",
            actor,
            gate.body.subject.clone(),
            completed_data,
        )
        .map_err(crate::output::event_after_change)?;

    Ok(Output::new(data, human))
}
