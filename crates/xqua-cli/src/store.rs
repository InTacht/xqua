//! `xqua store add|get|ls|verify|release|gc`.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_cas::{BlobKey, Cas, RootId};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, event_after_change};

/// `xqua store` arguments.
#[derive(Args, Debug)]
pub struct StoreArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: StoreCmd,
}

/// `xqua store` subcommands.
#[derive(Subcommand, Debug)]
pub enum StoreCmd {
    /// Store a file (or `-` for stdin) as a blob.
    Add {
        /// File path, or `-` for stdin.
        path: String,
        /// Do not register a retained root.
        #[arg(long)]
        no_retain: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Write a blob back out.
    Get {
        /// Blob hash.
        hash: String,
        /// Output file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List stored blobs.
    Ls {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Rehash stored objects.
    Verify {
        /// Include trees and packs.
        #[arg(long)]
        all: bool,
        /// Quarantine corrupt journal suffixes and rebuild missing bases/views.
        #[arg(long)]
        repair_journal: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Remove a retained root so its key may be collected.
    Release {
        /// Blob hash.
        key: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Sweep unreachable objects.
    Gc {
        /// List candidates without moving anything.
        #[arg(long)]
        dry_run: bool,
        /// Report the configured disk budget.
        #[arg(long)]
        budget: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl StoreArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            StoreCmd::Add { .. } => "store.add",
            StoreCmd::Get { .. } => "store.get",
            StoreCmd::Ls { .. } => "store.ls",
            StoreCmd::Verify { .. } => "store.verify",
            StoreCmd::Release { .. } => "store.release",
            StoreCmd::Gc { .. } => "store.gc",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            StoreCmd::Add { json, .. }
            | StoreCmd::Get { json, .. }
            | StoreCmd::Ls { json }
            | StoreCmd::Verify { json, .. }
            | StoreCmd::Release { json, .. }
            | StoreCmd::Gc { json, .. } => *json,
        }
    }
}

fn actor() -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: "cli".to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

fn subject() -> Subject {
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

fn begin(events: &EventLog<'_>, op: &str) -> Result<()> {
    events
        .append(&format!("{op}.requested"), actor(), subject(), json!({}))
        .map(|_| ())
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })
}

fn complete(events: &EventLog<'_>, op: &str) -> Result<()> {
    events
        .append(&format!("{op}.completed"), actor(), subject(), json!({}))
        .map(|_| ())
        .map_err(event_after_change)
}

fn fail_note(events: &EventLog<'_>, op: &str) {
    let _ = events.append(&format!("{op}.failed"), actor(), subject(), json!({}));
}

/// Run `xqua store`.
pub fn run(home: &Home, host: &Host<'_>, args: &StoreArgs) -> Result<Output> {
    let cas = Cas::new(home, host);
    let events = EventLog::new(home, host);
    match &args.cmd {
        StoreCmd::Add {
            path, no_retain, ..
        } => add(home, host, &cas, &events, path, *no_retain),
        StoreCmd::Get { hash, out, .. } => get(host, &cas, hash, out.as_deref()),
        StoreCmd::Ls { .. } => list(&cas),
        StoreCmd::Verify {
            all,
            repair_journal,
            ..
        } => verify(home, host, &cas, *all, *repair_journal),
        StoreCmd::Release { key, .. } => release(&cas, &events, key),
        StoreCmd::Gc {
            dry_run, budget, ..
        } => gc(home, host, &cas, &events, *dry_run, *budget),
    }
}

fn add(
    _home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
    events: &EventLog<'_>,
    path: &str,
    no_retain: bool,
) -> Result<Output> {
    let bytes = if path == "-" {
        let mut buffer = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buffer)
            .map_err(|e| Error::operational("store.stdin", e.to_string()))?;
        buffer
    } else {
        host.fs
            .read(Path::new(path))
            .map_err(|e| Error::from_io("store.read", e))?
    };
    begin(events, "store.add")?;
    let retained = !no_retain;
    let result = cas.put_blob(&bytes).and_then(|key| {
        if retained {
            cas.retain(&RootId::retained(key.as_str()), &[key.to_string()])?;
        }
        Ok(key)
    });
    let key = match result {
        Ok(key) => key,
        Err(error) => {
            fail_note(events, "store.add");
            return Err(error);
        }
    };
    complete(events, "store.add")?;
    let hash = key.as_str().to_string();
    let human = if retained {
        format!("{hash} (retained)")
    } else {
        hash.clone()
    };
    Ok(Output::new(
        json!({"hash": hash, "retained": retained, "bytes": bytes.len()}),
        human,
    ))
}

fn get(host: &Host<'_>, cas: &Cas<'_>, hash: &str, out: Option<&Path>) -> Result<Output> {
    let key = BlobKey::parse(hash)?;
    let bytes = cas.get_blob(&key)?;
    match out {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                host.fs
                    .create_dir_all(parent)
                    .map_err(|e| Error::from_io("store.out_dir", e))?;
            }
            let mut writer = host
                .fs
                .create_writer(path, FileMode::Private)
                .map_err(|e| Error::from_io("store.out", e))?;
            writer
                .write_all(&bytes)
                .map_err(|e| Error::from_io("store.out", e))?;
            let path = path.display().to_string();
            Ok(Output::new(
                json!({"hash": hash, "bytes": bytes.len(), "out": path}),
                path,
            ))
        }
        None => Ok(Output::new(
            json!({"hash": hash, "bytes": bytes.len()}),
            format!("{hash} {} bytes", bytes.len()),
        )),
    }
}

fn list(cas: &Cas<'_>) -> Result<Output> {
    let blobs = cas.list_blobs()?;
    let data = json!({
        "blobs": blobs
            .iter()
            .map(|(hash, bytes)| json!({"hash": hash, "bytes": bytes}))
            .collect::<Vec<_>>(),
    });
    let human = blobs
        .iter()
        .map(|(hash, bytes)| format!("{hash} {bytes}"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

fn verify(
    home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
    all: bool,
    repair_journal: bool,
) -> Result<Output> {
    let repaired = if repair_journal {
        xqua_record::repair_journal(home, host, actor(), subject())?
    } else {
        Vec::new()
    };
    let report = cas.verify(all)?;
    let journal_corrupt = report
        .journal_corrupt
        .map(|(seg, at)| json!({"seg": seg, "at": at}));
    let data = json!({
        "checked": report.checked,
        "corrupt": report.corrupt,
        "journal_corrupt": journal_corrupt,
        "repaired": repaired
            .iter()
            .map(|r| json!({
                "seg": r.seg,
                "at": r.at,
                "bytes": r.bytes,
                "frames_seen": r.frames_seen,
                "quarantine": r.quarantine,
            }))
            .collect::<Vec<_>>(),
        "ok": report.ok(),
    });
    let mut human = format!(
        "checked={} corrupt={}",
        report.checked,
        report.corrupt.len()
    );
    if !repaired.is_empty() {
        human.push_str(&format!(" repaired={}", repaired.len()));
    }
    if let Some((seg, at)) = report.journal_corrupt {
        return Err(Error::invariant(
            "journal.corrupt",
            format!(
                "journal segment s{seg:06} is corrupt at byte {at}; run `xqua store verify --repair-journal`"
            ),
        ));
    }
    if !report.ok() {
        return Err(Error::invariant(
            "cas.corrupt",
            format!("{} objects failed verification", report.corrupt.len()),
        ));
    }
    Ok(Output::new(data, human))
}

fn release(cas: &Cas<'_>, events: &EventLog<'_>, key: &str) -> Result<Output> {
    BlobKey::parse(key)?;
    begin(events, "store.release")?;
    let root = RootId::retained(key);
    if let Err(error) = cas.release(&root) {
        fail_note(events, "store.release");
        return Err(error);
    }
    complete(events, "store.release")?;
    Ok(Output::new(
        json!({"hash": key, "released": true}),
        format!("released {key}"),
    ))
}

fn gc(
    home: &Home,
    host: &Host<'_>,
    cas: &Cas<'_>,
    events: &EventLog<'_>,
    dry_run: bool,
    budget: bool,
) -> Result<Output> {
    let mut begin_done = false;
    if !dry_run {
        begin(events, "store.gc")?;
        begin_done = true;
    }
    let report = match cas.gc(dry_run) {
        Ok(report) => report,
        Err(error) => {
            if begin_done {
                fail_note(events, "store.gc");
            }
            return Err(error);
        }
    };
    if begin_done {
        complete(events, "store.gc")?;
    }
    let config = home.config(host)?;
    let mut data = json!({
        "dry_run": report.dry_run,
        "candidates": report.candidates,
        "removed": report.removed,
        "bytes": report.bytes,
    });
    if budget {
        data["budget_bytes"] = json!(config.gc_budget_bytes);
        data["budget_source"] = json!(config.gc_budget_source.as_str());
        data["within_budget"] = json!(report.bytes <= config.gc_budget_bytes);
    }
    let human = format!(
        "candidates={} removed={} bytes={}",
        report.candidates.len(),
        report.removed.len(),
        report.bytes
    );
    Ok(Output::new(data, human))
}
