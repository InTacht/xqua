//! Shared event bookkeeping plus the `xqua events` replay command.

use std::io::Write as _;

use clap::Args;
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, event_after_change};

/// `xqua events` arguments.
#[derive(Args, Debug)]
pub struct EventsArgs {
    /// Read from a `v1:<seq>` cursor (next read starts at `seq + 1`) or `end` / `now`.
    #[arg(long)]
    pub since: Option<String>,
    /// Keep polling for new events.
    #[arg(long)]
    pub follow: bool,
    /// Only events of this kind.
    #[arg(long)]
    pub kind: Option<String>,
    /// Print JSON output (NDJSON stream when combined with `--follow`).
    #[arg(long)]
    pub json: bool,
}

fn write_line_or_eof(line: &str) -> Result<bool> {
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{line}").and_then(|()| out.flush()) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(Error::from_io("events.write", err)),
    }
}

/// Run `xqua events`.
pub fn run(home: &Home, host: &Host<'_>, args: &EventsArgs) -> Result<Output> {
    let log = EventLog::new(home, host);
    let mut journal_cursor = None;
    let mut cursor = match args.since.as_deref() {
        None => None,
        Some("end" | "now") => {
            let (jc, latest) = log.end_cursor()?;
            journal_cursor = jc;
            Some(format!("v1:{latest}"))
        }
        Some(raw) => {
            let start = xqua_record::next_after_cursor(Some(raw))?;
            let seq = start.saturating_sub(1);
            let (jc, latest) = log.end_cursor()?;
            if seq > latest {
                return Err(Error::usage(
                    "events.cursor_ahead",
                    format!("cursor {raw} is ahead of latest event v1:{latest}"),
                ));
            }
            if seq == latest {
                journal_cursor = jc;
            }
            Some(raw.to_string())
        }
    };
    if args.follow {
        if !args.json
            && write_line_or_eof(&format!(
                "following events from {}",
                cursor.as_deref().unwrap_or("v1:0")
            ))?
        {
            return Ok(Output::new(json!({"events": []}), String::new()));
        }
        loop {
            let batch = log.read_next(cursor.as_deref(), &mut journal_cursor)?;
            for event in &batch {
                cursor = Some(format!("v1:{}", event.seq));
                if let Some(kind) = &args.kind
                    && &event.kind != kind
                {
                    continue;
                }
                let line = serde_json::to_string(event).unwrap_or_default();
                if write_line_or_eof(&line)? {
                    return Ok(Output::new(json!({"events": []}), String::new()));
                }
            }
            if xqua_os::stdout_closed() {
                return Ok(Output::new(json!({"events": []}), String::new()));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            if xqua_os::stdout_closed() {
                return Ok(Output::new(json!({"events": []}), String::new()));
            }
        }
    }
    let events = log.read_next(cursor.as_deref(), &mut journal_cursor)?;
    let filtered: Vec<Value> = events
        .iter()
        .filter(|event| args.kind.as_ref().is_none_or(|kind| &event.kind == kind))
        .filter_map(|event| serde_json::to_value(event).ok())
        .collect();
    let data = json!({"events": filtered});
    let human = filtered
        .iter()
        .map(|value| serde_json::to_string(value).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

pub(crate) fn actor() -> Actor {
    Actor {
        user: std::env::var("USER").unwrap_or_else(|_| "unknown".to_string()),
        session: "cli".to_string(),
        role: "user".to_string(),
        tool: "xqua".to_string(),
    }
}

pub(crate) fn subject() -> Subject {
    Subject {
        session: "cli".to_string(),
        repos: Vec::new(),
    }
}

pub(crate) fn begin(events: &EventLog<'_>, op: &str) -> Result<()> {
    events
        .append(&format!("{op}.requested"), actor(), subject(), json!({}))
        .map(|_| ())
        .map_err(|error| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", error.message),
            )
        })
}

pub(crate) fn complete(events: &EventLog<'_>, op: &str) -> Result<()> {
    events
        .append(&format!("{op}.completed"), actor(), subject(), json!({}))
        .map(|_| ())
        .map_err(event_after_change)
}

pub(crate) fn fail_note(events: &EventLog<'_>, op: &str) {
    let _ = events.append(&format!("{op}.failed"), actor(), subject(), json!({}));
}
