//! Shared event bookkeeping plus the `xqua events` replay command.

use clap::Args;
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, event_after_change};

/// `xqua events` arguments.
#[derive(Args, Debug)]
pub struct EventsArgs {
    /// Read from a `v1:<seq>` cursor; the next read starts at `seq + 1`.
    #[arg(long)]
    pub since: Option<String>,
    /// Keep polling for new events.
    #[arg(long)]
    pub follow: bool,
    /// Only events of this kind.
    #[arg(long)]
    pub kind: Option<String>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
}

/// Run `xqua events`.
pub fn run(home: &Home, host: &Host<'_>, args: &EventsArgs) -> Result<Output> {
    let log = EventLog::new(home, host);
    let mut cursor = args.since.clone();
    if args.follow {
        println!(
            "following events from {}",
            cursor.as_deref().unwrap_or("v1:0")
        );
        loop {
            let batch = log.read_from(cursor.as_deref())?;
            for event in &batch {
                if let Some(kind) = &args.kind
                    && &event.kind != kind
                {
                    cursor = Some(format!("v1:{}", event.seq));
                    continue;
                }
                println!("{}", serde_json::to_string(event).unwrap_or_default());
                cursor = Some(format!("v1:{}", event.seq));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    let events = log.read_from(cursor.as_deref())?;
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
