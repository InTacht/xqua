//! `xqua key keygen|ls|show`: manage local Ed25519 approval signing keys.
//!
//! Private seed bytes live exclusively in `<home>/keys/<key_id>.key` with
//! mode `0600` and are never printed, logged, or serialized.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::Home;
use xqua_os::{Host, Result};
use xqua_record::{EventLog, KeyStore};

use crate::{events, output::Output};

/// `xqua key` arguments.
#[derive(Args, Debug)]
pub struct KeyArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: KeyCmd,
}

/// `xqua key` subcommands.
#[derive(Subcommand, Debug)]
pub enum KeyCmd {
    /// Generate a new Ed25519 signing key under `<home>/keys/`.
    Keygen {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List local signing keys (public metadata only).
    Ls {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show public metadata for one local signing key.
    Show {
        /// 16 lowercase hex key id.
        id: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl KeyArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            KeyCmd::Keygen { .. } => "key.keygen",
            KeyCmd::Ls { .. } => "key.ls",
            KeyCmd::Show { .. } => "key.show",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            KeyCmd::Keygen { json } | KeyCmd::Ls { json } | KeyCmd::Show { json, .. } => json,
        }
    }
}

/// Run `xqua key`.
pub fn run(home: &Home, host: &Host<'_>, args: &KeyArgs) -> Result<Output> {
    match &args.cmd {
        KeyCmd::Keygen { .. } => keygen(home, host),
        KeyCmd::Ls { .. } => list(home, host),
        KeyCmd::Show { id, .. } => show(home, host, id),
    }
}

fn keygen(home: &Home, host: &Host<'_>) -> Result<Output> {
    let events = EventLog::new(home, host);
    events::begin(&events, "key.keygen")?;
    let meta = match KeyStore::new(home, host).keygen() {
        Ok(meta) => meta,
        Err(error) => {
            events::fail_note(&events, "key.keygen");
            return Err(error);
        }
    };
    events
        .append(
            "key.keygen.completed",
            events::actor(),
            events::subject(),
            json!({"key_id": meta.id, "public": meta.public}),
        )
        .map_err(crate::output::event_after_change)?;
    let data = json!({
        "id": meta.id,
        "public": meta.public,
        "path": meta.path,
    });
    let human = format!("{} {} {}", meta.id, meta.public, meta.path.display());
    Ok(Output::new(data, human))
}

fn list(home: &Home, host: &Host<'_>) -> Result<Output> {
    let keys = KeyStore::new(home, host).list()?;
    let rows: Vec<_> = keys
        .iter()
        .map(|meta| {
            json!({
                "id": meta.id,
                "public": meta.public,
                "path": meta.path,
            })
        })
        .collect();
    let human = keys
        .iter()
        .map(|meta| format!("{} {} {}", meta.id, meta.public, meta.path.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(json!({"keys": rows}), human))
}

fn show(home: &Home, host: &Host<'_>, id: &str) -> Result<Output> {
    let meta = KeyStore::new(home, host).show(id)?;
    let data = json!({
        "id": meta.id,
        "public": meta.public,
        "path": meta.path,
    });
    let human = format!("{} {} {}", meta.id, meta.public, meta.path.display());
    Ok(Output::new(data, human))
}
