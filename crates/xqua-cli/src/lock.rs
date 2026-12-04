//! `xqua lock`: serialize `Cargo.lock` byte for byte, or check that the file
//! is already in canonical form. Never validates or fetches.

use std::path::PathBuf;

use clap::Args;
use serde_json::json;
use xqua_eco_rust::{CargoLock, manifest};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, event_after_change};

/// `xqua lock` arguments.
#[derive(Args, Debug)]
pub struct LockArgs {
    /// Only check that the file round-trips byte for byte.
    #[arg(long)]
    pub check: bool,
    /// Directory or Cargo.toml to discover the workspace from.
    #[arg(long, value_name = "P")]
    pub manifest_path: Option<PathBuf>,
    /// Print the JSON envelope.
    #[arg(long)]
    pub json: bool,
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

/// Run `xqua lock`.
pub fn run(home: &Home, host: &Host<'_>, args: &LockArgs) -> Result<Output> {
    let (root_dir, _manifest) = manifest::discover_root(host, args.manifest_path.as_deref())?;
    let lock_path = root_dir.join("Cargo.lock");
    let lock = CargoLock::load(host, &lock_path)?;
    let rendered = lock.serialize()?;
    let current = host
        .fs
        .read(&lock_path)
        .map_err(|e| Error::from_io("lock.read", e))?;
    let identical = current == rendered.as_bytes();
    if args.check {
        if !identical {
            return Err(Error::operational(
                "lock.stale",
                format!(
                    "{} is not in cargo's canonical form; run `xqua lock`",
                    lock_path.display()
                ),
            ));
        }
        let data = json!({
            "path": lock_path.display().to_string(),
            "version": lock.version.number(),
            "packages": lock.packages.len(),
            "identical": true,
        });
        return Ok(Output::new(
            data,
            format!(
                "{} version {} packages={} identical",
                lock_path.display(),
                lock.version.number(),
                lock.packages.len()
            ),
        ));
    }
    let events = EventLog::new(home, host);
    if identical {
        let data = json!({
            "path": lock_path.display().to_string(),
            "version": lock.version.number(),
            "packages": lock.packages.len(),
            "changed": false,
        });
        return Ok(Output::new(
            data,
            format!("{} unchanged", lock_path.display()),
        ));
    }
    events
        .append(
            "lock.requested",
            actor(),
            subject(),
            json!({"path": lock_path.display().to_string()}),
        )
        .map_err(|e| {
            Error::operational(
                "event.append_failed",
                format!("change aborted, requested event failed: {}", e.message),
            )
        })?;
    let changed = lock.write(host, &home.cas_tmp(), &lock_path)?;
    if changed {
        events
            .append(
                "lock.completed",
                actor(),
                subject(),
                json!({"path": lock_path.display().to_string()}),
            )
            .map_err(event_after_change)?;
    }
    let data = json!({
        "path": lock_path.display().to_string(),
        "version": lock.version.number(),
        "packages": lock.packages.len(),
        "changed": changed,
    });
    Ok(Output::new(
        data,
        format!("{} rewritten", lock_path.display()),
    ))
}
