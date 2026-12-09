//! `xqua toolchain resolve|show`: adopt an installed toolchain, pin it in
//! `xqua.lock`, and report it. Nothing is downloaded or installed.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_eco_rust::{
    toolchain::{self, RealProbe, ResolvedToolchain},
    xqua_lock::XquaLock,
};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with};
use xqua_record::{Actor, EventLog, Subject};

use crate::output::{Output, event_after_change};

/// `xqua toolchain` arguments.
#[derive(Args, Debug)]
pub struct ToolchainArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: ToolchainCmd,
}

/// `xqua toolchain` subcommands.
#[derive(Subcommand, Debug)]
pub enum ToolchainCmd {
    /// Adopt the toolchain and write `xqua.lock`.
    Resolve {
        /// Explicit channel, overriding the toolchain file.
        #[arg(long, value_name = "C")]
        channel: Option<String>,
        /// Refuse unless the installed toolchain matches the pin.
        #[arg(long)]
        locked: bool,
        /// Directory or Cargo.toml to discover the workspace from.
        #[arg(long, value_name = "P")]
        manifest_path: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Print the resolved identity, `rustc -vV`, and installed targets.
    Show {
        /// Directory or Cargo.toml to discover the workspace from.
        #[arg(long, value_name = "P")]
        manifest_path: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl ToolchainArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            ToolchainCmd::Resolve { .. } => "toolchain.resolve",
            ToolchainCmd::Show { .. } => "toolchain.show",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            ToolchainCmd::Resolve { json, .. } | ToolchainCmd::Show { json, .. } => *json,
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

/// Run `xqua toolchain`.
pub fn run(home: &Home, host: &Host<'_>, args: &ToolchainArgs) -> Result<Output> {
    match &args.cmd {
        ToolchainCmd::Resolve {
            channel,
            locked,
            manifest_path,
            ..
        } => resolve(
            home,
            host,
            channel.as_deref(),
            *locked,
            manifest_path.as_deref(),
        ),
        ToolchainCmd::Show { manifest_path, .. } => {
            let (root, _) = xqua_eco_rust::manifest::discover_root(host, manifest_path.as_deref())?;
            let probe = RealProbe;
            let lock = XquaLock::load(host, &root.join("xqua.lock"))?;
            let recorded = toolchain::recorded_channel(
                host,
                &root,
                lock.as_ref(),
                xqua_eco_rust::HOST_TRIPLE,
            )?;
            let resolved = toolchain::resolve(
                host,
                &probe,
                &root,
                recorded.as_deref(),
                xqua_eco_rust::HOST_TRIPLE,
            )?;
            Ok(show_output(&resolved))
        }
    }
}

fn resolve(
    home: &Home,
    host: &Host<'_>,
    channel: Option<&str>,
    locked: bool,
    manifest_path: Option<&std::path::Path>,
) -> Result<Output> {
    let (root, _) = xqua_eco_rust::manifest::discover_root(host, manifest_path)?;
    let probe = RealProbe;
    // `xqua.lock` lives at the workspace root; only the rank-22 lock file and
    // the adoption records live in the home.
    let lock_path = root.join("xqua.lock");
    let events = EventLog::new(home, host);
    // A plain `xqua toolchain resolve` re-adopts the channel an earlier
    // `--channel` recorded when no toolchain file selects one.
    let recorded = match channel {
        Some(_) => None,
        None => toolchain::recorded_channel(
            host,
            &root,
            XquaLock::load(host, &lock_path)?.as_ref(),
            xqua_eco_rust::HOST_TRIPLE,
        )?,
    };
    let channel = channel.or(recorded.as_deref());
    let mut requested_sent = false;
    for attempt in 0..2 {
        let resolved =
            toolchain::resolve(host, &probe, &root, channel, xqua_eco_rust::HOST_TRIPLE)?;
        if locked {
            let lock = XquaLock::load(host, &lock_path)?;
            toolchain::check_locked(&resolved, lock.as_ref())?;
            return Ok(identity_output(&resolved, false));
        }
        let pin = resolved.pin();
        let deadline = home.lock_deadline_ns();
        let _lock = lock_with(
            host.fs,
            &home.path("state/xqua-lock.lock"),
            LockMode::Exclusive,
            deadline,
            host.clock,
        )?;
        // The authoritative read happens under rank 22 so two adopters never
        // drop each other's pins.
        let existing = XquaLock::load(host, &lock_path)?;
        let will_change = existing
            .as_ref()
            .and_then(|lock| lock.pin_for(&pin.host))
            .is_none_or(|current| current != &pin);
        if will_change && !requested_sent {
            events
                .append(
                    "toolchain.requested",
                    actor(),
                    subject(),
                    json!({"host": pin.host}),
                )
                .map_err(|e| {
                    Error::operational(
                        "event.append_failed",
                        format!("change aborted, requested event failed: {}", e.message),
                    )
                })?;
            requested_sent = true;
        }
        write_adoption_record(home, host, &resolved)?;
        let mut lock = existing.unwrap_or_else(XquaLock::empty);
        lock.upsert(pin.clone());
        let changed = lock.write_atomic(host, &home.cas_tmp(), &lock_path)?;
        drop(_lock);
        if changed {
            events
                .append(
                    "toolchain.completed",
                    actor(),
                    subject(),
                    json!({"host": pin.host, "release": pin.release}),
                )
                .map_err(event_after_change)?;
        }
        let after = toolchain::resolve(host, &probe, &root, channel, xqua_eco_rust::HOST_TRIPLE)?;
        if after.identity.release != resolved.identity.release
            || after.identity.commit_hash != resolved.identity.commit_hash
            || after.identity.cargo_version != resolved.identity.cargo_version
        {
            if attempt == 0 {
                continue;
            }
            return Err(Error::operational(
                "toolchain.path_changed",
                "the toolchain changed while it was being adopted",
            ));
        }
        return Ok(identity_output(&resolved, changed));
    }
    Err(Error::operational(
        "toolchain.path_changed",
        "the toolchain kept changing during adoption",
    ))
}

fn write_adoption_record(home: &Home, host: &Host<'_>, resolved: &ResolvedToolchain) -> Result<()> {
    let dir = home.path("toolchains/rust");
    host.fs
        .create_dir_all(&dir)
        .map_err(|e| Error::from_io("toolchain.record_dir", e))?;
    let path = dir.join(format!("{}.toml", resolved.identity.id));
    let body = toolchain::adoption_record(resolved);
    if host.fs.read(&path).ok().as_deref() == Some(body.as_bytes()) {
        return Ok(());
    }
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &path,
        body.as_bytes(),
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("toolchain.record_write", e))
}

fn identity_output(resolved: &ResolvedToolchain, changed: bool) -> Output {
    let data = json!({
        "id": resolved.identity.id,
        "host": resolved.identity.host,
        "channel": resolved.channel,
        "release": resolved.identity.release,
        "commit_hash": resolved.identity.commit_hash,
        "cargo_version": resolved.identity.cargo_version,
        "cargo_version_hash": resolved.identity.cargo_version_hash,
        "source": match resolved.source {
            toolchain::ToolchainSource::Rustup => "rustup",
            toolchain::ToolchainSource::Path => "path",
        },
        "changed": changed,
    });
    let human = format!(
        "{} {} ({}) cargo: {}",
        resolved.identity.release,
        resolved.identity.host,
        resolved.identity.commit_hash,
        resolved.identity.cargo_version.as_deref().unwrap_or("none")
    );
    Output::new(data, human)
}

fn show_output(resolved: &ResolvedToolchain) -> Output {
    let targets: Vec<&String> = resolved.targets.iter().collect();
    let data = json!({
        "id": resolved.identity.id,
        "host": resolved.identity.host,
        "channel": resolved.channel,
        "release": resolved.identity.release,
        "commit_hash": resolved.identity.commit_hash,
        "cargo_version": resolved.identity.cargo_version,
        "source": match resolved.source {
            toolchain::ToolchainSource::Rustup => "rustup",
            toolchain::ToolchainSource::Path => "path",
        },
        "rustc": resolved.rustc.display().to_string(),
        "cargo": resolved.cargo.as_ref().map(|path| path.display().to_string()),
        "targets": targets,
        "rustc_vv": resolved.version.full,
    });
    let human = format!(
        "{}\nrustc {}\ncargo {}\ntargets {}",
        resolved.identity.id,
        resolved.version.full,
        resolved.cargo_version.as_deref().unwrap_or("none"),
        targets
            .iter()
            .map(|target| target.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Output::new(data, human)
}
