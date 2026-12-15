//! `xqua toolchain resolve|show`: adopt an installed toolchain, pin it in
//! `xqua.lock`, and report it. Nothing is downloaded or installed.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_eco_rust::{
    toolchain::{self, LeanToolchainSource, RealProbe, ResolvedLeanToolchain, ResolvedToolchain},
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
        /// Adopt the Lean 4 toolchain (`[[toolchain.lean]]`) instead of Rust.
        #[arg(long)]
        lean: bool,
        /// Explicit channel, overriding the toolchain file.
        #[arg(long, value_name = "C")]
        channel: Option<String>,
        /// Lake project directory (requires `--lean`).
        #[arg(long, value_name = "DIR")]
        lake_dir: Option<PathBuf>,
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
        /// Show the Lean 4 toolchain instead of Rust.
        #[arg(long)]
        lean: bool,
        /// Explicit Lean channel override (requires `--lean`).
        #[arg(long, value_name = "C")]
        channel: Option<String>,
        /// Lake project directory (requires `--lean`).
        #[arg(long, value_name = "DIR")]
        lake_dir: Option<PathBuf>,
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
            lean,
            channel,
            lake_dir,
            locked,
            manifest_path,
            ..
        } => {
            if *lean {
                return resolve_lean_cmd(
                    home,
                    host,
                    channel.as_deref(),
                    lake_dir.as_deref(),
                    *locked,
                    manifest_path.as_deref(),
                );
            }
            if lake_dir.is_some() {
                return Err(Error::usage(
                    "toolchain.invalid_arg",
                    "--lake-dir requires --lean",
                ));
            }
            resolve(
                home,
                host,
                channel.as_deref(),
                *locked,
                manifest_path.as_deref(),
            )
        }
        ToolchainCmd::Show {
            lean,
            channel,
            lake_dir,
            manifest_path,
            ..
        } => {
            if *lean {
                return show_lean_cmd(
                    host,
                    channel.as_deref(),
                    lake_dir.as_deref(),
                    manifest_path.as_deref(),
                );
            }
            if lake_dir.is_some() {
                return Err(Error::usage(
                    "toolchain.invalid_arg",
                    "--lake-dir requires --lean",
                ));
            }
            if channel.is_some() {
                return Err(Error::usage(
                    "toolchain.invalid_arg",
                    "--channel on `toolchain show` requires --lean",
                ));
            }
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

fn fs_is_file(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok_and(|m| !m.is_dir)
}

fn fs_exists(host: &Host<'_>, path: &Path) -> bool {
    host.fs.metadata(path).is_ok()
}

fn discover_lean_ws_root(host: &Host<'_>, manifest_path: Option<&Path>) -> Result<PathBuf> {
    if let Ok((root, _)) = xqua_eco_rust::manifest::discover_root(host, manifest_path) {
        return Ok(root);
    }
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("toolchain.cwd", e))?;
    let start = match manifest_path {
        Some(path) => {
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            };
            if fs_is_file(host, &abs) {
                abs.parent().map(Path::to_path_buf).unwrap_or(abs)
            } else {
                abs
            }
        }
        None => cwd,
    };
    let start = host.fs.canonicalize(&start).unwrap_or(start);
    for dir in start.ancestors() {
        if fs_is_file(host, &dir.join("xqua.toml")) || fs_is_file(host, &dir.join("xqua.lock")) {
            return Ok(dir.to_path_buf());
        }
    }
    for dir in start.ancestors() {
        if fs_is_file(host, &dir.join("lean-toolchain"))
            || fs_is_file(host, &dir.join("lakefile.toml"))
            || fs_is_file(host, &dir.join("lakefile.lean"))
        {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(start)
}

fn load_formal_lean_settings(
    host: &Host<'_>,
    ws_root: &Path,
) -> Result<(Option<String>, Option<String>)> {
    let xqua_toml = ws_root.join("xqua.toml");
    let bytes = match host.fs.read(&xqua_toml) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, None)),
        Err(e) => return Err(Error::from_io("workspace.read", e)),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::operational("workspace.invalid_schema", "xqua.toml is not UTF-8"))?;
    let cfg = xqua_workspace::parse_toml(text)?;
    Ok((cfg.prove.formal.lake_dir, cfg.prove.formal.lean_toolchain))
}

fn effective_lean_context(
    host: &Host<'_>,
    ws_root: &Path,
    lake_dir_arg: Option<&Path>,
    channel_arg: Option<&str>,
    lock: Option<&XquaLock>,
) -> Result<(PathBuf, Option<String>)> {
    let (cfg_lake_dir, cfg_channel) = load_formal_lean_settings(host, ws_root)?;
    let lake_root = match lake_dir_arg {
        Some(dir) if dir.is_absolute() => dir.to_path_buf(),
        Some(dir) => ws_root.join(dir),
        None => match cfg_lake_dir {
            Some(ref dir) if !dir.is_empty() && dir != "." => ws_root.join(dir),
            _ => ws_root.to_path_buf(),
        },
    };
    let channel = if let Some(ch) = channel_arg {
        Some(ch.to_string())
    } else if let Some(ch) = toolchain::read_lean_toolchain_file(host, &lake_root)? {
        Some(ch)
    } else if lake_root != ws_root {
        if let Some(ch) = toolchain::read_lean_toolchain_file(host, ws_root)? {
            Some(ch)
        } else {
            cfg_channel.or_else(|| {
                lock.and_then(|l| l.lean_pin_for(xqua_eco_rust::HOST_TRIPLE))
                    .map(|p| p.channel.clone())
            })
        }
    } else {
        cfg_channel.or_else(|| {
            lock.and_then(|l| l.lean_pin_for(xqua_eco_rust::HOST_TRIPLE))
                .map(|p| p.channel.clone())
        })
    };
    let probe_root = if fs_exists(host, &lake_root) {
        lake_root
    } else {
        ws_root.to_path_buf()
    };
    Ok((probe_root, channel))
}

fn resolve_lean_cmd(
    home: &Home,
    host: &Host<'_>,
    channel: Option<&str>,
    lake_dir: Option<&Path>,
    locked: bool,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = discover_lean_ws_root(host, manifest_path)?;
    let probe = RealProbe;
    let lock_path = root.join("xqua.lock");
    let events = EventLog::new(home, host);
    let initial_lock = XquaLock::load(host, &lock_path)?;
    let (probe_root, effective_channel) =
        effective_lean_context(host, &root, lake_dir, channel, initial_lock.as_ref())?;
    let mut requested_sent = false;
    for attempt in 0..2 {
        let resolved = toolchain::resolve_lean(
            host,
            &probe,
            &probe_root,
            effective_channel.as_deref(),
            xqua_eco_rust::HOST_TRIPLE,
        )?;
        if locked {
            let lock = XquaLock::load(host, &lock_path)?;
            toolchain::check_lean_locked(&resolved, lock.as_ref())?;
            return Ok(lean_identity_output(&resolved, false));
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
        let existing = XquaLock::load(host, &lock_path)?;
        let will_change = existing
            .as_ref()
            .and_then(|lock| lock.lean_pin_for(&pin.host))
            .is_none_or(|current| current != &pin);
        if will_change && !requested_sent {
            events
                .append(
                    "toolchain.requested",
                    actor(),
                    subject(),
                    json!({"host": pin.host, "kind": "lean"}),
                )
                .map_err(|e| {
                    Error::operational(
                        "event.append_failed",
                        format!("change aborted, requested event failed: {}", e.message),
                    )
                })?;
            requested_sent = true;
        }
        let mut lock = existing.unwrap_or_else(XquaLock::empty);
        lock.upsert_lean(pin.clone());
        let changed = lock.write_atomic(host, &home.cas_tmp(), &lock_path)?;
        drop(_lock);
        if changed {
            events
                .append(
                    "toolchain.completed",
                    actor(),
                    subject(),
                    json!({"host": pin.host, "kind": "lean", "version": pin.version}),
                )
                .map_err(event_after_change)?;
        }
        let after = toolchain::resolve_lean(
            host,
            &probe,
            &probe_root,
            effective_channel.as_deref(),
            xqua_eco_rust::HOST_TRIPLE,
        )?;
        if after.version != resolved.version
            || after.lean_hash != resolved.lean_hash
            || after.lake_hash != resolved.lake_hash
        {
            if attempt == 0 {
                continue;
            }
            return Err(Error::operational(
                "toolchain.path_changed",
                "the Lean toolchain changed while it was being adopted",
            ));
        }
        return Ok(lean_identity_output(&resolved, changed));
    }
    Err(Error::operational(
        "toolchain.path_changed",
        "the Lean toolchain kept changing during adoption",
    ))
}

fn show_lean_cmd(
    host: &Host<'_>,
    channel: Option<&str>,
    lake_dir: Option<&Path>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = discover_lean_ws_root(host, manifest_path)?;
    let probe = RealProbe;
    let lock = XquaLock::load(host, &root.join("xqua.lock"))?;
    let (probe_root, effective_channel) =
        effective_lean_context(host, &root, lake_dir, channel, lock.as_ref())?;
    let resolved = toolchain::resolve_lean(
        host,
        &probe,
        &probe_root,
        effective_channel.as_deref(),
        xqua_eco_rust::HOST_TRIPLE,
    )?;
    Ok(lean_show_output(&resolved, lock.as_ref()))
}

fn lean_source_str(source: LeanToolchainSource) -> &'static str {
    match source {
        LeanToolchainSource::Elan => "elan",
        LeanToolchainSource::Path => "path",
    }
}

fn lean_identity_output(resolved: &ResolvedLeanToolchain, changed: bool) -> Output {
    let data = json!({
        "kind": "lean",
        "host": resolved.host,
        "channel": resolved.channel,
        "version": resolved.version,
        "lean": resolved.lean.display().to_string(),
        "lake": resolved.lake.display().to_string(),
        "lean_hash": resolved.lean_hash,
        "lake_hash": resolved.lake_hash,
        "lib_digest": resolved.lib_digest,
        "lake_version": resolved.lake_version,
        "source": lean_source_str(resolved.source),
        "changed": changed,
    });
    let human = format!(
        "lean {} ({}) channel: {} lake: {}",
        resolved.version, resolved.host, resolved.channel, resolved.lake_version
    );
    Output::new(data, human)
}

fn lean_show_output(resolved: &ResolvedLeanToolchain, lock: Option<&XquaLock>) -> Output {
    let pinned = lock
        .and_then(|l| l.lean_pin_for(&resolved.host))
        .is_some_and(|p| p == &resolved.pin());
    let data = json!({
        "kind": "lean",
        "host": resolved.host,
        "channel": resolved.channel,
        "version": resolved.version,
        "lean": resolved.lean.display().to_string(),
        "lake": resolved.lake.display().to_string(),
        "lean_hash": resolved.lean_hash,
        "lake_hash": resolved.lake_hash,
        "lib_digest": resolved.lib_digest,
        "lake_version": resolved.lake_version,
        "source": lean_source_str(resolved.source),
        "pinned": pinned,
    });
    let human = format!(
        "lean {} ({})\nlean {}\nlake {} ({})\npinned: {}",
        resolved.version,
        resolved.host,
        resolved.lean.display(),
        resolved.lake.display(),
        resolved.lake_version,
        pinned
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
