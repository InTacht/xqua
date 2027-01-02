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
        /// Optional positional tool target (for example `tsgo`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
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
        /// Adopt local JS/TS tools (`node`, `bun`, `deno`, linters, formatters).
        #[arg(long)]
        js: bool,
        /// Adopt local Python tools (`python`, `ruff`, `pytest`, `pyright`, `ty`, `mypy`, `uv`).
        #[arg(long)]
        python: bool,
        /// Adopt local Go tools (`go`, `gofmt`, `golangci-lint`, `staticcheck`).
        #[arg(long)]
        go: bool,
        /// Adopt `tsgo` from `--path` or fetch `@typescript/typescript-*` when `--fetch` is set.
        #[arg(long)]
        tsgo: bool,
        /// JS tool name to adopt (`node`, `tsgo`, `oxfmt`, ...).
        #[arg(long, value_name = "NAME")]
        tool: Option<String>,
        /// Version recorded on the `[[toolchain.js]]` pin.
        #[arg(long, value_name = "VER")]
        version: Option<String>,
        /// Explicit binary to hash and adopt.
        #[arg(long, value_name = "BIN")]
        path: Option<PathBuf>,
        /// Download `tsgo` from the npm registry before writing `xqua.lock`.
        #[arg(long)]
        fetch: bool,
        /// npm registry URL for `--tsgo --fetch` (loopback or an allowed host).
        #[arg(long, value_name = "URL")]
        registry: Option<String>,
        /// Directory or manifest to discover the workspace from.
        #[arg(long, value_name = "P")]
        manifest_path: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Print the resolved identity, `rustc -vV`, and installed targets.
    Show {
        /// Optional positional tool target (for example `tsgo`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        /// Show the Lean 4 toolchain instead of Rust.
        #[arg(long)]
        lean: bool,
        /// Lake project directory (requires `--lean`).
        #[arg(long, value_name = "DIR")]
        lake_dir: Option<PathBuf>,
        /// Show adopted JS/TS pins.
        #[arg(long)]
        js: bool,
        /// Show adopted Python pins.
        #[arg(long)]
        python: bool,
        /// Show adopted Go pins.
        #[arg(long)]
        go: bool,
        /// Show the `tsgo` pin.
        #[arg(long)]
        tsgo: bool,
        /// Show one JS tool pin.
        #[arg(long, value_name = "NAME")]
        tool: Option<String>,
        /// Directory or manifest to discover the workspace from.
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

fn parse_positional_target(target: Option<&str>) -> Result<bool> {
    match target {
        None => Ok(false),
        Some("tsgo") => Ok(true),
        Some(other) => Err(Error::usage(
            "toolchain.invalid_arg",
            format!("unknown toolchain target {other:?}; expected `tsgo`"),
        )),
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
            target,
            lean,
            channel,
            lake_dir,
            locked,
            js,
            python,
            go,
            tsgo,
            tool,
            version,
            path,
            fetch,
            registry,
            manifest_path,
            ..
        } => {
            let positional_tsgo = parse_positional_target(target.as_deref())?;
            let tsgo = *tsgo || positional_tsgo;
            if *go {
                if *js || tsgo || *python || *lean || lake_dir.is_some() || channel.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--go cannot be combined with --js, --tsgo, --python, --lean, --lake-dir, or --channel",
                    ));
                }
                if *fetch {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "go toolchain --fetch is not available; adopt with --path",
                    ));
                }
                return resolve_go_cmd(
                    home,
                    host,
                    tool.as_deref(),
                    version.as_deref(),
                    path.as_deref(),
                    *locked,
                    manifest_path.as_deref(),
                );
            }
            if *python {
                if *js || tsgo || *lean || lake_dir.is_some() || channel.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--python cannot be combined with --js, --tsgo, --lean, --lake-dir, or --channel",
                    ));
                }
                if *fetch {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "python toolchain --fetch is not available; adopt with --path",
                    ));
                }
                return resolve_py_cmd(
                    home,
                    host,
                    tool.as_deref(),
                    version.as_deref(),
                    path.as_deref(),
                    *locked,
                    manifest_path.as_deref(),
                );
            }
            if *js || tsgo || tool.is_some() || path.is_some() || *fetch || registry.is_some() {
                if *lean || lake_dir.is_some() || channel.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--js/--tsgo cannot be combined with --lean, --lake-dir, or --channel",
                    ));
                }
                return resolve_js_cmd(
                    home,
                    host,
                    *js,
                    tsgo,
                    tool.as_deref(),
                    version.as_deref(),
                    path.as_deref(),
                    *fetch,
                    *locked,
                    registry.as_deref(),
                    manifest_path.as_deref(),
                );
            }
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
            target,
            lean,
            lake_dir,
            js,
            python,
            go,
            tsgo,
            tool,
            manifest_path,
            ..
        } => {
            let positional_tsgo = parse_positional_target(target.as_deref())?;
            let tsgo = *tsgo || positional_tsgo;
            if *go {
                if *js || tsgo || *python || *lean || lake_dir.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--go cannot be combined with --js, --tsgo, --python, or --lean",
                    ));
                }
                return show_go_cmd(host, tool.as_deref(), manifest_path.as_deref());
            }
            if *python {
                if *js || tsgo || *lean || lake_dir.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--python cannot be combined with --js, --tsgo, or --lean",
                    ));
                }
                return show_py_cmd(host, tool.as_deref(), manifest_path.as_deref());
            }
            if *js || tsgo || tool.is_some() {
                if *lean || lake_dir.is_some() {
                    return Err(Error::usage(
                        "toolchain.invalid_arg",
                        "--js/--tsgo cannot be combined with --lean",
                    ));
                }
                return show_js_cmd(home, host, tsgo, tool.as_deref(), manifest_path.as_deref());
            }
            if *lean {
                return show_lean_cmd(host, lake_dir.as_deref(), manifest_path.as_deref());
            }
            if lake_dir.is_some() {
                return Err(Error::usage(
                    "toolchain.invalid_arg",
                    "--lake-dir requires --lean",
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
    lake_dir: Option<&Path>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = discover_lean_ws_root(host, manifest_path)?;
    let probe = RealProbe;
    let lock = XquaLock::load(host, &root.join("xqua.lock"))?;
    let (probe_root, effective_channel) =
        effective_lean_context(host, &root, lake_dir, None, lock.as_ref())?;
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

fn js_workspace_root(host: &Host<'_>, manifest_path: Option<&Path>) -> Result<PathBuf> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("toolchain.cwd", e))?;
    let (start, explicit) = match manifest_path {
        Some(path) => {
            let meta = host.fs.metadata(path).ok();
            if meta.is_some_and(|m| !m.is_dir) {
                let parent = path.parent().unwrap_or(&cwd).to_path_buf();
                (parent, Some(path.to_path_buf()))
            } else {
                (path.to_path_buf(), None)
            }
        }
        None => (cwd, None),
    };
    let detected = xqua_eco_js::discover_workspace(host, &start, None, explicit.as_deref())?;
    Ok(detected.root)
}

#[allow(clippy::too_many_arguments)]
fn resolve_js_cmd(
    home: &Home,
    host: &Host<'_>,
    js: bool,
    tsgo: bool,
    tool: Option<&str>,
    version: Option<&str>,
    path: Option<&Path>,
    fetch: bool,
    locked: bool,
    registry: Option<&str>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    if fetch && !tsgo {
        return Err(Error::usage(
            "toolchain.invalid_arg",
            "--fetch requires --tsgo",
        ));
    }
    if path.is_some() && tool.is_none() && !tsgo {
        return Err(Error::usage(
            "toolchain.invalid_arg",
            "--path requires --tool or --tsgo",
        ));
    }
    let root = js_workspace_root(host, manifest_path)?;
    let lock_path = root.join("xqua.lock");
    if tsgo && fetch {
        let spec = xqua_fetch::fetch_tsgo_from_npm(
            host,
            home,
            &root,
            xqua_eco_rust::HOST_TRIPLE,
            version,
            registry,
            false,
            false,
            false,
        )?;
        write_js_pin(home, host, &lock_path, &spec, locked)?;
        return Ok(js_spec_output(home, host, &spec, true));
    }
    let names = js_tool_names(js, tsgo, tool)?;
    if path.is_some() && names.len() != 1 {
        return Err(Error::usage(
            "toolchain.invalid_arg",
            "--path adopts exactly one --tool",
        ));
    }
    home.ensure_js_dirs(host)?;
    let probe = xqua_eco_js::RealJsProbe;
    let mut specs = Vec::new();
    for name in &names {
        let kind = xqua_eco_js::JsToolKind::parse(name).ok_or_else(|| {
            Error::usage("toolchain.invalid_arg", format!("unknown js tool {name}"))
        })?;
        if let Some(path) = path {
            let ver = match version {
                Some(ver) => ver.to_string(),
                None => xqua_eco_js::JsToolchainProbe::tool_version(&probe, kind, path)?,
            };
            specs.push(stage_js_tool(home, host, name, &ver, path)?);
        } else if name == "tsgo"
            && let Some((staged, _bin)) = find_staged_tsgo(home, host, &lock_path, version)?
        {
            specs.push(staged);
        } else if let Some(found) = xqua_eco_js::JsToolchainProbe::which(&probe, kind.bin_name())? {
            let ver = match version {
                Some(ver) => ver.to_string(),
                None => xqua_eco_js::JsToolchainProbe::tool_version(&probe, kind, &found)?,
            };
            specs.push(stage_js_tool(home, host, name, &ver, &found)?);
        } else if names.len() > 1 {
            continue;
        } else {
            return Err(Error::operational(
                "toolchain.not_installed",
                format!("{name} was not found on PATH"),
            ));
        }
    }
    if specs.is_empty() {
        return Err(Error::operational(
            "toolchain.not_installed",
            "no JS tools were found on PATH",
        ));
    }
    for spec in &specs {
        write_js_pin(home, host, &lock_path, spec, locked)?;
    }
    let resolved_tools: Vec<(serde_json::Value, Option<String>)> = specs
        .iter()
        .map(|spec| {
            let binary_path = xqua_eco_js::resolve_locked_js_tool(host, home.root(), spec).ok();
            let binary_path_str = binary_path
                .as_deref()
                .map(|p| p.to_string_lossy().into_owned());
            (js_spec_value(spec, binary_path.as_deref()), binary_path_str)
        })
        .collect();
    let top_binary_path = if resolved_tools.len() == 1 {
        resolved_tools[0].1.clone()
    } else {
        None
    };
    let tools_json: Vec<serde_json::Value> =
        resolved_tools.into_iter().map(|(val, _)| val).collect();
    let mut data = json!({
        "tools": tools_json,
        "fetched": false,
    });
    if let Some(bin_path) = top_binary_path {
        data["binary_path"] = json!(bin_path);
    }
    let human = specs
        .iter()
        .map(|spec| format!("{} {} {}", spec.tool, spec.version, spec.binary_hash))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

fn js_tool_names(js: bool, tsgo: bool, tool: Option<&str>) -> Result<Vec<String>> {
    if let Some(name) = tool {
        if tsgo && name != "tsgo" {
            return Err(Error::usage(
                "toolchain.invalid_arg",
                "--tsgo conflicts with --tool",
            ));
        }
        return Ok(vec![name.to_string()]);
    }
    if tsgo {
        return Ok(vec!["tsgo".to_string()]);
    }
    if js {
        return Ok(vec![
            "node".to_string(),
            "bun".to_string(),
            "deno".to_string(),
            "oxlint".to_string(),
            "oxfmt".to_string(),
            "biome".to_string(),
            "eslint".to_string(),
            "prettier".to_string(),
        ]);
    }
    Err(Error::usage(
        "toolchain.invalid_arg",
        "pass --js, --tsgo, or --tool",
    ))
}

fn staged_js_tool_file_name(tool: &str, bin: &Path) -> String {
    #[cfg(windows)]
    {
        let ext = bin
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase());
        match ext.as_deref() {
            Some("cmd") => format!("{tool}.cmd"),
            Some("bat") => format!("{tool}.bat"),
            _ => format!("{tool}.exe"),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = bin;
        tool.to_string()
    }
}

fn stage_js_tool(
    home: &Home,
    host: &Host<'_>,
    tool: &str,
    version: &str,
    bin: &Path,
) -> Result<xqua_eco_js::JsToolchainSpec> {
    let bytes = host
        .fs
        .read(bin)
        .map_err(|e| Error::from_io("toolchain.probe", e))?;
    let spec_hash_placeholder = xqua_eco_js::JsToolchainSpec {
        tool: tool.to_string(),
        host: xqua_eco_rust::HOST_TRIPLE.to_string(),
        version: version.to_string(),
        source: "path".to_string(),
        binary_hash: "0".repeat(64),
        npm_package: None,
        integrity: None,
        registry: None,
    };
    let hash = xqua_eco_js::hash_tool_binary(host, bin)?;
    let spec = xqua_eco_js::JsToolchainSpec {
        binary_hash: hash,
        ..spec_hash_placeholder
    };
    let dest_dir = xqua_eco_js::js_toolchain_dir(home.root(), &spec).join("bin");
    host.fs
        .create_dir_all(&dest_dir)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let dest = dest_dir.join(staged_js_tool_file_name(tool, bin));
    xqua_os::atomic_write(
        host.fs,
        &home.cas_tmp(),
        &dest,
        &bytes,
        xqua_os::FileMode::Private,
    )?;
    host.fs
        .set_file_mode(&dest, 0o755)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let installed = xqua_eco_js::hash_tool_binary(host, &dest)?;
    Ok(xqua_eco_js::JsToolchainSpec {
        binary_hash: installed,
        ..spec
    })
}

fn write_js_pin(
    home: &Home,
    host: &Host<'_>,
    lock_path: &Path,
    spec: &xqua_eco_js::JsToolchainSpec,
    locked: bool,
) -> Result<()> {
    let pin = xqua_eco_rust::xqua_lock::JsToolchainPin {
        tool: spec.tool.clone(),
        host: spec.host.clone(),
        version: spec.version.clone(),
        source: spec.source.clone(),
        binary_hash: spec.binary_hash.clone(),
        npm_package: spec.npm_package.clone(),
        integrity: spec.integrity.clone(),
        registry: spec.registry.clone(),
    };
    let deadline = home.lock_deadline_ns();
    let _guard = lock_with(
        host.fs,
        &home.path("state/xqua-lock.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )?;
    let existing = XquaLock::load(host, lock_path)?;
    if locked {
        match existing
            .as_ref()
            .and_then(|lock| lock.js_pin_for(&pin.tool, &pin.host))
        {
            Some(current) if current.binary_hash != pin.binary_hash => {
                return Err(Error::operational(
                    "toolchain.mismatch",
                    format!(
                        "{} pin hash {} does not match {}",
                        pin.tool, current.binary_hash, pin.binary_hash
                    ),
                ));
            }
            None => {
                return Err(Error::operational(
                    "toolchain.not_installed",
                    format!("xqua.lock has no {} pin for {}", pin.tool, pin.host),
                ));
            }
            Some(_) => return Ok(()),
        }
    }
    let mut lock = existing.unwrap_or_else(XquaLock::empty);
    lock.upsert_js(pin);
    lock.write_atomic(host, &home.cas_tmp(), lock_path)?;
    Ok(())
}

fn js_spec_from_pin(
    pin: &xqua_eco_rust::xqua_lock::JsToolchainPin,
) -> xqua_eco_js::JsToolchainSpec {
    xqua_eco_js::JsToolchainSpec {
        tool: pin.tool.clone(),
        host: pin.host.clone(),
        version: pin.version.clone(),
        source: pin.source.clone(),
        binary_hash: pin.binary_hash.clone(),
        npm_package: pin.npm_package.clone(),
        integrity: pin.integrity.clone(),
        registry: pin.registry.clone(),
    }
}

fn find_staged_tsgo(
    home: &Home,
    host: &Host<'_>,
    lock_path: &Path,
    version: Option<&str>,
) -> Result<Option<(xqua_eco_js::JsToolchainSpec, PathBuf)>> {
    let host_triple = xqua_eco_rust::HOST_TRIPLE;
    if let Some(lock) = XquaLock::load(host, lock_path)?
        && let Some(pin) = lock.js_pin_for("tsgo", host_triple)
        && version.is_none_or(|v| v == pin.version)
    {
        let spec = js_spec_from_pin(pin);
        if let Ok(bin) = xqua_eco_js::resolve_locked_js_tool(host, home.root(), &spec) {
            return Ok(Some((spec, bin)));
        }
    }

    let tsgo_dir = home.root().join("toolchains/js/tsgo");
    let Ok(entries) = host.fs.read_dir(&tsgo_dir) else {
        return Ok(None);
    };
    let host_suffix = format!("-{host_triple}");
    let npm_pkg_rel = xqua_eco_js::tsgo_npm_package_for_host(host_triple).ok();
    let mut candidates: Vec<(String, String, xqua_eco_js::JsToolchainSpec, PathBuf)> = Vec::new();
    for entry in entries {
        let name = entry.name.as_str();
        let entry_path = tsgo_dir.join(name);
        let Some((ver_host, hash16)) = name.rsplit_once('-') else {
            continue;
        };
        let Some(ver) = ver_host.strip_suffix(&host_suffix) else {
            continue;
        };
        if hash16.len() < 8 || version.is_some_and(|v| v != ver) {
            continue;
        }
        if let Some((pkg_name, rel_bin)) = npm_pkg_rel {
            let npm_bin = entry_path.join("package").join(rel_bin);
            if host.fs.metadata(&npm_bin).is_ok_and(|m| !m.is_dir)
                && let Ok(hash) = xqua_eco_js::hash_tool_binary(host, &npm_bin)
                && hash.starts_with(hash16)
            {
                let spec = xqua_eco_js::JsToolchainSpec {
                    tool: "tsgo".to_string(),
                    host: host_triple.to_string(),
                    version: ver.to_string(),
                    source: "npm".to_string(),
                    binary_hash: hash,
                    npm_package: Some(pkg_name.to_string()),
                    integrity: None,
                    registry: None,
                };
                candidates.push((ver.to_string(), name.to_string(), spec, npm_bin));
                continue;
            }
        }
        let bin_dir = entry_path.join("bin");
        if let Ok(bin_entries) = host.fs.read_dir(&bin_dir) {
            for bin_entry in bin_entries {
                let bin_path = bin_dir.join(&bin_entry.name);
                if !host.fs.metadata(&bin_path).is_ok_and(|m| !m.is_dir) {
                    continue;
                }
                if let Ok(hash) = xqua_eco_js::hash_tool_binary(host, &bin_path)
                    && hash.starts_with(hash16)
                {
                    let spec = xqua_eco_js::JsToolchainSpec {
                        tool: "tsgo".to_string(),
                        host: host_triple.to_string(),
                        version: ver.to_string(),
                        source: "path".to_string(),
                        binary_hash: hash,
                        npm_package: None,
                        integrity: None,
                        registry: None,
                    };
                    candidates.push((ver.to_string(), name.to_string(), spec, bin_path));
                    break;
                }
            }
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(candidates.pop().map(|(_, _, spec, bin)| (spec, bin)))
}

fn js_spec_value(
    spec: &xqua_eco_js::JsToolchainSpec,
    binary_path: Option<&Path>,
) -> serde_json::Value {
    json!({
        "tool": spec.tool,
        "host": spec.host,
        "version": spec.version,
        "source": spec.source,
        "binary_hash": spec.binary_hash,
        "binary_path": binary_path.map(|p| p.to_string_lossy().into_owned()),
        "npm_package": spec.npm_package,
        "integrity": spec.integrity,
        "registry": spec.registry,
    })
}

fn js_spec_output(
    home: &Home,
    host: &Host<'_>,
    spec: &xqua_eco_js::JsToolchainSpec,
    fetched: bool,
) -> Output {
    let binary_path = xqua_eco_js::resolve_locked_js_tool(host, home.root(), spec).ok();
    let binary_path_str = binary_path
        .as_deref()
        .map(|p| p.to_string_lossy().into_owned());
    let data = json!({
        "binary_path": binary_path_str,
        "tools": [js_spec_value(spec, binary_path.as_deref())],
        "fetched": fetched,
    });
    let human = format!(
        "{} {} {} fetched={fetched}",
        spec.tool, spec.version, spec.binary_hash
    );
    Output::new(data, human)
}

fn show_js_cmd(
    home: &Home,
    host: &Host<'_>,
    tsgo: bool,
    tool: Option<&str>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = js_workspace_root(host, manifest_path)?;
    let lock = XquaLock::load(host, &root.join("xqua.lock"))?.unwrap_or_else(XquaLock::empty);
    let pins: Vec<_> = lock
        .js_toolchains
        .iter()
        .filter(|pin| {
            if tsgo && tool.is_none() {
                return pin.tool == "tsgo";
            }
            if let Some(name) = tool {
                return pin.tool == name;
            }
            true
        })
        .map(|pin| {
            let spec = js_spec_from_pin(pin);
            let binary_path = xqua_eco_js::resolve_locked_js_tool(host, home.root(), &spec).ok();
            js_spec_value(&spec, binary_path.as_deref())
        })
        .collect();
    if pins.is_empty() {
        return Err(Error::operational(
            "toolchain.not_installed",
            "no matching [[toolchain.js]] pin in xqua.lock",
        ));
    }
    let pin_count = pins.len();
    let top_binary_path = if pin_count == 1 {
        pins[0]
            .get("binary_path")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    } else {
        None
    };
    let mut data = json!({"tools": pins});
    if let Some(bin_path) = top_binary_path {
        data["binary_path"] = json!(bin_path);
    }
    Ok(Output::new(
        data,
        format!("{pin_count} js toolchain pin(s)"),
    ))
}

fn py_workspace_root(host: &Host<'_>, manifest_path: Option<&Path>) -> Result<PathBuf> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("toolchain.cwd", e))?;
    let start = manifest_path
        .map(|path| {
            if host.fs.metadata(path).is_ok_and(|meta| meta.is_dir) {
                path.to_path_buf()
            } else {
                path.parent().unwrap_or(path).to_path_buf()
            }
        })
        .unwrap_or(cwd);
    let explicit =
        manifest_path.filter(|path| host.fs.metadata(path).is_ok_and(|meta| !meta.is_dir));
    let detected = xqua_eco_js::discover_workspace(host, &start, None, explicit)?;
    Ok(detected.root)
}

fn resolve_py_cmd(
    home: &Home,
    host: &Host<'_>,
    tool: Option<&str>,
    version: Option<&str>,
    path: Option<&Path>,
    locked: bool,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let name = tool.ok_or_else(|| {
        Error::usage(
            "toolchain.invalid_arg",
            "--python requires --tool <python|pytest|ruff|pyright|ty|mypy|uv>",
        )
    })?;
    let kind = xqua_eco_python::PyToolKind::parse(name).ok_or_else(|| {
        Error::usage(
            "toolchain.invalid_arg",
            format!("unknown python tool {name}"),
        )
    })?;
    let bin = path
        .ok_or_else(|| Error::usage("toolchain.invalid_arg", "--python requires --path <BIN>"))?;
    let root = py_workspace_root(host, manifest_path)?;
    let ver = match version {
        Some(value) => value.to_string(),
        None => {
            let probe = xqua_eco_python::RealPyProbe;
            xqua_eco_python::PyToolchainProbe::tool_version(&probe, kind, bin)?
        }
    };
    home.ensure_py_dirs(host)?;
    let binary_hash = xqua_eco_python::hash_tool_binary(host, bin)?;
    let spec = xqua_eco_python::PyToolchainSpec {
        tool: kind.as_str().to_string(),
        host: xqua_eco_rust::HOST_TRIPLE.to_string(),
        version: ver,
        source: "path".to_string(),
        binary_hash,
        abi_tag: (kind == xqua_eco_python::PyToolKind::Python).then(|| probed_python_abi_tag(bin)),
        pypi_package: None,
        integrity: None,
        registry: None,
    };
    spec.validate()?;
    let dest_dir = xqua_eco_python::py_toolchain_dir(home.root(), &spec);
    host.fs
        .create_dir_all(&dest_dir)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let dest = dest_dir.join(staged_py_file_name(kind.as_str(), bin));
    let bytes = host
        .fs
        .read(bin)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    xqua_os::atomic_write(
        host.fs,
        &home.cas_tmp(),
        &dest,
        &bytes,
        xqua_os::FileMode::Private,
    )?;
    host.fs
        .set_file_mode(&dest, 0o755)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let installed = xqua_eco_python::hash_tool_binary(host, &dest)?;
    let spec = xqua_eco_python::PyToolchainSpec {
        binary_hash: installed,
        ..spec
    };
    if spec.binary_hash.len() < 16 {
        return Err(Error::operational(
            "toolchain.probe",
            "python tool hash is shorter than 16 hex characters",
        ));
    }
    let lock_path = root.join("xqua.lock");
    write_py_pin(home, host, &lock_path, &spec, locked)?;
    Ok(Output::new(
        json!({
            "tool": spec.tool,
            "host": spec.host,
            "version": spec.version,
            "source": spec.source,
            "binary_hash": spec.binary_hash,
            "abi_tag": spec.abi_tag,
        }),
        format!("adopted {} {}", spec.tool, spec.version),
    ))
}

fn probed_python_abi_tag(bin: &Path) -> String {
    xqua_eco_python::PyToolchainProbe::python_probe(&xqua_eco_python::RealPyProbe, bin)
        .ok()
        .map(|info| info.cache_tag)
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| "cpython-312".to_string())
}

fn staged_py_file_name(tool: &str, bin: &Path) -> String {
    #[cfg(windows)]
    {
        let ext = bin.extension().and_then(|s| s.to_str()).unwrap_or("cmd");
        format!("{tool}.{ext}")
    }
    #[cfg(not(windows))]
    {
        let _ = bin;
        tool.to_string()
    }
}

fn write_py_pin(
    home: &Home,
    host: &Host<'_>,
    lock_path: &Path,
    spec: &xqua_eco_python::PyToolchainSpec,
    locked: bool,
) -> Result<()> {
    let pin = xqua_eco_rust::xqua_lock::PythonToolchainPin {
        tool: spec.tool.clone(),
        host: spec.host.clone(),
        version: spec.version.clone(),
        source: spec.source.clone(),
        binary_hash: spec.binary_hash.clone(),
        abi_tag: spec.abi_tag.clone(),
        pypi_package: spec.pypi_package.clone(),
        integrity: spec.integrity.clone(),
        registry: spec.registry.clone(),
    };
    let deadline = home.lock_deadline_ns();
    let _guard = lock_with(
        host.fs,
        &home.path("state/xqua-lock.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )?;
    let existing = XquaLock::load(host, lock_path)?;
    if locked {
        match existing
            .as_ref()
            .and_then(|lock| lock.python_pin_for(&pin.tool, &pin.host))
        {
            Some(current) if current.binary_hash != pin.binary_hash => {
                return Err(Error::operational(
                    "toolchain.mismatch",
                    format!(
                        "{} pin hash {} does not match {}",
                        pin.tool, current.binary_hash, pin.binary_hash
                    ),
                ));
            }
            None => {
                return Err(Error::operational(
                    "toolchain.not_installed",
                    format!("xqua.lock has no {} pin for {}", pin.tool, pin.host),
                ));
            }
            Some(_) => return Ok(()),
        }
    }
    let mut lock = existing.unwrap_or_else(XquaLock::empty);
    lock.upsert_python(pin);
    lock.write_atomic(host, &home.cas_tmp(), lock_path)?;
    Ok(())
}

fn show_py_cmd(
    host: &Host<'_>,
    tool: Option<&str>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = py_workspace_root(host, manifest_path)?;
    let lock = XquaLock::load(host, &root.join("xqua.lock"))?.unwrap_or_else(XquaLock::empty);
    let pins: Vec<_> = lock
        .python_toolchains
        .iter()
        .filter(|pin| tool.is_none_or(|name| pin.tool == name))
        .map(|pin| {
            json!({
                "tool": pin.tool,
                "host": pin.host,
                "version": pin.version,
                "source": pin.source,
                "binary_hash": pin.binary_hash,
                "abi_tag": pin.abi_tag,
            })
        })
        .collect();
    if pins.is_empty() {
        return Err(Error::operational(
            "toolchain.not_installed",
            "no matching [[toolchain.python]] pin in xqua.lock",
        ));
    }
    Ok(Output::new(
        json!({"tools": pins}),
        format!("{} python toolchain pin(s)", pins.len()),
    ))
}

fn resolve_go_cmd(
    home: &Home,
    host: &Host<'_>,
    tool: Option<&str>,
    version: Option<&str>,
    path: Option<&Path>,
    locked: bool,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let name = tool.ok_or_else(|| {
        Error::usage(
            "toolchain.invalid_arg",
            "--go requires --tool <go|gofmt|golangci-lint|staticcheck>",
        )
    })?;
    let kind = xqua_eco_go::GoToolKind::parse(name)
        .ok_or_else(|| Error::usage("toolchain.invalid_arg", format!("unknown go tool {name}")))?;
    let bin =
        path.ok_or_else(|| Error::usage("toolchain.invalid_arg", "--go requires --path <BIN>"))?;
    let root = py_workspace_root(host, manifest_path)?;
    let ver = match version {
        Some(value) => value.to_string(),
        None => {
            let probe = xqua_eco_go::RealGoProbe;
            xqua_eco_go::GoToolchainProbe::tool_version(&probe, kind, bin)?
        }
    };
    home.ensure_go_dirs(host)?;
    let binary_hash = xqua_eco_go::hash_tool_binary(host, bin)?;
    let spec = xqua_eco_go::GoToolchainSpec {
        tool: kind.as_str().to_string(),
        host: xqua_eco_rust::HOST_TRIPLE.to_string(),
        version: ver,
        source: "path".to_string(),
        binary_hash,
    };
    spec.validate()?;
    let dest_dir = xqua_eco_go::go_toolchain_dir(home.root(), &spec);
    host.fs
        .create_dir_all(&dest_dir)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let dest = dest_dir.join(staged_py_file_name(kind.as_str(), bin));
    let bytes = host
        .fs
        .read(bin)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    xqua_os::atomic_write(
        host.fs,
        &home.cas_tmp(),
        &dest,
        &bytes,
        xqua_os::FileMode::Private,
    )?;
    host.fs
        .set_file_mode(&dest, 0o755)
        .map_err(|e| Error::from_io("toolchain.install", e))?;
    let installed = xqua_eco_go::hash_tool_binary(host, &dest)?;
    let spec = xqua_eco_go::GoToolchainSpec {
        binary_hash: installed,
        ..spec
    };
    if spec.binary_hash.len() < 16 {
        return Err(Error::operational(
            "toolchain.probe",
            "go tool hash is shorter than 16 hex characters",
        ));
    }
    let lock_path = root.join("xqua.lock");
    write_go_pin(home, host, &lock_path, &spec, locked)?;
    Ok(Output::new(
        json!({
            "tool": spec.tool,
            "host": spec.host,
            "version": spec.version,
            "source": spec.source,
            "binary_hash": spec.binary_hash,
        }),
        format!("adopted {} {}", spec.tool, spec.version),
    ))
}

fn write_go_pin(
    home: &Home,
    host: &Host<'_>,
    lock_path: &Path,
    spec: &xqua_eco_go::GoToolchainSpec,
    locked: bool,
) -> Result<()> {
    let pin = xqua_eco_rust::xqua_lock::GoToolchainPin {
        tool: spec.tool.clone(),
        host: spec.host.clone(),
        version: spec.version.clone(),
        source: spec.source.clone(),
        binary_hash: spec.binary_hash.clone(),
    };
    let deadline = home.lock_deadline_ns();
    let _guard = lock_with(
        host.fs,
        &home.path("state/xqua-lock.lock"),
        LockMode::Exclusive,
        deadline,
        host.clock,
    )?;
    let existing = XquaLock::load(host, lock_path)?;
    if locked {
        match existing
            .as_ref()
            .and_then(|lock| lock.go_pin_for(&pin.tool, &pin.host))
        {
            Some(current) if current.binary_hash != pin.binary_hash => {
                return Err(Error::operational(
                    "toolchain.mismatch",
                    format!(
                        "{} pin hash {} does not match {}",
                        pin.tool, current.binary_hash, pin.binary_hash
                    ),
                ));
            }
            None => {
                return Err(Error::operational(
                    "toolchain.not_installed",
                    format!("xqua.lock has no {} pin for {}", pin.tool, pin.host),
                ));
            }
            Some(_) => return Ok(()),
        }
    }
    let mut lock = existing.unwrap_or_else(XquaLock::empty);
    lock.upsert_go(pin);
    lock.write_atomic(host, &home.cas_tmp(), lock_path)?;
    Ok(())
}

fn show_go_cmd(
    host: &Host<'_>,
    tool: Option<&str>,
    manifest_path: Option<&Path>,
) -> Result<Output> {
    let root = py_workspace_root(host, manifest_path)?;
    let lock = XquaLock::load(host, &root.join("xqua.lock"))?.unwrap_or_else(XquaLock::empty);
    let pins: Vec<_> = lock
        .go_toolchains
        .iter()
        .filter(|pin| tool.is_none_or(|name| pin.tool == name))
        .map(|pin| {
            json!({
                "tool": pin.tool,
                "host": pin.host,
                "version": pin.version,
                "source": pin.source,
                "binary_hash": pin.binary_hash,
            })
        })
        .collect();
    if pins.is_empty() {
        return Err(Error::operational(
            "toolchain.not_installed",
            "no matching [[toolchain.go]] pin in xqua.lock",
        ));
    }
    Ok(Output::new(
        json!({"tools": pins}),
        format!("{} go toolchain pin(s)", pins.len()),
    ))
}
