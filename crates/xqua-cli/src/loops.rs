//! `xqua loops {install, ls, verify}` CLI subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_loops::{InstallRequest, VerifyRequest, install, list, verify};
use xqua_os::{Error, Host, Result};

use crate::output::Output;

/// `xqua loops` arguments.
#[derive(Args, Debug)]
pub struct LoopsArgs {
    #[command(subcommand)]
    pub cmd: LoopsCmd,
}

#[derive(Subcommand, Debug)]
pub enum LoopsCmd {
    /// Install a local loop pack into `<home>/loops/packs/<sha256>/` and pin `xqua.toml`.
    Install {
        /// Local directory containing `loop.toml` or `plugin.json`.
        path: PathBuf,
        /// Alias name recorded in `loops/index.json` and `[loops].name` in `xqua.toml`.
        #[arg(long)]
        name: Option<String>,
        /// Target workspace directory for `[loops]` pinning (defaults to cwd).
        #[arg(long, value_name = "DIR")]
        workspace: Option<PathBuf>,
        /// Install into `<home>/loops/` without pinning `xqua.toml`.
        #[arg(long)]
        no_pin: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List installed loop packs in `<home>/loops/`.
    Ls {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Verify installed loop pack integrity and byte budgets.
    Verify {
        /// Optional alias name or 64-hex SHA-256 hash to verify.
        target: Option<String>,
        /// Workspace directory for pinned pack and `[loops.budgets]` lookup (defaults to cwd).
        #[arg(long, value_name = "DIR")]
        workspace: Option<PathBuf>,
        /// Verify every installed and indexed pack in `<home>/loops/`.
        #[arg(long)]
        all: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

/// Outcome of `xqua loops`.
pub enum LoopsResult {
    /// Normal exit-0 command output (`install`, `ls`).
    Output(Output),
    /// Structured report carrying explicit exit code (`verify`: 0, 2, or 4).
    Exit {
        data: Value,
        human: String,
        exit: i32,
    },
}

impl LoopsArgs {
    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        match &self.cmd {
            LoopsCmd::Install { json, .. }
            | LoopsCmd::Ls { json }
            | LoopsCmd::Verify { json, .. } => *json,
        }
    }

    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            LoopsCmd::Install { .. } => "loops.install",
            LoopsCmd::Ls { .. } => "loops.ls",
            LoopsCmd::Verify { .. } => "loops.verify",
        }
    }
}

/// Execute `xqua loops ...`.
pub fn run(home: &Home, host: &Host<'_>, args: &LoopsArgs) -> Result<LoopsResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("loops.io", e))?;
    match &args.cmd {
        LoopsCmd::Install {
            path,
            name,
            workspace,
            no_pin,
            ..
        } => {
            let ws = if *no_pin {
                None
            } else {
                Some(workspace.clone().unwrap_or(cwd))
            };
            let report = install(
                home,
                host,
                &InstallRequest {
                    source_path: path.clone(),
                    name_override: name.clone(),
                    workspace: ws,
                    no_pin: *no_pin,
                },
            )?;
            let human = format!(
                "installed {} {} ({}) files={} bytes={} already_installed={}",
                report.name,
                report.version,
                report.sha256,
                report.counts.files,
                report.total_bytes,
                report.already_installed
            );
            Ok(LoopsResult::Output(Output::new(json!(report), human)))
        }
        LoopsCmd::Ls { .. } => {
            let report = list(home, host)?;
            let mut lines = Vec::new();
            for pack in &report.packs {
                let aliases = if pack.aliases.is_empty() {
                    "-".to_string()
                } else {
                    pack.aliases.join(",")
                };
                lines.push(format!(
                    "{} {} {} aliases=[{}] files={} bytes={}",
                    pack.name,
                    pack.version,
                    pack.sha256,
                    aliases,
                    pack.file_count,
                    pack.total_bytes
                ));
            }
            if lines.is_empty() {
                lines.push("0 loop packs installed".to_string());
            }
            Ok(LoopsResult::Output(Output::new(
                json!(report),
                lines.join("\n"),
            )))
        }
        LoopsCmd::Verify {
            target,
            workspace,
            all,
            ..
        } => {
            if *all && target.is_some() {
                return Err(Error::usage(
                    "loops.conflicting_args",
                    "--all cannot be combined with a specific pack target",
                ));
            }
            let ws = if let Some(dir) = workspace {
                Some(dir.clone())
            } else if (target.is_none() && !*all) || cwd.join("xqua.toml").exists() {
                Some(cwd)
            } else {
                None
            };
            let report = verify(
                home,
                host,
                &VerifyRequest {
                    target: target.clone(),
                    workspace: ws,
                    all: *all,
                },
            )?;
            let exit = report.exit_code();
            let human = if exit == 0 {
                format!("verified {} pack(s): ok", report.verified_count)
            } else {
                format!(
                    "verified {} pack(s): {} failed ({})",
                    report.verified_count,
                    report.failed_count,
                    report.code.as_deref().unwrap_or("failed")
                )
            };
            Ok(LoopsResult::Exit {
                data: json!(report),
                human,
                exit,
            })
        }
    }
}
