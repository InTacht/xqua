//! `xqua agents sync` CLI subcommand.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_loops::{AgentsMdMode, ProjectionTarget, SyncRequest, sync_agents};
use xqua_os::{Error, Host, Result};

/// `xqua agents` arguments.
#[derive(Args, Debug)]
pub struct AgentsArgs {
    #[command(subcommand)]
    pub cmd: AgentsCmd,
}

#[derive(Subcommand, Debug)]
pub enum AgentsCmd {
    /// Project canonical loop skills, agents, and rules into a workspace.
    Sync {
        /// Comma-separated or repeatable targets: claude, cursor, agents-md, copilot.
        #[arg(long = "target", value_name = "TARGETS")]
        targets: Vec<String>,
        /// Target workspace directory (defaults to cwd).
        #[arg(long, value_name = "DIR")]
        workspace: Option<PathBuf>,
        /// Pack alias name or 64-hex SHA-256 (defaults to `[loops].sha256` in `xqua.toml`).
        #[arg(long, value_name = "PACK")]
        pack: Option<String>,
        /// Named Cursor seat profile override.
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Management mode for root `AGENTS.md` (`seed` or `managed`).
        #[arg(long = "agents-md", value_name = "MODE")]
        agents_md: Option<String>,
        /// Check workspace drift and byte budgets without modifying files.
        #[arg(long)]
        check: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

/// Outcome of `xqua agents`.
pub enum AgentsResult {
    /// Structured report carrying explicit exit code (`0` in sync, `2` drift or budget overrun).
    Exit {
        data: Value,
        human: String,
        exit: i32,
    },
}

impl AgentsArgs {
    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        match &self.cmd {
            AgentsCmd::Sync { json, .. } => *json,
        }
    }

    /// Envelope command string.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            AgentsCmd::Sync { .. } => "agents.sync",
        }
    }
}

/// Execute `xqua agents ...`.
pub fn run(home: &Home, host: &Host<'_>, args: &AgentsArgs) -> Result<AgentsResult> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("loops.io", e))?;
    match &args.cmd {
        AgentsCmd::Sync {
            targets,
            workspace,
            pack,
            profile,
            agents_md,
            check,
            ..
        } => {
            let parsed_targets = parse_target_args(targets)?;
            let parsed_mode = match agents_md {
                Some(raw) => Some(AgentsMdMode::parse(raw)?),
                None => None,
            };
            let report = sync_agents(
                home,
                host,
                &SyncRequest {
                    workspace: workspace.clone().unwrap_or(cwd),
                    targets: parsed_targets,
                    pack: pack.clone(),
                    profile: profile.clone(),
                    agents_md_mode: parsed_mode,
                    check: *check,
                },
            )?;
            let exit = report.exit_code();
            let human = if exit == 0 {
                if *check {
                    format!(
                        "agents in sync ({} unchanged, pack={})",
                        report.unchanged, report.pack_name
                    )
                } else {
                    format!(
                        "synced agents (written={}, removed={}, unchanged={}, pack={})",
                        report.written.len(),
                        report.removed.len(),
                        report.unchanged,
                        report.pack_name
                    )
                }
            } else if !report.budget_violations.is_empty() {
                format!(
                    "agents sync refused: {} byte budget violation(s)",
                    report.budget_violations.len()
                )
            } else {
                format!("agents out of sync: {} drift item(s)", report.drift.len())
            };
            Ok(AgentsResult::Exit {
                data: json!(report),
                human,
                exit,
            })
        }
    }
}

fn parse_target_args(raw_args: &[String]) -> Result<Vec<ProjectionTarget>> {
    let mut out = Vec::new();
    for arg in raw_args {
        if arg.trim().is_empty() {
            return Err(Error::usage(
                "loops.bad_target",
                "empty --target value; expected claude, cursor, agents-md, or copilot",
            ));
        }
        for part in arg.split(',') {
            out.push(ProjectionTarget::parse(part)?);
        }
    }
    Ok(out)
}
