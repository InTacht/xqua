//! `xqua daemon ensure|start|stop|status`.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_daemon::DaemonPolicy;
use xqua_home::{Config, Home};
use xqua_os::{Host, Result};

use crate::output::Output;

/// `xqua daemon` arguments.
#[derive(Args, Debug)]
pub struct DaemonArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: DaemonCmd,
}

/// `xqua daemon` subcommands.
#[derive(Subcommand, Debug)]
pub enum DaemonCmd {
    /// Start the daemon if it is not already running.
    Ensure {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Start the daemon (same as ensure).
    Start {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Stop the daemon.
    Stop {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Report daemon liveness and queue state.
    Status {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl DaemonArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            DaemonCmd::Ensure { .. } => "daemon.ensure",
            DaemonCmd::Start { .. } => "daemon.start",
            DaemonCmd::Stop { .. } => "daemon.stop",
            DaemonCmd::Status { .. } => "daemon.status",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            DaemonCmd::Ensure { json }
            | DaemonCmd::Start { json }
            | DaemonCmd::Stop { json }
            | DaemonCmd::Status { json } => *json,
        }
    }
}

/// Run `xqua daemon`.
pub fn run(home: &Home, host: &Host<'_>, args: &DaemonArgs) -> Result<Output> {
    match &args.cmd {
        DaemonCmd::Ensure { .. } | DaemonCmd::Start { .. } => {
            xqua_daemon::ensure(home)?;
            let status = xqua_daemon::status(home)?;
            let data = json!({
                "running": status.running,
                "daemon_id": status.daemon_id,
                "pid": status.pid,
                "version": status.version,
                "transport": status.transport,
                "idle_timeout_secs": status.idle_timeout_secs,
            });
            Ok(Output::new(
                data,
                format!(
                    "running={} daemon_id={} pid={} version={} transport={} idle_timeout_secs={}",
                    status.running,
                    status.daemon_id,
                    status.pid,
                    status.version,
                    status.transport,
                    status.idle_timeout_secs,
                ),
            ))
        }
        DaemonCmd::Stop { .. } => {
            if home.run_dir().join("xquad.lock").exists() {
                xqua_daemon::stop(home)?;
            }
            Ok(Output::new(
                json!({"running": false}),
                "stopped".to_string(),
            ))
        }
        DaemonCmd::Status { .. } => {
            let config = if home.path("config.toml").exists() {
                home.config(host)?
            } else {
                Config::default()
            };
            let auto_start = matches!(
                xqua_daemon::auto_start_policy(&config),
                DaemonPolicy::AutoStart
            );
            let ci_disabled = xqua_daemon::is_ci();
            let status = if home.run_dir().join("xquad.lock").exists() {
                xqua_daemon::status(home)?
            } else {
                xqua_daemon::DaemonStatus::default()
            };
            let transport = if status.transport.is_empty() {
                xqua_daemon::endpoint(home)
                    .map(|ep| ep.transport_label().to_string())
                    .unwrap_or_default()
            } else {
                status.transport.clone()
            };
            let idle_timeout_secs = if status.running {
                status.idle_timeout_secs
            } else {
                config.daemon_idle_timeout_secs
            };
            let data = json!({
                "running": status.running,
                "daemon_id": status.daemon_id,
                "pid": status.pid,
                "jobs": status.running_jobs,
                "queued": status.queued,
                "max_jobs": status.max_jobs,
                "version": status.version,
                "transport": transport,
                "idle_timeout_secs": idle_timeout_secs,
                "idle_secs": status.idle_secs,
                "auto_start": auto_start,
                "ci_disabled": ci_disabled,
            });
            let human = if status.running {
                format!(
                    "running daemon_id={} pid={} version={} transport={} jobs={} queued={} max_jobs={} idle={}s/{}s auto_start={} ci_disabled={}",
                    status.daemon_id,
                    status.pid,
                    status.version,
                    transport,
                    status.running_jobs,
                    status.queued,
                    status.max_jobs,
                    status.idle_secs,
                    idle_timeout_secs,
                    auto_start,
                    ci_disabled,
                )
            } else {
                format!(
                    "not running transport={transport} idle_timeout_secs={idle_timeout_secs} auto_start={auto_start} ci_disabled={ci_disabled}"
                )
            };
            Ok(Output::new(data, human))
        }
    }
}
