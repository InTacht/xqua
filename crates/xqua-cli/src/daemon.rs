//! `xqua daemon ensure|start|stop|status`.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::Home;
use xqua_os::Result;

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
pub fn run(home: &Home, args: &DaemonArgs) -> Result<Output> {
    match &args.cmd {
        DaemonCmd::Ensure { .. } | DaemonCmd::Start { .. } => {
            xqua_daemon::ensure(home)?;
            let status = xqua_daemon::status(home)?;
            let data = json!({
                "running": status.running,
                "daemon_id": status.daemon_id,
                "pid": status.pid,
            });
            Ok(Output::new(
                data,
                format!(
                    "running={} daemon_id={} pid={}",
                    status.running, status.daemon_id, status.pid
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
            let status = if home.run_dir().join("xquad.lock").exists() {
                xqua_daemon::status(home)?
            } else {
                xqua_daemon::DaemonStatus::default()
            };
            let data = json!({
                "running": status.running,
                "daemon_id": status.daemon_id,
                "pid": status.pid,
                "jobs": status.running_jobs,
                "queued": status.queued,
                "max_jobs": status.max_jobs,
            });
            let human = if status.running {
                format!(
                    "running daemon_id={} pid={} jobs={} queued={} max_jobs={}",
                    status.daemon_id,
                    status.pid,
                    status.running_jobs,
                    status.queued,
                    status.max_jobs
                )
            } else {
                "not running".to_string()
            };
            Ok(Output::new(data, human))
        }
    }
}
