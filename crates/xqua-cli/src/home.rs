//! `xqua home path`.

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::{Home, RealEnv};
use xqua_os::Host;

use crate::output::Output;

/// `xqua home` arguments.
#[derive(Args, Debug)]
pub struct HomeArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: HomeCmd,
}

/// `xqua home` subcommands.
#[derive(Subcommand, Debug)]
pub enum HomeCmd {
    /// Print the resolved home root.
    Path {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl HomeArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            HomeCmd::Path { .. } => "home.path",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            HomeCmd::Path { json } => json,
        }
    }
}

/// Run `xqua home`.
pub fn run(host: &Host<'_>, args: &HomeArgs) -> xqua_os::Result<Output> {
    let HomeCmd::Path { .. } = &args.cmd;
    let home = Home::resolve(&RealEnv, host)?;
    let path = home.root().display().to_string();
    Ok(Output::new(json!({"path": path}), path))
}
