//! `xqua workspace init|add|ls|status|remove`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::json;
use xqua_home::Home;
use xqua_os::{Error, Host, Result};
use xqua_record::EventLog;
use xqua_workspace::{Member, Workspace, Workspaces};

use crate::{events, grants, output::Output};

/// `xqua workspace` arguments.
#[derive(Args, Debug)]
pub struct WorkspaceArgs {
    /// Subcommand.
    #[command(subcommand)]
    pub cmd: WorkspaceCmd,
}

/// `xqua workspace` subcommands.
#[derive(Subcommand, Debug)]
pub enum WorkspaceCmd {
    /// Create a minimal xqua.toml and register the workspace. An xqua.toml that is
    /// already there is registered as it is.
    Init {
        /// Directory to initialize; defaults to the current directory.
        dir: Option<PathBuf>,
        /// Workspace name; defaults to the name in an existing xqua.toml, else to
        /// the directory name.
        #[arg(long)]
        name: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Add a repository to the workspace that contains the current directory.
    Add {
        /// Local path or remote URL.
        repo: String,
        /// Branch pin or commit:<hex>.
        #[arg(long)]
        pin: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// List registered workspaces.
    Ls {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Report pins, tips, checkouts, sessions, and dirtiness.
    Status {
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Unregister a workspace and release its CAS root.
    Remove {
        /// Workspace name.
        name: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl WorkspaceArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            WorkspaceCmd::Init { .. } => "workspace.init",
            WorkspaceCmd::Add { .. } => "workspace.add",
            WorkspaceCmd::Ls { .. } => "workspace.ls",
            WorkspaceCmd::Status { .. } => "workspace.status",
            WorkspaceCmd::Remove { .. } => "workspace.remove",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match self.cmd {
            WorkspaceCmd::Init { json, .. }
            | WorkspaceCmd::Add { json, .. }
            | WorkspaceCmd::Ls { json }
            | WorkspaceCmd::Status { json }
            | WorkspaceCmd::Remove { json, .. } => json,
        }
    }
}

/// Run `xqua workspace`.
pub fn run(home: &Home, host: &Host<'_>, args: &WorkspaceArgs) -> Result<Output> {
    match &args.cmd {
        WorkspaceCmd::Init { dir, name, .. } => init(home, host, dir.as_deref(), name.as_deref()),
        WorkspaceCmd::Add { repo, pin, .. } => add(home, host, repo, pin.as_deref()),
        WorkspaceCmd::Ls { .. } => list(home, host),
        WorkspaceCmd::Status { .. } => status(home, host),
        WorkspaceCmd::Remove { name, .. } => remove(home, host, name),
    }
}

fn init(
    home: &Home,
    host: &Host<'_>,
    dir: Option<&std::path::Path>,
    name: Option<&str>,
) -> Result<Output> {
    let events = EventLog::new(home, host);
    events::begin(&events, "workspace.init")?;
    let workspaces = Workspaces::new(home, host);
    let result = match workspaces.register_existing(dir, name) {
        Ok(Some(workspace)) => Ok((workspace, true)),
        Ok(None) => workspaces
            .init(dir, name)
            .map(|workspace| (workspace, false)),
        Err(error) => Err(error),
    };
    let (workspace, existing) = match result {
        Ok(done) => done,
        Err(error) => {
            events::fail_note(&events, "workspace.init");
            return Err(error);
        }
    };
    events::complete(&events, "workspace.init")?;
    let mut data = workspace_json(&workspace)?;
    data["existing_file"] = json!(existing);
    let human = format!(
        "{} at {} ({} members{})",
        workspace.name,
        workspace.root.display(),
        workspace.members.len(),
        if existing {
            ", from the existing xqua.toml"
        } else {
            ""
        }
    );
    Ok(Output::new(data, human))
}

fn add(home: &Home, host: &Host<'_>, repo: &str, pin: Option<&str>) -> Result<Output> {
    let workspaces = Workspaces::new(home, host);
    let name = workspace_from_cwd(home, host, &workspaces)?;
    let events = EventLog::new(home, host);
    events::begin(&events, "workspace.add")?;
    let member = match workspaces.add_member(&name, repo, pin) {
        Ok(member) => member,
        Err(error) => {
            events::fail_note(&events, "workspace.add");
            return Err(error);
        }
    };
    events::complete(&events, "workspace.add")?;
    let data = json!({"workspace": name, "member": member_json(&member)});
    let human = format!("{} {} {}", name, member.repo, member.pin);
    Ok(Output::new(data, human))
}

fn list(home: &Home, host: &Host<'_>) -> Result<Output> {
    let workspaces = Workspaces::new(home, host).list()?;
    let rows: Vec<serde_json::Value> = workspaces
        .iter()
        .map(workspace_json)
        .collect::<Result<_>>()?;
    let human = workspaces
        .iter()
        .map(|workspace| {
            format!(
                "{} {} members={} gates={}",
                workspace.name,
                workspace.root.display(),
                workspace.members.len(),
                workspace.gates.len()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(json!({"workspaces": rows}), human))
}

fn status(home: &Home, host: &Host<'_>) -> Result<Output> {
    let statuses = Workspaces::new(home, host).status(None)?;
    let data = json!({"workspaces": statuses});
    let human = statuses
        .iter()
        .map(|status| {
            let members: Vec<String> = status
                .members
                .iter()
                .map(|member| format!("{}@{}", member.repo, member.pin))
                .collect();
            format!("{} members=[{}]", status.name, members.join(","))
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Output::new(data, human))
}

fn remove(home: &Home, host: &Host<'_>, name: &str) -> Result<Output> {
    let events = EventLog::new(home, host);
    events::begin(&events, "workspace.remove")?;
    if let Err(error) = Workspaces::new(home, host).remove(name) {
        events::fail_note(&events, "workspace.remove");
        return Err(error);
    }
    events::complete(&events, "workspace.remove")?;
    Ok(Output::new(
        json!({"name": name, "removed": true}),
        format!("removed {name}"),
    ))
}

fn workspace_from_cwd(
    _home: &Home,
    host: &Host<'_>,
    workspaces: &Workspaces<'_>,
) -> Result<String> {
    let mut dir =
        std::env::current_dir().map_err(|error| Error::from_io("workspace.cwd", error))?;
    loop {
        if host.fs.metadata(&dir.join("xqua.toml")).is_ok() {
            let canonical = host.fs.canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            for registration in workspaces.registry().list()? {
                let root = host
                    .fs
                    .canonicalize(&registration.root)
                    .unwrap_or_else(|_| registration.root.clone());
                if root == canonical {
                    return Ok(registration.name);
                }
            }
            return Err(Error::usage(
                "workspace.not_registered",
                format!(
                    "{} is not a registered workspace root; run `xqua workspace init`",
                    dir.display()
                ),
            ));
        }
        if !dir.pop() {
            break;
        }
    }
    Err(Error::usage(
        "workspace.no_workspace",
        "run inside a registered workspace directory",
    ))
}

fn workspace_json(workspace: &Workspace) -> Result<serde_json::Value> {
    let gates = workspace
        .gates
        .iter()
        .map(|gate| {
            let mut row = json!({
                "name": gate.name,
                "argv": gate.argv,
                "argv_digest": gate.argv_digest,
                "gate_digest": workspace.gate_digest(&gate.name)?,
            });
            if !gate.ro_paths.is_empty() {
                row["ro_paths"] = grants::declared_json(&gate.ro_paths);
            }
            Ok(row)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "name": workspace.name,
        "root": workspace.root.to_string_lossy(),
        "members": workspace.members,
        "gates": gates,
        "required": workspace.required,
    }))
}

fn member_json(member: &Member) -> serde_json::Value {
    json!({"repo": member.repo, "pin": member.pin})
}
