//! `xqua machine` and `xqua connect`: run the GitHub Actions jobs of several
//! organizations on this Mac.
//!
//! Commands that change something need root. Those that change only what the supervisor
//! keeps become its user first. The others read what it last reported.
#![cfg_attr(
    not(unix),
    allow(
        dead_code,
        reason = "these systems refuse the commands before they read them"
    )
)]

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use xqua_os::Result;

use crate::output::Output;

/// `xqua machine` arguments.
#[derive(Args, Debug)]
pub struct MachineArgs {
    #[command(subcommand)]
    pub cmd: MachineCmd,
}

/// `xqua machine` subcommands.
#[derive(Subcommand, Debug)]
pub enum MachineCmd {
    /// Prepare this Mac: users, services, and firewall rules. Run it again after an
    /// upgrade of xqua and after connecting an organization.
    Setup(Agree),
    /// Undo `setup`: delete its users, services, keys, and caches.
    Remove(Agree),
    /// Offer this machine to GitHub, or change its label and its limits.
    Join {
        /// The service that sends the jobs.
        #[arg(long)]
        runner: Runner,
        /// The label of this machine, `mac` unless it has one.
        #[arg(long)]
        pool: Option<String>,
        /// Jobs at the same time, 1 unless it is set.
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
        jobs: Option<u8>,
        /// Minutes after which a running job is stopped, 120 unless it is set.
        #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u32).range(1..=7200))]
        job_minutes: Option<u32>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Show the jobs and organizations of this machine.
    Ls(Json),
    /// Name what keeps this machine from taking jobs. Exits 2 if there is something.
    Check(Json),
    /// Finish the present jobs and take no new ones.
    Drain(Json),
    /// Take jobs again after `drain`.
    Resume(Json),
    /// Disconnect one organization, or all.
    Leave {
        org: Option<String>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Try the clean-up of a blocked slot again.
    Unblock {
        /// The slot as `xqua machine ls` shows it.
        slot: String,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Tools that all jobs can use.
    Tools(ToolsArgs),
    /// launchd runs this: the supervisor.
    #[command(hide = true)]
    Run,
    /// launchd runs this as root: the helper.
    #[command(hide = true)]
    Helper,
    /// launchd runs this as root: it becomes the runner of the job user.
    #[command(hide = true)]
    RunJob { user: String },
    /// The helper runs this as a job user: it detaches a disk image of that user.
    #[command(hide = true)]
    Eject { disk: String },
}

#[derive(Args, Debug)]
pub struct Json {
    /// Print the JSON envelope.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
pub struct Agree {
    /// Do not ask before changing something.
    #[arg(long)]
    yes: bool,
    /// Print the JSON envelope.
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Runner {
    Github,
}

#[derive(Args, Debug)]
pub struct ToolsArgs {
    #[command(subcommand)]
    pub cmd: ToolsCmd,
}

#[derive(Subcommand, Debug)]
pub enum ToolsCmd {
    /// Install a tool.
    Add {
        #[command(subcommand)]
        tool: Tool,
    },
    /// List the installed tools.
    Ls(Json),
}

#[derive(Subcommand, Debug)]
pub enum Tool {
    /// The present stable Rust with clippy and rustfmt. Run it again to update.
    Rust(Json),
    /// A version of Xcode, next to those that are installed.
    Xcode {
        /// The `.xip` archive from developer.apple.com.
        #[arg(long, value_name = "FILE")]
        from: PathBuf,
        /// Accept Apple's license for Xcode without being asked.
        #[arg(long)]
        accept_license: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

/// `xqua connect` arguments.
#[derive(Args, Debug)]
pub struct ConnectArgs {
    #[command(subcommand)]
    pub cmd: ConnectCmd,
}

/// `xqua connect` subcommands.
#[derive(Subcommand, Debug)]
pub enum ConnectCmd {
    /// Connect an organization of GitHub, with a private GitHub App of its own.
    Github {
        org: String,
        /// The runner group of this machine, `Default` unless it is set.
        #[arg(long)]
        group: Option<String>,
        /// Another runner group for jobs of public repositories.
        #[arg(long, value_name = "GROUP")]
        public_group: Option<String>,
        /// Another runner group for jobs of private repositories.
        #[arg(long, value_name = "GROUP")]
        private_group: Option<String>,
        /// Only print the address of the page.
        #[arg(long)]
        no_browser: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl MachineArgs {
    /// The dotted command name for the envelope.
    pub fn command(&self) -> &'static str {
        match &self.cmd {
            MachineCmd::Setup(_) => "machine.setup",
            MachineCmd::Remove(_) => "machine.remove",
            MachineCmd::Join { .. } => "machine.join",
            MachineCmd::Ls(_) => "machine.ls",
            MachineCmd::Check(_) => "machine.check",
            MachineCmd::Drain(_) => "machine.drain",
            MachineCmd::Resume(_) => "machine.resume",
            MachineCmd::Leave { .. } => "machine.leave",
            MachineCmd::Unblock { .. } => "machine.unblock",
            MachineCmd::Tools(tools) => match tools.cmd {
                ToolsCmd::Add { .. } => "machine.tools.add",
                ToolsCmd::Ls(_) => "machine.tools.ls",
            },
            MachineCmd::Run => "machine.run",
            MachineCmd::Helper => "machine.helper",
            MachineCmd::RunJob { .. } => "machine.run-job",
            MachineCmd::Eject { .. } => "machine.eject",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            MachineCmd::Setup(Agree { json, .. })
            | MachineCmd::Remove(Agree { json, .. })
            | MachineCmd::Join { json, .. }
            | MachineCmd::Ls(Json { json })
            | MachineCmd::Check(Json { json })
            | MachineCmd::Drain(Json { json })
            | MachineCmd::Resume(Json { json })
            | MachineCmd::Leave { json, .. }
            | MachineCmd::Unblock { json, .. } => *json,
            MachineCmd::Tools(tools) => match &tools.cmd {
                ToolsCmd::Add {
                    tool: Tool::Rust(Json { json }) | Tool::Xcode { json, .. },
                }
                | ToolsCmd::Ls(Json { json }) => *json,
            },
            MachineCmd::Run
            | MachineCmd::Helper
            | MachineCmd::RunJob { .. }
            | MachineCmd::Eject { .. } => false,
        }
    }
}

impl ConnectArgs {
    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        let ConnectCmd::Github { json, .. } = &self.cmd;
        *json
    }
}

/// Run `xqua machine`. Returns `false` with the output if `check` found something.
pub fn run(args: &MachineArgs, timeout_ns: u64) -> Result<(Output, bool)> {
    xqua_machine::check_system()?;
    imp::run(args, timeout_ns)
}

/// Run `xqua connect`.
pub fn run_connect(args: &ConnectArgs, timeout_ns: u64) -> Result<Output> {
    xqua_machine::check_system()?;
    imp::connect(args, timeout_ns)
}

#[cfg(not(unix))]
mod imp {
    use super::{ConnectArgs, MachineArgs, Output, Result};

    pub fn run(_: &MachineArgs, _: u64) -> Result<(Output, bool)> {
        unreachable!("this system is refused before")
    }

    pub fn connect(_: &ConnectArgs, _: u64) -> Result<Output> {
        unreachable!("this system is refused before")
    }
}

#[cfg(unix)]
mod imp {
    use std::{
        ffi::OsString,
        fmt::Write as _,
        io::{IsTerminal as _, Write as _},
        os::fd::OwnedFd,
        sync::Arc,
        time::Duration,
    };

    use serde_json::json;
    use xqua_home::RealEnv;
    use xqua_machine::{
        Caller, ConnectRequest, Github, Helper, HelperClient, JoinRequest, MachineConfig, Service,
        Status, attention, become_supervisor, caller, eject, given_listener, host_name, join,
        leave, listen, read_status, run_job, run_supervisor, set_drain, unblock,
    };
    use xqua_os::{Error, Host, install_termination_flag, self_exe};

    use super::{
        Agree, ConnectArgs, ConnectCmd, MachineArgs, MachineCmd, Output, Result, Tool, ToolsCmd,
    };
    use crate::open_home;

    /// How long `connect` waits for the administrator in the browser.
    const CONNECT_LIMIT: Duration = Duration::from_secs(10 * 60);

    pub fn run(args: &MachineArgs, timeout_ns: u64) -> Result<(Output, bool)> {
        let output = match &args.cmd {
            MachineCmd::Setup(agree) => setup(agree),
            MachineCmd::Remove(agree) => remove(agree),
            MachineCmd::Join {
                pool,
                jobs,
                job_minutes,
                ..
            } => {
                as_supervisor(None)?;
                let host = Host::real();
                let home = open_home(&host, timeout_ns)?;
                let request = JoinRequest {
                    pool: pool.clone(),
                    jobs: jobs.map(usize::from),
                    job_minutes: *job_minutes,
                };
                let old = xqua_machine::load(&home, &host)?;
                let config = join(&home, &host, &host_name(), &request)?;
                Ok(joined(old.as_ref(), &config))
            }
            MachineCmd::Ls(_) => read_status().map(|status| {
                let human = show(&status, now());
                Output::new(json!(status), human)
            }),
            MachineCmd::Check(_) => {
                let found = attention(&read_status()?, now());
                let ready = found.is_empty();
                let human = if ready {
                    "ready for jobs".to_string()
                } else {
                    let lines = found.iter().map(|f| format!("{}: {}", f.code, f.message));
                    lines.collect::<Vec<_>>().join("\n")
                };
                let data = json!({ "ready": ready, "findings": found });
                return Ok((Output::new(data, human), ready));
            }
            MachineCmd::Drain(_) => drain(true, timeout_ns),
            MachineCmd::Resume(_) => drain(false, timeout_ns),
            MachineCmd::Leave { org, .. } => {
                as_supervisor(None)?;
                let host = Host::real();
                let home = open_home(&host, timeout_ns)?;
                let left = leave(&home, &host, org.as_deref());
                let orgs = match (&left, org) {
                    (Ok(orgs), _) => orgs.clone(),
                    // The caches could not be reached the last time.
                    (Err(error), Some(org)) if error.code == "machine.not_connected" => {
                        vec![org.clone()]
                    }
                    _ => Vec::new(),
                };
                let helper = HelperClient::new();
                let kept: Vec<_> = orgs
                    .iter()
                    .filter_map(|org| Some((org, helper.forget(org).err()?)))
                    .collect();
                if let (Err(_), Some((_, error))) = (&left, kept.first()) {
                    return Err(error.clone());
                }
                left?;
                let mut human = format!("disconnected {}", orgs.join(", "));
                for (org, error) in &kept {
                    let _ = write!(
                        human,
                        "\nThe build caches of {org} are not marked for deletion: {error}. Run \
                         `sudo xqua machine leave {org}` again"
                    );
                }
                for org in &orgs {
                    let _ = write!(human, "\n{}", delete_app(org));
                }
                let kept: Vec<_> = kept.iter().map(|(org, _)| org).collect();
                Ok(Output::new(
                    json!({ "left": orgs, "caches_kept": kept }),
                    human,
                ))
            }
            MachineCmd::Unblock { slot, .. } => {
                as_supervisor(None)?;
                let host = Host::real();
                let home = open_home(&host, timeout_ns)?;
                let user = unblock(&home, &host, &HelperClient::new(), slot)?;
                let human = format!("{slot} is being cleaned; see `xqua machine ls`");
                Ok(Output::new(json!({ "user": user }), human))
            }
            MachineCmd::Tools(tools) => match &tools.cmd {
                ToolsCmd::Ls(_) => read_status().map(|status| {
                    let tools = status.machine.map_or(Vec::new(), |machine| machine.tools);
                    let human = if tools.is_empty() {
                        "no tools; see `xqua machine tools add --help`".to_string()
                    } else {
                        tools.join("\n")
                    };
                    Output::new(json!({ "tools": tools }), human)
                }),
                ToolsCmd::Add { tool } => add_tool(tool),
            },
            MachineCmd::Run => {
                // Before the home of anybody else is opened.
                if caller()? != Caller::Supervisor {
                    let message = "only launchd starts the supervisor";
                    return Err(Error::operational("machine.supervisor", message));
                }
                install_termination_flag();
                let home = open_home(&Host::real(), timeout_ns)?;
                run_supervisor(&home, &log).map(|()| Output::new(json!({}), ""))
            }
            MachineCmd::Helper => {
                install_termination_flag();
                let helper = Arc::new(Helper::open()?);
                helper.serve(&log).map(|()| Output::new(json!({}), ""))
            }
            MachineCmd::RunJob { user } => Err(run_job(user)),
            MachineCmd::Eject { disk } => eject(disk).map(|()| Output::new(json!({}), "")),
        };
        output.map(|output| (output, true))
    }

    /// What `join` did, and what must follow. `old` is what was there before.
    fn joined(old: Option<&MachineConfig>, config: &MachineConfig) -> Output {
        let mut human = format!(
            "{} takes up to {} jobs at the same time, for at most {} minutes each, with the \
             label {}",
            config.name, config.jobs, config.job_minutes, config.pool
        );
        // Every job has a user, and only root can make one.
        let had = old.map_or(Vec::new(), MachineConfig::users);
        let needs_setup = config.users().iter().any(|user| !had.contains(user));
        if config.github.is_empty() {
            human += "\nNext: sudo xqua connect github <ORG>";
        } else if needs_setup {
            human += "\nNext: sudo xqua machine setup, which makes the users for more jobs";
        }
        let data = json!({
            "name": config.name, "pool": config.pool, "jobs": config.jobs,
            "job_minutes": config.job_minutes, "needs_setup": needs_setup,
        });
        Output::new(data, human)
    }

    pub fn connect(args: &ConnectArgs, timeout_ns: u64) -> Result<Output> {
        let ConnectCmd::Github {
            org,
            group,
            public_group,
            private_group,
            no_browser,
            ..
        } = &args.cmd;
        if caller()? == Caller::Root {
            // Only root can open the browser of the administrator. The page answers as
            // soon as the supervisor has the port.
            let listener = listen()?;
            if !no_browser && let Ok(address) = listener.local_addr() {
                Service::real()?.open_page(address);
            }
            as_supervisor(Some(listener.into()))?;
        }
        as_supervisor(None)?;
        let host = Host::real();
        let home = open_home(&host, timeout_ns)?;
        let github = Github::new(&RealEnv, host.clock)?;
        let request = ConnectRequest {
            org: org.clone(),
            group: group.clone(),
            private_group: private_group.clone(),
            public_group: public_group.clone(),
            limit: CONNECT_LIMIT,
        };
        let done = xqua_machine::connect(
            &home,
            &host,
            &github,
            &given_listener()?,
            &request,
            &|line| eprintln!("{line}"),
        )?;
        let mut human = format!("connected {}", done.org);
        if let Some(app) = done.old_app {
            let _ = write!(human, "\nThe App {app} is not used any more. ");
            human += &delete_app(&done.org);
        }
        if !done.other_runners.is_empty() {
            let _ = write!(
                human,
                "\nThese other runners have the same label and can take its jobs: {}",
                done.other_runners.join(", ")
            );
        }
        human += "\nNext: sudo xqua machine setup, which makes the users for its jobs";
        Ok(Output::new(json!(done), human))
    }

    /// Return only as the user of the supervisor. Root becomes it and starts again.
    fn as_supervisor(input: Option<OwnedFd>) -> Result<()> {
        match caller()? {
            Caller::Supervisor => Ok(()),
            Caller::Root => {
                let args: Vec<OsString> = std::env::args_os().skip(1).collect();
                Err(become_supervisor(&args, input))
            }
            Caller::Other => Service::real().map(drop),
        }
    }

    fn setup(agree: &Agree) -> Result<Output> {
        let service = Service::real()?;
        let failed = |error| Error::from_io("machine.setup", error);
        // First, so that an upgrade meanwhile cannot change what is installed.
        let program = self_exe()
            .program()
            .and_then(std::fs::read)
            .map_err(failed)?;
        confirm("This installs or renews", &service.setup_plan()?, agree.yes)?;
        // An interruption must not leave the services ended.
        install_termination_flag();
        service.setup(&program)?;
        let human = "this Mac is set up; see `xqua machine check`";
        Ok(Output::new(json!({ "set_up": true }), human))
    }

    fn remove(agree: &Agree) -> Result<Output> {
        let service = Service::real()?;
        confirm(
            "This removes the machine",
            &service.remove_plan()?,
            agree.yes,
        )?;
        let removed = service.remove()?;
        let mut human = "everything of the machine is removed".to_string();
        for org in &removed.orgs {
            let _ = write!(human, "\n{}", delete_app(org));
        }
        for xcode in &removed.xcodes {
            let _ = write!(human, "\n{} stays", xcode.display());
        }
        for kept in &removed.kept {
            let _ = write!(human, "\n{kept}");
        }
        Ok(Output::new(json!(removed), human))
    }

    fn delete_app(org: &str) -> String {
        format!("Delete its GitHub App at https://github.com/organizations/{org}/settings/apps")
    }

    fn drain(on: bool, timeout_ns: u64) -> Result<Output> {
        as_supervisor(None)?;
        let host = Host::real();
        set_drain(&open_home(&host, timeout_ns)?, &host, on)?;
        let human = if on {
            "present jobs finish, and no new ones start until `sudo xqua machine resume`"
        } else {
            "new jobs start again"
        };
        Ok(Output::new(json!({ "draining": on }), human))
    }

    fn add_tool(tool: &Tool) -> Result<Output> {
        let service = Service::real()?;
        match tool {
            Tool::Rust(_) => {
                install_termination_flag();
                service.add_rust()?;
                let human = "Rust is installed; jobs that start from now on use it";
                Ok(Output::new(json!({ "tool": "rust" }), human))
            }
            Tool::Xcode {
                from,
                accept_license,
                ..
            } => {
                let file = std::path::absolute(from)
                    .map_err(|error| Error::from_io("machine.bad_xcode", error))?;
                let plan = [
                    "Apple's license for Xcode and its SDKs, for all who use this \
                             Mac: https://www.apple.com/legal/sla/"
                        .to_string(),
                ];
                confirm("This accepts", &plan, *accept_license)?;
                let added = service.add_xcode(&file)?;
                let mut human = format!("Xcode {} is at {}", added.version, added.app.display());
                for version in &added.broken {
                    let _ = write!(
                        human,
                        "\nXcode {version} does not work any more next to it; install it again \
                         or delete it"
                    );
                }
                Ok(Output::new(json!(added), human))
            }
        }
    }

    /// Show what happens, and ask unless it is agreed already.
    fn confirm(what: &str, plan: &[String], agreed: bool) -> Result<()> {
        eprintln!("{what}:");
        for line in plan {
            eprintln!("- {line}");
        }
        if agreed {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            let message = "there is no terminal to ask at; see `--help` for the option that \
                           agrees";
            return Err(Error::usage("machine.not_confirmed", message));
        }
        eprint!("Go on? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        let read = std::io::stdin().read_line(&mut answer);
        read.map_err(|error| Error::from_io("machine.not_confirmed", error))?;
        if matches!(answer.trim(), "y" | "Y" | "yes") {
            return Ok(());
        }
        let message = "nothing was changed";
        Err(Error::operational("machine.not_confirmed", message))
    }

    fn now() -> u64 {
        Host::real().clock.wall_ms() / 1000
    }

    /// A line for the log of a service.
    fn log(line: &str) {
        println!("{} {line}", now());
    }

    fn show(status: &Status, now: u64) -> String {
        let mut text = String::new();
        if let Some(machine) = &status.machine {
            let _ = writeln!(
                text,
                "{}: label {}, up to {} jobs, tools: {}",
                machine.name,
                machine.pool,
                machine.jobs,
                match machine.tools.join(", ") {
                    tools if tools.is_empty() => "none".to_string(),
                    tools => tools,
                }
            );
            let _ = writeln!(text, "organizations: {}", machine.orgs.join(", "));
        }
        let report = &status.report;
        if report.jobs.is_empty() {
            text += "no jobs\n";
        }
        for job in &report.jobs {
            let state = format!("{:?}", job.state).to_lowercase();
            let minutes = now.saturating_sub(job.since) / 60;
            let _ = write!(text, "{} {state} for {minutes} min", job.user);
            if let (Some(repo), Some(id)) = (&job.repo, job.job_id) {
                let _ = write!(text, ", job {id} of {repo}");
            }
            if let Some(reason) = &job.reason {
                let _ = write!(text, ": {reason}");
            }
            text.push('\n');
        }
        for org in &report.orgs {
            for refused in &org.refused {
                let _ = writeln!(text, "{}: not taken: {refused}", org.org);
            }
            for (label, repos) in &org.missing {
                let repos = repos.iter().cloned().collect::<Vec<_>>().join(", ");
                let _ = writeln!(text, "{}: this machine lacks {label}, for {repos}", org.org);
            }
        }
        for refusal in &report.refusals {
            let minutes = now.saturating_sub(refusal.at) / 60;
            let _ = write!(text, "{}: refused {minutes} min ago", refusal.org);
            if let (Some(repo), Some(id)) = (&refusal.repo, refusal.job_id) {
                let _ = write!(text, ", job {id} of {repo}");
            }
            let _ = writeln!(text, ": {}", refusal.reason);
        }
        for finding in attention(status, now) {
            let _ = writeln!(text, "{}: {}", finding.code, finding.message);
        }
        text.trim_end().to_string()
    }

    #[cfg(test)]
    mod tests {
        use xqua_machine::{GithubOrg, Refusal, Report};

        use super::*;

        fn config(jobs: usize, orgs: usize) -> MachineConfig {
            let org = |id: u64| GithubOrg {
                org: format!("org{id}"),
                app_id: id,
                installation_id: id,
                group: "Default".to_string(),
                private_group: None,
                public_group: None,
                max_jobs: None,
            };
            MachineConfig {
                id: "0a1b2c3d".to_string(),
                name: "m".to_string(),
                pool: "mini".to_string(),
                jobs,
                job_minutes: 120,
                tools: Vec::new(),
                github: (1..=orgs as u64).map(org).collect(),
            }
        }

        #[test]
        fn join_says_when_setup_must_follow() {
            for (old, new, needed) in [
                (config(1, 1), config(3, 1), true),
                (config(3, 1), config(1, 1), false),
                (config(1, 1), config(1, 1), false),
                (config(1, 0), config(3, 0), false),
            ] {
                let output = joined(Some(&old), &new);
                let what = format!("{} jobs to {}: {}", old.jobs, new.jobs, output.human);
                assert_eq!(output.data["needs_setup"], needed, "{what}");
                assert_eq!(output.human.contains("machine setup"), needed, "{what}");
            }
        }

        #[test]
        fn ls_shows_past_refusals() {
            let refusal = |repo: Option<&str>, id| Refusal {
                org: "org1".to_string(),
                repo: repo.map(String::from),
                job_id: id,
                reason: "it comes from a fork".to_string(),
                at: 1000,
            };
            let status = Status {
                v: 1,
                version: "1".to_string(),
                at: 1300,
                machine: None,
                report: Report {
                    refusals: vec![refusal(Some("org1/r"), Some(7)), refusal(None, None)],
                    ..Report::default()
                },
            };
            let text = show(&status, 1300);
            let first = "org1: refused 5 min ago, job 7 of org1/r: it comes from a fork";
            assert!(text.contains(first), "{text}");
            assert!(text.contains("org1: refused 5 min ago: it"), "{text}");
        }
    }
}
