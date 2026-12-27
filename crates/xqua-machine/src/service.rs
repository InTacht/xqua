//! What an administrator does with a machine: set it up, take it away, add tools, and
//! see what it does. And the two services that `setup` leaves with launchd: the helper,
//! which is root, and the supervisor, which has a user of its own and all keys.
//!
//! Root never writes into the folder of the supervisor. Commands that change something
//! there start as root and then become the supervisor for good, see
//! [`become_supervisor`].

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::File,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::fs::lchown,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_home::{Home, RealEnv};
use xqua_os::{Error, Exec, HeldDir, Host, Result, Tool};

use crate::{
    Finding, Github, HelperClient, JobHost, MachineConfig, Phase, Report, Supervisor,
    check::read_key,
    config::parse_config,
    helper::{Helper, check_closed, known_users},
    host::check_system,
    macos::{
        Account, GROUP, GROUP_ID, HELPER_LABEL, Mac, Places, RealSystem, SUPERVISOR,
        SUPERVISOR_LABEL, System, xml_text,
    },
    refresh_program,
};

#[cfg(test)]
mod tests;
mod xcode;

pub use xcode::AddedXcode;

const VERSION: u32 = 1;
const STATUS: &str = "status.json";
/// Seconds after which an unchanged status is written again.
const STATUS_AGE: u64 = 60;
/// Seconds after which a status says that the supervisor does not work.
const SILENT: u64 = 5 * 60;
/// Longest time until launchd has ended a service.
const STOP_LIMIT: Duration = Duration::from_secs(60);
/// The helper holds many folders open at once, and launchd allows 256 files.
const HELPER_FILES: u32 = 4096;
const MAX_CONFIG: u64 = 1024 * 1024;

/// Who runs this program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Root,
    Supervisor,
    Other,
}

/// Fails on a system that cannot be a machine.
pub fn caller() -> Result<Caller> {
    check_system()?;
    Ok(match xqua_os::user_id() {
        0 => Caller::Root,
        id if id == RealSystem.supervisor().0 => Caller::Supervisor,
        _ => Caller::Other,
    })
}

/// The installation on this Mac. Only root can change it.
pub struct Service {
    system: Arc<dyn System>,
    places: Places,
}

/// What [`Service::remove`] leaves for the administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Removed {
    /// Their GitHub Apps still exist at GitHub.
    pub orgs: Vec<String>,
    /// Versions of Xcode, which stay.
    pub xcodes: Vec<PathBuf>,
    /// What else stays, for people.
    pub kept: Vec<String>,
}

impl Service {
    pub fn real() -> Result<Self> {
        match caller()? {
            Caller::Root => Ok(Self::with(Arc::new(RealSystem), Places::real())),
            _ => Err(needs_root()),
        }
    }

    fn with(system: Arc<dyn System>, places: Places) -> Self {
        Self { system, places }
    }

    fn mac(&self) -> Mac<'_> {
        Mac {
            system: self.system.as_ref(),
            places: &self.places,
        }
    }

    /// What [`Service::setup`] changes, for people.
    pub fn setup_plan(&self) -> Result<Vec<String>> {
        let show = |path: &Path| path.display().to_string();
        let mut plan = vec![
            format!(
                "the user {SUPERVISOR}, which keeps the GitHub keys in {} and never runs a \
                 job; it is neither an administrator nor in the group staff",
                show(&self.places.supervisor)
            ),
            "the group xqua-jobs for all job users".to_string(),
            format!(
                "the program {}, which belongs to root",
                show(&self.places.program())
            ),
            format!(
                "two services in {}, which start with this Mac and need no login: \
                 {HELPER_LABEL} (root) and {SUPERVISOR_LABEL} (as {SUPERVISOR})",
                show(&self.places.services)
            ),
            "firewall rules in memory that keep the user ids 61000 to 61999 out of the local \
             network; the firewall pf is on while the helper runs"
                .to_string(),
        ];
        let known = known_users(&self.places)?;
        let config = self.config()?;
        let wanted = config.iter().flat_map(MachineConfig::users);
        for user in wanted.filter(|user| !known.contains(&user.system_name())) {
            plan.push(format!(
                "the hidden user {} for jobs: {}",
                user.system_name(),
                user.label()
            ));
        }
        Ok(plan)
    }

    /// Install or renew everything, with `program` as the program of the services. Can be
    /// repeated. Running jobs go on.
    pub fn setup(&self, program: &[u8]) -> Result<()> {
        self.pause(|| self.install(program))
    }

    fn install(&self, program: &[u8]) -> Result<()> {
        let failed = |error| Error::from_io("machine.setup", error);
        let mac = self.mac();
        let account = Account::supervisor(&self.places);
        // Before the record, which says that this name and this id are ours.
        mac.check_free(&account)?;
        let (user, group) = self.system.supervisor();
        let archives = self.xqua_home().join("machine/program");
        let helper = self.when_free(|| {
            let system = Arc::clone(&self.system);
            Helper::install_with(system, self.places.clone(), user, &archives)
        })?;
        mac.make_group(SUPERVISOR, account.group)?;
        mac.make_account(&account)?;
        let home = &self.places.supervisor;
        make_dir(home, 0o700)
            .and_then(|()| lchown(home, Some(user), Some(group)))
            .map_err(failed)?;
        let state = &self.places.state;
        HeldDir::open(&state.join("bin"))
            .and_then(|dir| dir.write(OsStr::new("xqua"), program, 0o755))
            .map_err(failed)?;
        if let Some(config) = self.config()? {
            helper.create_users(&config.users())?;
        }
        drop(helper);
        let status = self.places.status();
        make_dir(&status, 0o750)
            .and_then(|()| lchown(&status, Some(user), Some(self.system.admins())))
            .map_err(failed)?;
        // launchd would make it readable for everyone.
        let log = HeldDir::open(state).and_then(|dir| dir.create_new(OsStr::new("helper.log")));
        match log {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(failed(error));
            }
            _ => {}
        }
        let services = HeldDir::open(&self.places.services).map_err(failed)?;
        for (label, text) in self.property_lists() {
            let name = format!("{label}.plist");
            services
                .write(OsStr::new(&name), text.as_bytes(), 0o644)
                .map_err(failed)?;
        }
        Ok(())
    }

    /// What [`Service::remove`] does, for people.
    pub fn remove_plan(&self) -> Result<Vec<String>> {
        let show = |path: &Path| path.display().to_string();
        let mut plan = vec![
            "running jobs are stopped".to_string(),
            "all job users are deleted with their files; macOS may show a dialog that asks \
             whether Terminal may administer this computer, and it must be allowed"
                .to_string(),
            format!(
                "the user {SUPERVISOR}, both services, the firewall rules, the caches and \
                 the installed Rust are deleted"
            ),
            format!(
                "{} and {} are deleted, with the GitHub keys in them",
                show(&self.places.supervisor),
                show(&self.places.state)
            ),
            format!(
                "{} stays: it keeps the ids of the job users, so that no new user gets one \
                 that another user had",
                show(&self.places.ids)
            ),
        ];
        // A damaged file must not keep it from being removed.
        for org in self.config().ok().flatten().iter().flat_map(|c| &c.github) {
            let url = format!("https://github.com/organizations/{}/settings/apps", org.org);
            plan.push(format!(
                "the GitHub App {} stays at GitHub; delete it at {url}",
                org.app_id
            ));
        }
        Ok(plan)
    }

    /// Undo [`Service::setup`]. After an error it can be repeated.
    pub fn remove(&self) -> Result<Removed> {
        let failed = |error| Error::from_io("machine.remove", error);
        let mac = self.mac();
        let is_set_up = self.places.is_set_up();
        // The record goes with the last folder, and before that everything else is gone.
        let folders = [&self.places.supervisor, &self.places.state];
        if !is_set_up && !folders.iter().any(|path| path.exists()) {
            return Err(not_set_up());
        }
        let config = self.config().ok().flatten();
        let orgs = config.map_or(Vec::new(), |config| config.github);
        // First, so that nothing starts again after a restart of the Mac in between.
        let services = HeldDir::open(&self.places.services).map_err(failed)?;
        for label in LABELS {
            let name = format!("{label}.plist");
            services.remove_tree(OsStr::new(&name)).map_err(failed)?;
        }
        self.stop()?;
        let mut kept = Vec::new();
        if is_set_up {
            kept = self.open_helper()?.remove_users()?;
            let account = Account::supervisor(&self.places);
            mac.delete_group(GROUP, GROUP_ID)?;
            mac.delete_user(SUPERVISOR, account.id)?;
            mac.delete_group(SUPERVISOR, account.group)?;
        }
        for path in folders {
            let (dir, name) = split(path).map_err(failed)?;
            dir.remove_tree(name).map_err(failed)?;
        }
        let xcodes = self.places.xcodes().map_err(failed)?;
        Ok(Removed {
            orgs: orgs.into_iter().map(|org| org.org).collect(),
            xcodes: xcodes.into_iter().map(|xcode| xcode.app).collect(),
            kept,
        })
    }

    /// Install Rust for all jobs, or the present version of it.
    pub fn add_rust(&self) -> Result<()> {
        self.check_set_up()?;
        self.pause(|| self.open_helper()?.install_rust())
    }

    /// Open the page of [`crate::connect`] in the browser of the person who used `sudo`,
    /// if this machine has joined. Nothing depends on it, because the address is printed.
    pub fn open_page(&self, address: SocketAddr) {
        let id = |name: &str| std::env::var(name).ok()?.parse::<u32>().ok();
        let (Some(user), Some(group), Ok(Some(_))) =
            (id("SUDO_UID"), id("SUDO_GID"), self.config())
        else {
            return;
        };
        let _ = xqua_os::run_tool(&Tool {
            program: Path::new("/usr/bin/open"),
            args: &[&format!("http://{address}")],
            env: &[("PATH", "/usr/bin:/bin")],
            user: Some((user, group)),
            input: "",
            limit: Duration::from_secs(10),
            interrupt: false,
        });
    }

    fn check_set_up(&self) -> Result<()> {
        if self.places.is_set_up() {
            return Ok(());
        }
        Err(not_set_up())
    }

    /// Do `work` while no service runs, and start them again, also after an error. The
    /// caller turns signals into a flag, so that an interruption is an error too.
    ///
    /// `ceiling: after SIGKILL the services stay ended until the next setup or restart of
    /// the Mac, revisit: when somebody is found to do that`.
    fn pause(&self, work: impl FnOnce() -> Result<()>) -> Result<()> {
        // One can have ended already when the other one does not.
        let result = self.stop().and_then(|()| work());
        let started = self.start();
        result.and(started)
    }

    /// End both services. The runners of jobs are launchd jobs of their own.
    fn stop(&self) -> Result<()> {
        let mac = self.mac();
        for label in LABELS {
            let end = mac.end(STOP_LIMIT);
            while mac.has_service(label)? {
                if self.system.mono_ns() >= end {
                    let message = format!("launchd did not end {label}");
                    return Err(Error::operational("machine.service", message));
                }
                mac.stop_service(label)?;
                self.system.pause(Duration::from_millis(200));
            }
        }
        Ok(())
    }

    /// Start the services that are installed, the helper first.
    fn start(&self) -> Result<()> {
        for label in LABELS.into_iter().rev() {
            let list = self.places.services.join(format!("{label}.plist"));
            if list.exists() && !self.mac().has_service(label)? {
                self.mac().start_service(&list)?;
            }
        }
        Ok(())
    }

    fn open_helper(&self) -> Result<Helper> {
        self.when_free(|| Helper::open_with(Arc::clone(&self.system), self.places.clone()))
    }

    /// Open the helper as soon as the one of launchd has let its lock go.
    fn when_free(&self, open: impl Fn() -> Result<Helper>) -> Result<Helper> {
        let end = self.mac().end(STOP_LIMIT);
        loop {
            match open() {
                Err(error)
                    if error.code == "machine.helper_running" && self.system.mono_ns() < end =>
                {
                    self.system.pause(Duration::from_millis(200));
                }
                result => return result,
            }
        }
    }

    fn xqua_home(&self) -> PathBuf {
        self.places.supervisor.join("xqua")
    }

    /// `machine.toml` of the supervisor. Its user can put anything there, so no link is
    /// followed.
    fn config(&self) -> Result<Option<MachineConfig>> {
        let text = HeldDir::open(&self.xqua_home().join("machine"))
            .and_then(|dir| dir.read_file(OsStr::new("machine.toml"), MAX_CONFIG));
        match text {
            Ok(text) => parse_config(&text).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::from_io("machine.config_read", error)),
        }
    }

    /// The launchd jobs of the services.
    ///
    /// `ceiling: the logs are never shortened, revisit: when one gets large`.
    fn property_lists(&self) -> [(&'static str, String); 2] {
        let helper = format!(
            "  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key>
    <integer>{HELPER_FILES}</integer>
  </dict>
"
        );
        let variables = supervisor_environment(&self.places)
            .into_iter()
            .map(|(key, value)| {
                let value = xml_text(&value);
                format!("    <key>{key}</key>\n    <string>{value}</string>\n")
            })
            .collect::<String>();
        let supervisor = format!(
            "  <key>UserName</key>
  <string>{SUPERVISOR}</string>
  <key>GroupName</key>
  <string>{SUPERVISOR}</string>
  <key>Umask</key>
  <integer>{}</integer>
  <key>EnvironmentVariables</key>
  <dict>
{variables}  </dict>
",
            0o077
        );
        let (state, home) = (&self.places.state, &self.places.supervisor);
        [
            (
                HELPER_LABEL,
                self.property_list(HELPER_LABEL, "helper", &state.join("helper.log"), &helper),
            ),
            (
                SUPERVISOR_LABEL,
                self.property_list(
                    SUPERVISOR_LABEL,
                    "run",
                    &home.join("supervisor.log"),
                    &supervisor,
                ),
            ),
        ]
    }

    fn property_list(&self, label: &str, command: &str, log: &Path, more: &str) -> String {
        let program = xml_text(&self.places.program().display().to_string());
        let log = xml_text(&log.display().to_string());
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>machine</string>
    <string>{command}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
{more}</dict>
</plist>
"#
        )
    }
}

/// In the order in which they are stopped.
const LABELS: [&str; 2] = [SUPERVISOR_LABEL, HELPER_LABEL];

fn supervisor_environment(places: &Places) -> BTreeMap<String, String> {
    let home = &places.supervisor;
    let xqua = home.join("xqua").display().to_string();
    [
        ("HOME", home.display().to_string()),
        ("LANG", "en_US.UTF-8".to_string()),
        ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin".to_string()),
        ("XQUA_HOME", xqua),
    ]
    .map(|(key, value)| (key.to_string(), value))
    .into()
}

fn split(path: &Path) -> io::Result<(HeldDir, &OsStr)> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Ok((HeldDir::open(parent)?, name)),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// Make the folder at `path`, in one that only root can change.
fn make_dir(path: &Path, mode: u32) -> io::Result<()> {
    let (parent, name) = split(path)?;
    let dir = match parent.create_dir(name) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => parent.open_dir(name),
        made => made,
    };
    dir?.set_mode(mode)
}

fn needs_root() -> Error {
    Error::operational("machine.needs_root", "this needs root; run it with `sudo`")
}

fn not_set_up() -> Error {
    let message = "this Mac is not set up; run `sudo xqua machine setup`";
    Error::operational("machine.not_set_up", message)
}

/// Go on as the user of the supervisor, with the installed program and the arguments
/// `args`. It is called as root and returns only after an error. `input` becomes the
/// standard input.
pub fn become_supervisor(args: &[OsString], input: Option<OwnedFd>) -> Error {
    let places = Places::real();
    if !places.is_set_up() {
        return not_set_up();
    }
    let program = places.program();
    let mac = Mac {
        system: &RealSystem,
        places: &places,
    };
    let checked =
        check_closed(&program).and_then(|()| mac.check_account(&Account::supervisor(&places)));
    if let Err(error) = checked {
        return error;
    }
    let error = xqua_os::exec_as(Exec {
        program: &program,
        args,
        env: &supervisor_environment(&places),
        dir: &places.supervisor,
        user: RealSystem.supervisor(),
        input,
    });
    Error::from_io("machine.supervisor", error)
}

/// A port for the browser of the administrator.
pub fn listen() -> Result<TcpListener> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    TcpListener::bind(address).map_err(|error| Error::from_io("machine.connect_page", error))
}

/// The port that [`become_supervisor`] got as input, or a new one.
pub fn given_listener() -> Result<TcpListener> {
    let given = io::stdin().as_fd().try_clone_to_owned();
    match given.map(TcpListener::from) {
        Ok(given) if given.local_addr().is_ok_and(|at| at.ip().is_loopback()) => Ok(given),
        _ => listen(),
    }
}

/// The name of this computer in its settings.
pub fn host_name() -> String {
    let output = xqua_os::run_tool(&Tool {
        program: Path::new("/usr/sbin/scutil"),
        args: &["--get", "LocalHostName"],
        env: &[],
        user: None,
        input: "",
        limit: Duration::from_secs(10),
        interrupt: false,
    });
    output.map_or(String::new(), |output| output.stdout.trim().to_string())
}

/// What the supervisor last said about the machine. It has no secret, but names of
/// repositories, so only administrators can read it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub v: u32,
    /// Of the supervisor.
    pub version: String,
    /// Unix seconds when it was written.
    pub at: u64,
    /// `None` before `machine join`.
    pub machine: Option<MachineInfo>,
    pub report: Report,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineInfo {
    pub name: String,
    pub pool: String,
    pub jobs: usize,
    pub tools: Vec<String>,
    /// The connected organizations.
    pub orgs: Vec<String>,
}

/// The last [`Status`] of this machine.
pub fn read_status() -> Result<Status> {
    check_system()?;
    read_status_at(&Places::real())
}

fn read_status_at(places: &Places) -> Result<Status> {
    if !places.is_set_up() {
        return Err(not_set_up());
    }
    let text = HeldDir::open(&places.status())
        .and_then(|dir| dir.read_file(OsStr::new(STATUS), 16 * 1024 * 1024));
    let text = text.map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => silent("it has not reported yet"),
        io::ErrorKind::PermissionDenied => Error::operational(
            "machine.needs_root",
            "only administrators can see this; run it with `sudo`",
        ),
        _ => Error::from_io("machine.status", error),
    })?;
    let status = serde_json::from_slice(&text).ok();
    status
        .filter(|status: &Status| status.v == VERSION)
        .ok_or_else(|| silent("its last report is of another version"))
}

fn silent(why: &str) -> Error {
    let message = format!("the supervisor does not work or has just started: {why}");
    Error::operational("machine.supervisor_silent", message)
}

/// Everything that needs a person, or keeps this machine from taking jobs.
pub fn attention(status: &Status, now: u64) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut add = |code: &'static str, message: String| {
        found.push(Finding {
            code: code.into(),
            message,
        });
    };
    let age = now.saturating_sub(status.at);
    if age > SILENT {
        let message = format!("the supervisor has not reported for {} minutes", age / 60);
        add("machine.supervisor_silent", message);
    }
    match &status.machine {
        None => add("machine.not_joined", crate::connect::not_joined().message),
        Some(machine) if machine.orgs.is_empty() => add(
            "machine.not_connected",
            "no organization is connected; run `sudo xqua connect github <ORG>` and then \
             `sudo xqua machine setup`"
                .to_string(),
        ),
        Some(_) => {}
    }
    let report = &status.report;
    if report.draining {
        let message = "it takes no new jobs until `sudo xqua machine resume`";
        add("machine.draining", message.to_string());
    }
    found.extend(report.blocked.iter().cloned());
    let problems = report.problems.iter().map(|problem| Finding {
        code: "machine.problem".into(),
        message: problem.clone(),
    });
    found.extend(problems);
    found.extend(report.orgs.iter().filter_map(|org| {
        Some(Finding {
            code: "machine.org_problem".into(),
            message: format!("{}: {}", org.org, org.problem.as_ref()?),
        })
    }));
    found.extend(
        report
            .orgs
            .iter()
            .filter(|org| !org.excluded.is_empty())
            .map(|org| {
                let of = |(what, repos): (&String, &BTreeSet<String>)| {
                    let repos: Vec<_> = repos.iter().map(String::as_str).collect();
                    format!("{}: {what}", repos.join(", "))
                };
                let all: Vec<_> = org.excluded.iter().map(of).collect();
                Finding {
                    code: "machine.repo_excluded".into(),
                    message: all.join("; "),
                }
            }),
    );
    found
}

/// Try the clean-up of a blocked slot again at once. `slot` is its label or the name of
/// its user. Returns that name.
pub fn unblock(home: &Home, host: &Host<'_>, machine: &dyn JobHost, slot: &str) -> Result<String> {
    let status = machine.status()?;
    let config = crate::load(home, host)?;
    let users = config.iter().flat_map(MachineConfig::users);
    let labels = users.map(|user| (user.label(), user.system_name()));
    let name = labels.collect::<BTreeMap<_, _>>().remove(slot);
    let name = name.unwrap_or_else(|| slot.to_string());
    let Some(user) = status.users.get(&name) else {
        let message = format!("{slot:?} is not a slot of this machine; see `xqua machine ls`");
        return Err(Error::usage("machine.unknown_user", message));
    };
    if !matches!(user.phase, Phase::Blocked(_)) {
        let message = format!("{slot} is not blocked");
        return Err(Error::operational("machine.not_blocked", message));
    }
    machine.clean(&name)?;
    Ok(name)
}

/// The supervisor, until this process is asked to end. Its own user must run it, see
/// [`caller`]. `log` gets one line at a time.
pub fn run_supervisor(home: &Home, log: &dyn Fn(&str)) -> Result<()> {
    let _only = only_supervisor(home)?;
    let host = Host::real();
    let github = Github::new(&RealEnv, host.clock)?;
    let machine = HelperClient::new();
    let mut supervisor = Supervisor::new(home, &host, &github, &machine);
    // A download can take minutes, and running jobs need the loop meanwhile. The thread
    // ends with this process.
    let problem = Arc::new(Mutex::new(None));
    let (own, shared) = (home.clone(), Arc::clone(&problem));
    std::thread::spawn(move || keep_program(&own, &shared));
    let program = || lock(&problem).clone();
    let wait = |seconds: u64| {
        for _ in 0..seconds {
            if xqua_os::termination_requested() {
                return false;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        !xqua_os::termination_requested()
    };
    let status = Places::real().status();
    supervise(home, &host, &mut supervisor, &program, &status, log, &wait)
}

/// Hold the lock of the supervisor. It ends with the file or the process.
fn only_supervisor(home: &Home) -> Result<File> {
    let failed = |error| Error::from_io("machine.supervisor", error);
    std::fs::create_dir_all(home.path("machine")).map_err(failed)?;
    let only = File::create(home.path("machine/supervisor.lock")).map_err(failed)?;
    if only.try_lock().is_err() {
        let message = "another supervisor is running on this machine";
        return Err(Error::operational("machine.supervisor_running", message));
    }
    Ok(only)
}

/// Do one round after another while `wait` says so, and tell the administrators in the
/// folder `status`. `program` is the present problem with the runner program.
fn supervise(
    home: &Home,
    host: &Host<'_>,
    supervisor: &mut Supervisor<'_>,
    program: &dyn Fn() -> Option<String>,
    status: &Path,
    log: &dyn Fn(&str),
    wait: &dyn Fn(u64) -> bool,
) -> Result<()> {
    let mut logged: Vec<String> = Vec::new();
    let mut written: Option<Status> = None;
    log(&format!(
        "xqua {} takes care of the jobs in {}",
        env!("CARGO_PKG_VERSION"),
        home.root().display()
    ));
    loop {
        let mut report = supervisor.tick();
        let seconds = std::mem::take(&mut report.wait);
        report.problems.extend(program());
        for note in std::mem::take(&mut report.notes) {
            log(&note);
        }
        let mut new = Status {
            v: VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            at: host.clock.wall_ms() / 1000,
            machine: supervisor.config().map(|config| MachineInfo {
                name: config.name.clone(),
                pool: config.pool.clone(),
                jobs: config.jobs,
                tools: config.tools.clone(),
                orgs: config.github.iter().map(|org| org.org.clone()).collect(),
            }),
            report,
        };
        let mut problems: Vec<_> = attention(&new, new.at)
            .into_iter()
            .map(|finding| finding.message)
            .collect();
        let fresh = written.as_ref().is_some_and(|old| {
            let at = std::mem::replace(&mut new.at, old.at);
            let same = *old == new;
            new.at = at;
            same && at.abs_diff(old.at) < STATUS_AGE
        });
        if !fresh {
            match write_status(status, &new) {
                Ok(()) => written = Some(new),
                Err(error) => problems.push(format!("the status is not written: {error}")),
            }
        }
        for problem in problems.iter().filter(|problem| !logged.contains(problem)) {
            log(problem);
        }
        logged = problems;
        if !wait(seconds) {
            return Ok(());
        }
    }
}

fn write_status(dir: &Path, status: &Status) -> io::Result<()> {
    let text = serde_json::to_vec(status)?;
    // On macOS a new file gets the group of its folder, here that of the administrators.
    HeldDir::open(dir)?.write(OsStr::new(STATUS), &text, 0o640)
}

/// Keep GitHub's runner program up to date for as long as this process runs.
fn keep_program(home: &Home, problem: &Mutex<Option<String>>) {
    let host = Host::real();
    let github = Github::new(&RealEnv, host.clock);
    loop {
        let result = github
            .as_ref()
            .map_err(Error::clone)
            .and_then(|github| refresh(home, &host, github));
        let (found, seconds) = match result {
            // It asks GitHub once a day.
            Ok(true) => (None, 60 * 60),
            Ok(false) => (None, 10),
            Err(error) => (Some(error.to_string()), 5 * 60),
        };
        *lock(problem) = found;
        std::thread::sleep(Duration::from_secs(seconds));
    }
}

/// Look for a new runner program with the first organization whose connection works.
/// Returns `false` if there is none yet.
fn refresh(home: &Home, host: &Host<'_>, github: &Github<'_>) -> Result<bool> {
    let config = crate::load(home, host)?;
    let mut problem = None;
    for org in config.iter().flat_map(|config| &config.github) {
        let done = read_key(home, host, &org.org, org.app_id)
            .and_then(|key| github.installation_token(org, &key))
            .and_then(|token| refresh_program(home, host, github, &token, &org.org));
        match done {
            Ok(_) => return Ok(true),
            Err(error) => problem = Some(error),
        }
    }
    problem.map_or(Ok(false), Err)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
