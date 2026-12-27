//! What xqua does to users, processes, files and the firewall of a Mac. Everything goes
//! through [`System`], a few small operations, so that the rest is tested on any Unix.
//!
//! Programs are called by their absolute path with a fixed environment. The names in
//! their arguments come from the record of the helper and never from a caller.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
pub(crate) use xqua_os::Mount;
use xqua_os::{Clock, EntryKind, Error, HeldDir, HeldEntry, RealClock, Result, Tool, ToolOutput};

use crate::{UserIdentity, Xcode};

mod firewall;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

pub(crate) use firewall::{Enabled, FIREWALL_AGE};

/// The only group of a job user. It owns nothing.
pub(crate) const GROUP: &str = "xqua-jobs";
pub(crate) const GROUP_ID: u32 = 61000;
/// The user and the group of the supervisor. Its id is outside the range that the
/// firewall rules are for.
pub(crate) const SUPERVISOR: &str = "xqua-supervisor";
pub(crate) const SUPERVISOR_ID: u32 = 60990;
const FIRST_ID: u32 = 61000;
const LAST_ID: u32 = 61999;
/// Groups that no job user may be in: wheel, staff and admin. A member of staff can
/// read the homes of others.
const FORBIDDEN_GROUPS: [&str; 3] = ["0", "20", "80"];

const DSCL: &str = "/usr/bin/dscl";
const DSEDITGROUP: &str = "/usr/sbin/dseditgroup";
const ID: &str = "/usr/bin/id";
const LAUNCHCTL: &str = "/bin/launchctl";
const KILL: &str = "/bin/kill";
const PS: &str = "/bin/ps";
const UMOUNT: &str = "/sbin/umount";
const HDIUTIL: &str = "/usr/bin/hdiutil";
const CRONTAB: &str = "/usr/bin/crontab";
const ATQ: &str = "/usr/bin/atq";
const ATRM: &str = "/usr/bin/atrm";
const IFCONFIG: &str = "/sbin/ifconfig";
const SCUTIL: &str = "/usr/sbin/scutil";
const PFCTL: &str = "/sbin/pfctl";
const NC: &str = "/usr/bin/nc";

pub(crate) const SH: &str = "/bin/sh";
pub(crate) const PKGUTIL: &str = "/usr/sbin/pkgutil";
pub(crate) const CODESIGN: &str = "/usr/bin/codesign";
pub(crate) const SPCTL: &str = "/usr/sbin/spctl";
pub(crate) const PLUTIL: &str = "/usr/bin/plutil";
pub(crate) const CHOWN: &str = "/usr/sbin/chown";
pub(crate) const CHMOD: &str = "/bin/chmod";
pub(crate) const ENV: &str = "/usr/bin/env";

/// The record of the helper, in its state folder.
pub(crate) const RECORD: &str = "record.json";

const ENVIRONMENT: [(&str, &str); 3] = [
    ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
    ("LC_ALL", "C"),
    ("HOME", "/var/empty"),
];
/// What `hdiutil info` says.
#[derive(Deserialize)]
struct Images {
    images: Vec<Image>,
}

#[derive(Deserialize)]
struct Image {
    #[serde(rename = "owner-uid")]
    owner: u32,
    #[serde(rename = "system-entities", default)]
    disks: Vec<Disk>,
}

#[derive(Deserialize)]
struct Disk {
    #[serde(rename = "dev-entry")]
    name: String,
}

/// Every job user that this Mac ever had, with its id. A file that a user left behind
/// somewhere still has its id, so no user with another name may get it: that one would be
/// for another organization or class. And macOS keeps a folder for each user, which only
/// fits if the user has the same id again.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ids {
    users: BTreeMap<String, JobId>,
}
/// Largest size of the file with [`Ids`].
const MAX_IDS: u64 = 1024 * 1024;

/// Longest time for one program.
const CALL_LIMIT: Duration = Duration::from_secs(30);
/// Longest time to end all processes of a user.
const STOP_LIMIT: Duration = Duration::from_secs(60);
/// Longest time until launchd has started a runner.
const START_LIMIT: Duration = Duration::from_secs(15);

/// Start of the names of the launchd jobs of the runners.
const JOB_LABEL: &str = "dev.xqua.machine.job.";
/// The names of the launchd jobs of the two services.
pub(crate) const HELPER_LABEL: &str = "dev.xqua.machine.helper";
pub(crate) const SUPERVISOR_LABEL: &str = "dev.xqua.machine.supervisor";
/// The arguments with which launchd starts the program of the helper for a runner,
/// followed by the name of the user. It must then call [`crate::run_job`].
pub const RUN_JOB: [&str; 2] = ["machine", "run-job"];
/// The arguments with which the helper starts its program as a job user, followed by a
/// disk. It must then call [`eject`].
pub const EJECT: [&str; 2] = ["machine", "eject"];

/// The id of a job user. No other id can be written as one, above all not root's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub(crate) struct JobId(u32);

impl TryFrom<u32> for JobId {
    type Error = String;

    fn try_from(id: u32) -> std::result::Result<Self, String> {
        match id {
            FIRST_ID..=LAST_ID => Ok(Self(id)),
            _ => Err(format!("{id} is not the id of a job user")),
        }
    }
}

impl From<JobId> for u32 {
    fn from(id: JobId) -> u32 {
        id.0
    }
}

/// A program of the system to run.
pub(crate) struct Call<'a> {
    pub(crate) program: &'a str,
    pub(crate) args: &'a [&'a str],
    /// `None`: as root. Otherwise a job user with the id of our record. [`Mac::run`]
    /// looks whether it still has that id.
    pub(crate) user: Option<(&'a str, JobId)>,
    pub(crate) input: &'a str,
    /// Longest time for it.
    pub(crate) limit: Duration,
    /// End it when an administrator interrupts this program.
    pub(crate) interrupt: bool,
}

/// A mounted file system.
#[cfg(not(target_os = "macos"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub(crate) from: String,
    pub(crate) path: PathBuf,
    pub(crate) owner: u32,
}

/// The small operations that need a Mac or root.
pub(crate) trait System: Clock + Send + Sync {
    fn run(&self, call: &Call<'_>) -> io::Result<ToolOutput>;

    /// All mounted file systems.
    fn mounts(&self) -> io::Result<Vec<Mount>>;

    /// The user and the group that own the files of a job user.
    fn owner(&self, id: JobId) -> (u32, u32);

    /// The user and the group of the supervisor.
    fn supervisor(&self) -> (u32, u32);

    /// The group of the administrators.
    fn admins(&self) -> u32;

    /// Open a port at an address of this machine.
    fn listen(&self, address: Ipv4Addr) -> io::Result<TcpListener>;

    fn pause(&self, time: Duration);
}

/// This Mac.
pub(crate) struct RealSystem;

impl Clock for RealSystem {
    fn mono_ns(&self) -> u64 {
        RealClock.mono_ns()
    }

    fn wall_ms(&self) -> u64 {
        RealClock.wall_ms()
    }
}

impl System for RealSystem {
    fn run(&self, call: &Call<'_>) -> io::Result<ToolOutput> {
        xqua_os::run_tool(&Tool {
            program: Path::new(call.program),
            args: call.args,
            env: &ENVIRONMENT,
            user: call.user.map(|(_, id)| (id.0, GROUP_ID)),
            input: call.input,
            limit: call.limit,
            interrupt: call.interrupt,
        })
    }

    fn mounts(&self) -> io::Result<Vec<Mount>> {
        #[cfg(target_os = "macos")]
        return xqua_os::mounts();
        #[cfg(not(target_os = "macos"))]
        Err(io::ErrorKind::Unsupported.into())
    }

    fn owner(&self, id: JobId) -> (u32, u32) {
        (id.0, GROUP_ID)
    }

    fn supervisor(&self) -> (u32, u32) {
        (SUPERVISOR_ID, SUPERVISOR_ID)
    }

    fn admins(&self) -> u32 {
        80
    }

    fn listen(&self, address: Ipv4Addr) -> io::Result<TcpListener> {
        TcpListener::bind(SocketAddr::from((address, 0)))
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// The folders that the helper works in. None of these paths has a link.
#[derive(Clone)]
pub(crate) struct Places {
    /// Everything that the helper keeps.
    pub(crate) state: PathBuf,
    /// Has one home for each user.
    pub(crate) users: PathBuf,
    /// Folders in which every user can write.
    pub(crate) temporary: Vec<PathBuf>,
    /// Has the temporary folders that macOS makes for each user.
    pub(crate) user_folders: PathBuf,
    /// Has a folder for each user, named by the id.
    pub(crate) messages: PathBuf,
    pub(crate) applications: PathBuf,
    /// Has the property lists of the services.
    pub(crate) services: PathBuf,
    /// The home folder of the supervisor.
    pub(crate) supervisor: PathBuf,
    /// The ids that job users have or had. `remove` leaves this file.
    pub(crate) ids: PathBuf,
}

impl Places {
    pub(crate) fn real() -> Self {
        let paths = [
            "/private/tmp",
            "/private/var/tmp",
            "/Users/Shared",
            "/Library/Caches",
        ];
        Self {
            state: PathBuf::from("/private/var/db/xqua-machine"),
            users: PathBuf::from("/Users"),
            temporary: paths.map(PathBuf::from).to_vec(),
            user_folders: PathBuf::from("/private/var/folders"),
            messages: PathBuf::from("/private/var/db/mds/messages"),
            applications: PathBuf::from("/Applications"),
            services: PathBuf::from("/Library/LaunchDaemons"),
            supervisor: PathBuf::from("/private/var/db/xqua-supervisor"),
            ids: PathBuf::from("/private/var/db/xqua-machine-ids.json"),
        }
    }

    pub(crate) fn home(&self, name: &str) -> PathBuf {
        self.users.join(name)
    }

    /// The program of the helper, which `setup` installs.
    pub(crate) fn program(&self) -> PathBuf {
        self.state.join("bin/xqua")
    }

    pub(crate) fn is_set_up(&self) -> bool {
        self.state.join(RECORD).exists()
    }

    /// Where the supervisor tells the administrators what happens.
    pub(crate) fn status(&self) -> PathBuf {
        self.state.join("status")
    }

    /// Has the registrations on their way to a runner. Only root can look into it.
    pub(crate) fn starts(&self) -> PathBuf {
        self.state.join("start")
    }

    /// The installed versions of Xcode, from the names of the apps.
    pub(crate) fn xcodes(&self) -> io::Result<Vec<Xcode>> {
        let names = match std::fs::read_dir(&self.applications) {
            Ok(names) => names,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut found = Vec::new();
        for entry in names {
            let entry = entry?;
            let name = entry.file_name();
            let version = name
                .to_str()
                .and_then(|name| name.strip_prefix("Xcode-")?.strip_suffix(".app"))
                .filter(|v| v.split('.').all(|part| part.parse::<u32>().is_ok()));
            if let Some(version) = version {
                found.push(Xcode {
                    version: version.to_string(),
                    app: entry.path(),
                });
            }
        }
        Ok(found)
    }
}

/// What launchd needs to know to start a runner. It holds the registration.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) id: JobId,
    pub(crate) program: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) env: BTreeMap<String, String>,
}

/// A user as this module makes it: hidden, without a password, and in one group.
pub(crate) struct Account {
    pub(crate) name: String,
    /// For people.
    label: String,
    pub(crate) id: u32,
    pub(crate) group: u32,
    home: PathBuf,
    shell: &'static str,
}

impl Account {
    fn job(identity: &UserIdentity, id: JobId, places: &Places) -> Self {
        let name = identity.system_name();
        Self {
            label: identity.label(),
            id: id.0,
            group: GROUP_ID,
            home: places.home(&name),
            shell: "/bin/zsh",
            name,
        }
    }

    pub(crate) fn supervisor(places: &Places) -> Self {
        Self {
            name: SUPERVISOR.to_string(),
            label: "xqua machine supervisor".to_string(),
            id: SUPERVISOR_ID,
            group: SUPERVISOR_ID,
            home: places.supervisor.clone(),
            // Nobody logs in as it.
            shell: "/usr/bin/false",
        }
    }
}

/// Who has an id of our record now. The record alone does not say it: after `remove`, or
/// by hand, another user can get the id.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// The job user of the record.
    Own,
    /// The job user does not exist, or its creation was interrupted.
    Nobody,
    /// The name of an account that is not ours. It is the name of the job user if that
    /// one has another id now.
    Other(String),
}

/// What a clean-up could not reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Kept {
    /// Entries of the user that macOS does not let go.
    pub(crate) left: u64,
    /// Folders of others that macOS does not let anybody search.
    pub(crate) closed: u64,
}

/// The operations on one Mac.
#[derive(Clone, Copy)]
pub(crate) struct Mac<'a> {
    pub(crate) system: &'a dyn System,
    pub(crate) places: &'a Places,
}

impl Mac<'_> {
    pub(crate) fn run(&self, call: Call<'_>) -> Result<ToolOutput> {
        // As root, `kill -9 -1` would end everything on this Mac.
        if call.program == KILL && call.user.is_none() {
            let message = "processes are ended as their own user only";
            return Err(Error::invariant("machine.kill_as_root", message));
        }
        if let Some((name, id)) = call.user {
            self.check_holder(name, id)?;
        }
        self.system.run(&call).map_err(|error| {
            let message = format!("{}: {error}", call.program);
            Error::operational("machine.host_command", message)
        })
    }

    fn root(&self, program: &'static str, args: &[&str]) -> Result<ToolOutput> {
        self.run(Call {
            program,
            args,
            user: None,
            input: "",
            limit: CALL_LIMIT,
            interrupt: false,
        })
    }

    fn user(&self, name: &str, id: JobId, program: &str, args: &[&str]) -> Result<ToolOutput> {
        self.run(Call {
            program,
            args,
            user: Some((name, id)),
            input: "",
            limit: CALL_LIMIT,
            interrupt: false,
        })
    }

    /// Whether there is a user or a group with this name, also one without an id, which
    /// `dscl` leaves when it is interrupted.
    fn exists(&self, path: &str, name: &str) -> Result<bool> {
        let output = done(DSCL, self.root(DSCL, &[".", "-list", path])?)?;
        Ok(output.stdout.lines().any(|line| line.trim() == name))
    }

    /// The names of all users or groups, with their ids.
    fn ids(&self, path: &str, key: &str) -> Result<BTreeMap<String, i64>> {
        let output = done(DSCL, self.root(DSCL, &[".", "-list", path, key])?)?;
        let lines = output.stdout.lines().filter_map(|line| {
            let (name, id) = line.rsplit_once(char::is_whitespace)?;
            Some((name.trim_end().to_string(), id.parse().ok()?))
        });
        Ok(lines.collect())
    }

    pub(crate) fn all_users(&self) -> Result<BTreeMap<String, i64>> {
        let users = self.ids("/Users", "UniqueID")?;
        if !users.contains_key("root") {
            let message = "macOS did not list its users";
            return Err(Error::operational("machine.host_command", message));
        }
        Ok(users)
    }

    /// Who has the id `id` of the job user `name` at this moment.
    pub(crate) fn holder(&self, name: &str, id: JobId) -> Result<Holder> {
        let users = self.all_users()?;
        let mut others = users.iter().filter(|(other, _)| *other != name);
        if let Some((other, _)) = others.find(|(_, used)| **used == i64::from(id.0)) {
            return Ok(Holder::Other(other.clone()));
        }
        Ok(match users.get(name) {
            None => Holder::Nobody,
            Some(used) if *used == i64::from(id.0) => Holder::Own,
            Some(_) => Holder::Other(name.to_string()),
        })
    }

    /// Whether the job user `name` exists with the id `id`. Everything that is done by id
    /// needs this right before it. It fails if somebody else has the id.
    fn is_own(&self, name: &str, id: JobId) -> Result<bool> {
        match self.holder(name, id)? {
            Holder::Own => Ok(true),
            Holder::Nobody => Ok(false),
            Holder::Other(other) => Err(foreign_id(name, id, &other)),
        }
    }

    pub(crate) fn check_holder(&self, name: &str, id: JobId) -> Result<()> {
        if self.is_own(name, id)? {
            return Ok(());
        }
        let message = format!("the user {name} does not exist; run `sudo xqua machine setup`");
        Err(Error::operational("machine.job_user", message))
    }

    /// The id for the user `name`: the one that it had before, or one that no user ever
    /// had. `known` are the users of the record. It is on the disk when this returns. It
    /// fails if another account has the id now.
    pub(crate) fn id_for(&self, name: &str, known: &BTreeMap<String, JobId>) -> Result<JobId> {
        let failed = |error| {
            let error = Error::from_io("machine.ids", error);
            let path = self.places.ids.display();
            Error::operational("machine.ids", format!("{path}: {error}"))
        };
        let (Some(dir), Some(file)) = (self.places.ids.parent(), self.places.ids.file_name())
        else {
            return Err(failed(io::ErrorKind::InvalidInput.into()));
        };
        let dir = HeldDir::open(dir).map_err(failed)?;
        let mut ids: Ids = match dir.read_file(file, MAX_IDS) {
            Ok(text) => serde_json::from_slice(&text).map_err(|error| failed(error.into()))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ids::default(),
            Err(error) => return Err(failed(error)),
        };
        ids.users
            .extend(known.iter().map(|(n, id)| (n.clone(), *id)));
        let used = self.all_users()?;
        let id = ids.users.get(name).copied().or_else(|| {
            let free = |id: &JobId| {
                !ids.users.values().any(|other| other == id)
                    && !used.values().any(|other| *other == i64::from(id.0))
            };
            (FIRST_ID + 1..=LAST_ID).map(JobId).find(free)
        });
        let id =
            id.ok_or_else(|| Error::operational("machine.no_free_id", "no user id is free"))?;
        let mut others = used.iter().filter(|(other, _)| *other != name);
        if let Some((other, _)) = others.find(|(_, used)| **used == i64::from(id.0)) {
            return Err(foreign_id(name, id, other));
        }
        ids.users.insert(name.to_string(), id);
        let text = serde_json::to_vec(&ids).map_err(|error| failed(error.into()))?;
        dir.write(file, &text, 0o600).map_err(failed)?;
        Ok(id)
    }

    /// Create the group `name` with this id, if it does not exist.
    pub(crate) fn make_group(&self, name: &str, id: u32) -> Result<()> {
        let groups = self.ids("/Groups", "PrimaryGroupID")?;
        let taken = |(other, used): (&String, &i64)| other == name || *used == i64::from(id);
        if groups.get(name) == Some(&i64::from(id)) {
            return Ok(());
        }
        if groups.iter().any(taken) {
            let message = format!("the group {name} or the group id {id} is in use");
            return Err(Error::operational("machine.foreign_name", message));
        }
        let id = id.to_string();
        let args = ["-q", "-o", "create", "-i", &id, name];
        done(DSEDITGROUP, self.root(DSEDITGROUP, &args)?).map(drop)
    }

    /// Delete a group that [`Mac::make_group`] made, if it exists. One with another id
    /// belongs to somebody else and stays.
    pub(crate) fn delete_group(&self, name: &str, id: u32) -> Result<()> {
        if self.ids("/Groups", "PrimaryGroupID")?.get(name) != Some(&i64::from(id)) {
            return Ok(());
        }
        let args = ["-q", "-o", "delete", name];
        done(DSEDITGROUP, self.root(DSEDITGROUP, &args)?).map(drop)
    }

    /// Create the user of `identity`, or set all its properties again. The caller has it
    /// in its record already, so `known` users are ours.
    pub(crate) fn create_user(&self, identity: &UserIdentity, id: JobId) -> Result<()> {
        self.make_account(&Account::job(identity, id, self.places))
    }

    /// Create a user, or set all its properties again. A name or an id that somebody
    /// else has is refused.
    pub(crate) fn make_account(&self, account: &Account) -> Result<()> {
        let Account {
            name,
            label,
            id,
            group,
            home,
            shell,
        } = account;
        self.check_free(account)?;
        let path = format!("/Users/{name}");
        let home = home.display().to_string();
        let (number, group) = (id.to_string(), group.to_string());
        let set = |key: &str, value: &str| {
            let output = self.root(DSCL, &[".", "-create", &path, key, value])?;
            done(&format!("{DSCL} with {key} of {name}"), output).map(drop)
        };
        if !self.exists("/Users", name)? {
            // macOS accepts this one only while it makes the user.
            set("GeneratedUID", &user_uuid(name))?;
        }
        for (key, value) in [
            ("UniqueID", number.as_str()),
            ("PrimaryGroupID", &group),
            ("RealName", label),
            ("UserShell", shell),
            ("NFSHomeDirectory", &home),
            ("IsHidden", "1"),
            ("Password", "*"),
        ] {
            set(key, value)?;
        }
        self.check_account(account)
    }

    /// Fail if somebody else has the name or the id.
    pub(crate) fn check_free(&self, account: &Account) -> Result<()> {
        let Account { name, id, .. } = account;
        for (other, used) in self.all_users()? {
            if (other == *name) != (used == i64::from(*id)) {
                let message = format!(
                    "the account {other:?} has the name {name} or the user id {id}, which xqua \
                     needs"
                );
                return Err(Error::operational("machine.foreign_name", message));
            }
        }
        Ok(())
    }

    /// Fail unless the job user is as [`Mac::create_user`] makes it.
    pub(crate) fn check_user(&self, name: &str, id: JobId) -> Result<()> {
        self.check_holder(name, id)?;
        self.check(name, id.0, GROUP_ID, &self.places.home(name))
    }

    pub(crate) fn check_account(&self, account: &Account) -> Result<()> {
        self.check(&account.name, account.id, account.group, &account.home)
    }

    fn check(&self, name: &str, id: u32, group: u32, home: &Path) -> Result<()> {
        let wrong = |why: &str| {
            let message = format!("the user {name} {why}; run `sudo xqua machine setup` again");
            Error::operational("machine.job_user", message)
        };
        let output = self.root(ID, &["-P", name])?;
        if output.code != Some(0) {
            return Err(wrong("does not exist"));
        }
        let fields: Vec<_> = output.stdout.trim_end().split(':').collect();
        let home = home.display().to_string();
        let own = [name, &id.to_string(), &group.to_string(), &home];
        let found = [0, 2, 3, 8].map(|field| fields.get(field).copied().unwrap_or(""));
        if fields.len() != 10 || found != own {
            return Err(wrong("has another id, group or home"));
        }
        let groups = done(ID, self.root(ID, &["-G", name])?)?.stdout;
        let groups: Vec<_> = groups.split_whitespace().collect();
        if groups.is_empty() || groups.iter().any(|id| FORBIDDEN_GROUPS.contains(id)) {
            return Err(wrong("is in the group wheel, staff or admin"));
        }
        Ok(())
    }

    /// Delete a user of our record that has no process and no home any more. One with
    /// another id belongs to somebody else and stays. macOS allows this only from a
    /// terminal, and can show a dialog.
    pub(crate) fn delete_user(&self, name: &str, id: u32) -> Result<()> {
        // It has no id if its creation was interrupted.
        let known = self.all_users()?.get(name).copied();
        if known.is_some_and(|known| known != i64::from(id)) || !self.exists("/Users", name)? {
            return Ok(());
        }
        let path = format!("/Users/{name}");
        done(DSCL, self.root(DSCL, &[".", "-delete", &path])?)?;
        if self.exists("/Users", name)? {
            let message = format!("macOS did not delete the user {name}");
            return Err(Error::operational("machine.host_command", message));
        }
        Ok(())
    }

    /// The users that have a launchd job for a runner, and whether it is running.
    pub(crate) fn jobs(&self) -> Result<BTreeMap<String, bool>> {
        let output = done(LAUNCHCTL, self.root(LAUNCHCTL, &["list"])?)?;
        let jobs = output.stdout.lines().filter_map(|line| {
            let mut fields = line.split('\t');
            let (pid, name) = (fields.next()?, fields.nth(1)?.strip_prefix(JOB_LABEL)?);
            Some((name.to_string(), pid.parse::<u32>().is_ok()))
        });
        Ok(jobs.collect())
    }

    pub(crate) fn has_service(&self, label: &str) -> Result<bool> {
        let output = done(LAUNCHCTL, self.root(LAUNCHCTL, &["list"])?)?;
        let mut lines = output.stdout.lines();
        Ok(lines.any(|line| line.split('\t').nth(2) == Some(label)))
    }

    /// Ask launchd to end a service. It is gone when [`Mac::has_service`] says so.
    pub(crate) fn stop_service(&self, label: &str) -> Result<()> {
        // It can have ended meanwhile, which is an error for `launchctl`.
        self.root(LAUNCHCTL, &["bootout", &format!("system/{label}")])
            .map(drop)
    }

    /// The same for the runner of the job user `name`.
    pub(crate) fn stop_job(&self, name: &str) -> Result<()> {
        self.stop_service(&format!("{JOB_LABEL}{name}"))
    }

    pub(crate) fn start_service(&self, list: &Path) -> Result<()> {
        let list = list.display().to_string();
        let args = ["bootstrap", "system", &list];
        done(LAUNCHCTL, self.root(LAUNCHCTL, &args)?).map(drop)
    }

    /// Start the runner of a user as its own launchd job, which goes on without the
    /// helper.
    ///
    /// The registration waits in a file that only root can read, and not in the
    /// property list: `launchctl print` shows the environment in it to every user.
    /// launchd starts [`run_job`] as root, which removes that file and then becomes the
    /// job user for good.
    pub(crate) fn start_job(&self, name: &str, start: &Start) -> Result<()> {
        let failed = |error| Error::from_io("machine.start", error);
        let (file, list) = (format!("{name}.json"), format!("{name}.plist"));
        let (file, list) = (OsStr::new(&file), OsStr::new(&list));
        let text = serde_json::to_vec(start).map_err(|error| failed(error.into()))?;
        let dir = HeldDir::open(&self.places.starts()).map_err(failed)?;
        dir.write(file, &text, 0o600).map_err(failed)?;
        let started = (|| {
            let text = property_list(&self.places.program(), name);
            dir.write(list, text.as_bytes(), 0o600).map_err(failed)?;
            let path = self.places.starts().join(list).display().to_string();
            let args = ["bootstrap", "system", &path];
            done(LAUNCHCTL, self.root(LAUNCHCTL, &args)?)?;
            // Its process shows in the list from the moment that the file is gone.
            let end = self.end(START_LIMIT);
            let waits = |entry: &HeldEntry| OsStr::new(&entry.name) == file;
            while dir.entries().map_err(failed)?.iter().any(waits) {
                if self.system.mono_ns() >= end {
                    let message = "launchd did not start the runner";
                    return Err(Error::operational("machine.start", message));
                }
                self.system.pause(Duration::from_millis(50));
            }
            Ok(())
        })();
        let _ = dir.remove_tree(list);
        let removed = dir.remove_tree(file).map_err(failed);
        started.and(removed)
    }

    pub(crate) fn end(&self, limit: Duration) -> u64 {
        let limit = u64::try_from(limit.as_nanos()).unwrap_or(u64::MAX);
        self.system.mono_ns().saturating_add(limit)
    }

    /// End all processes of a user and what could start new ones. Succeeds only when
    /// none is left. If the user does not exist, there must be none.
    pub(crate) fn stop(&self, name: &str, id: JobId) -> Result<()> {
        let end = self.end(STOP_LIMIT);
        let user = format!("user/{}", id.0);
        let mut problem = None;
        loop {
            // Neither exists in most rounds, and only what is left at the end counts.
            let _ = self.stop_job(name);
            if self.is_own(name, id)? {
                let problem_of_user = self.root(LAUNCHCTL, &["bootout", &user]).err();
                self.remove_timers(name, id)?;
                // This also ends what cron started since the last round.
                let killed = self.user(name, id, KILL, &["-9", "-1"]);
                problem = killed.err().or(problem_of_user);
            }
            let left = self.processes(id)?;
            if left == 0 && !self.jobs()?.contains_key(name) {
                return Ok(());
            }
            if self.system.mono_ns() >= end {
                let problem = problem.map(|error| format!(": {error}"));
                let message = format!("{left} still run{}", problem.unwrap_or_default());
                return Err(Error::operational("machine.processes_left", message));
            }
            self.system.pause(Duration::from_millis(200));
        }
    }

    /// Remove the entries for `cron` and `at`.
    fn remove_timers(&self, name: &str, id: JobId) -> Result<()> {
        let table = self.root(CRONTAB, &["-u", name, "-l"])?;
        // It ends with 1 also when it could not look.
        let none = format!("crontab: no crontab for {name}");
        if table.code != Some(1) || table.stderr.trim() != none {
            done(CRONTAB, table)?;
            done(CRONTAB, self.root(CRONTAB, &["-u", name, "-r"])?)?;
        }
        let jobs = self.user(name, id, ATQ, &[])?;
        for line in done(ATQ, jobs)?.stdout.lines() {
            let number = line.split_whitespace().next().unwrap_or("");
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
                done(ATRM, self.user(name, id, ATRM, &[number])?)?;
            }
        }
        Ok(())
    }

    /// How many processes run as this user, or were started by it as another one.
    pub(crate) fn processes(&self, id: JobId) -> Result<usize> {
        // In one option, `ps` would take all that follows the first `=` as a title.
        let args = ["-ax", "-o", "uid=", "-o", "ruid=", "-o", "stat="];
        let output = done(PS, self.root(PS, &args)?)?;
        let number = id.0.to_string();
        let mut root = false;
        let mut count = 0;
        for line in output.stdout.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            let [user, real, stat] = fields[..] else {
                let message = format!("{PS} wrote a line that is not understood: {line:?}");
                return Err(Error::operational("machine.host_command", message));
            };
            root |= user == "0";
            // A process that has ended waits for its parent as `Z`.
            let ended = stat.starts_with('Z');
            count += usize::from(!ended && [user, real].contains(&number.as_str()));
        }
        if !root {
            let message = "macOS did not list its processes";
            return Err(Error::operational("machine.host_command", message));
        }
        Ok(count)
    }

    /// The disks of the images that a user has attached, by image. A service of macOS can
    /// keep them attached after all processes of the user have ended.
    fn images(&self, id: JobId) -> Result<Vec<Vec<String>>> {
        let list = done(HDIUTIL, self.root(HDIUTIL, &["info", "-plist"])?)?.stdout;
        let json = self.run(Call {
            program: PLUTIL,
            args: &["-convert", "json", "-o", "-", "-"],
            user: None,
            input: &list,
            limit: CALL_LIMIT,
            interrupt: false,
        })?;
        let list: Images = serde_json::from_str(&done(PLUTIL, json)?.stdout).map_err(|error| {
            let message = format!("macOS did not list its disk images: {error}");
            Error::operational("machine.host_command", message)
        })?;
        let own = list.images.into_iter().filter(|image| image.owner == id.0);
        let disks = own.map(|image| image.disks.into_iter().map(|disk| disk.name).collect());
        Ok(disks.collect())
    }

    /// Detach what a user without processes has mounted, or say what must be detached by
    /// hand. A mount of anybody else stays, but not in the home of this user or on its
    /// image: it is not known what is in it.
    ///
    /// Root never detaches anything. Names of mounts are not unique, numbers of disks are
    /// used again, and the lists can be old. The user itself does it, and macOS refuses
    /// that for what somebody else has mounted.
    fn unmount(&self, name: &str, id: JobId) -> Result<()> {
        let failed = |message: String| Error::operational("machine.mounts_left", message);
        let foreign = |mount: &Mount| {
            let (path, owner) = (mount.path.display(), mount.owner);
            Err(failed(format!(
                "the user {owner} mounted something; detach it by hand: {path}"
            )))
        };
        let home = self.places.home(name);
        let program = self.places.program().display().to_string();
        let mut tries = 3;
        loop {
            let images = self.images(id)?;
            let mounts = self.system.mounts();
            let mounts = mounts.map_err(|error| Error::from_io("machine.mounts_left", error))?;
            let (own, others): (Vec<_>, Vec<_>) =
                mounts.iter().partition(|mount| mount.owner == id.0);
            let on_image = |mount: &&&Mount| images.iter().flatten().any(|d| *d == mount.from);
            if let Some(mount) = others.iter().find(on_image) {
                return foreign(mount);
            }
            if own.is_empty() && images.is_empty() {
                let inside = others.iter().find(|mount| mount.path.starts_with(&home));
                return inside.map_or(Ok(()), |mount| foreign(mount));
            }
            if tries == 0 {
                let paths = own.iter().map(|mount| mount.path.display().to_string());
                let images = images.iter().filter_map(|disks| disks.first().cloned());
                let left: Vec<_> = paths.chain(images).collect();
                let left = left.join(", ");
                let message = format!("{name} still has volumes; detach them by hand: {left}");
                return Err(failed(message));
            }
            tries -= 1;
            // What stays is seen in the next round. The last mount can lie in another one.
            for path in own.iter().rev().filter_map(|mount| mount.path.to_str()) {
                self.user(name, id, UMOUNT, &["-f", path])?;
            }
            // Not with `hdiutil`: it asks a service, which lets a user of a login session
            // detach the images of others too, and `remove` runs in one.
            for disk in images.iter().flatten().filter(|disk| is_whole(disk)) {
                self.user(name, id, &program, &[EJECT[0], EJECT[1], disk])?;
            }
            self.system.pause(Duration::from_millis(500));
            // These programs can start services of the user.
            self.stop(name, id)?;
        }
    }

    /// Detach the mounts of a user without processes and remove all its files, or name the
    /// step that failed.
    pub(crate) fn wipe(&self, name: &str, id: JobId) -> std::result::Result<Kept, (String, Error)> {
        let step = |what: &str| {
            let what = what.to_string();
            |error: io::Error| (what, Error::from_io("machine.clean", error))
        };
        // Without its user, nothing is known to belong to this id.
        let is_own = || {
            self.is_own(name, id)
                .map_err(|error| ("user".to_string(), error))
        };
        is_own()?;
        let unmounted = self.unmount(name, id);
        unmounted.map_err(|error| ("mounts".to_string(), error))?;
        let (owner, _) = self.system.owner(id);
        self.remove_home(name).map_err(step("home"))?;
        let mut closed = 0;
        for path in &self.places.temporary {
            if !is_own()? {
                return Ok(Kept::default());
            }
            let removed = existing(path).and_then(|dir| match dir {
                Some(dir) => dir.remove_owned(owner),
                None => Ok(0),
            });
            closed += removed.map_err(step(&path.display().to_string()))?;
        }
        if !is_own()? {
            return Ok(Kept::default());
        }
        let left = self.wipe_user_folders(owner);
        let left = left.map_err(step(&self.places.user_folders.display().to_string()))?;
        let messages = existing(&self.places.messages).and_then(|dir| match dir {
            Some(dir) => dir.remove_tree(OsStr::new(&id.0.to_string())),
            None => Ok(()),
        });
        messages.map_err(step(&self.places.messages.display().to_string()))?;
        Ok(Kept { left, closed })
    }

    /// Remove the home of the job user `name`.
    pub(crate) fn remove_home(&self, name: &str) -> io::Result<()> {
        let mut tries = 3;
        loop {
            let users = HeldDir::open(&self.places.users);
            match users.and_then(|users| users.remove_tree(OsStr::new(name))) {
                Err(_) if tries > 0 => tries -= 1,
                result => return result,
            }
            self.system.pause(Duration::from_millis(500));
        }
    }

    /// Empty the folders of a user below `/var/folders`. The folders themselves stay,
    /// because macOS protects them, and with them some entries.
    fn wipe_user_folders(&self, owner: u32) -> io::Result<u64> {
        let mut left = 0;
        let Some(root) = existing(&self.places.user_folders)? else {
            return Ok(0);
        };
        // They have names such as `zz/abc/T`, and only the last one is the user's for sure.
        for first in folders(&root)? {
            for second in folders(&first)? {
                for entry in second.entries()? {
                    if entry.owner != Some(owner) {
                        continue;
                    }
                    let name = OsStr::new(&entry.name);
                    if entry.kind == EntryKind::Dir {
                        left += second.open_dir(name)?.remove_allowed()?;
                    } else {
                        second.remove_tree(name)?;
                    }
                }
            }
        }
        Ok(left)
    }
}

fn foreign_id(name: &str, id: JobId, other: &str) -> Error {
    let id = id.0;
    let message = if other == name {
        format!("the user {name} does not have its id {id} any more")
    } else {
        format!(
            "the account {other:?} has the user id {id}, which belongs to the job user {name}; \
             nothing is done to it. Give that account another id, or delete it if nobody \
             needs it"
        )
    };
    Error::operational("machine.foreign_id", message)
}

/// Whether this is a disk, such as `/dev/disk4`, and not a part of one.
fn is_whole(disk: &str) -> bool {
    let number = disk.strip_prefix("/dev/disk").unwrap_or("");
    !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
}

/// Detach the disk image at `disk`, if the user of this process attached it.
pub fn eject(disk: &str) -> Result<()> {
    let failed = |error| Error::from_io("machine.eject", error);
    if !is_whole(disk) {
        return Err(failed(io::ErrorKind::InvalidInput.into()));
    }
    #[cfg(target_os = "macos")]
    return xqua_os::eject(Path::new(disk)).map_err(failed);
    #[cfg(not(target_os = "macos"))]
    Err(failed(io::ErrorKind::Unsupported.into()))
}

/// `path`, if it exists.
fn existing(path: &Path) -> io::Result<Option<HeldDir>> {
    match HeldDir::open(path) {
        Ok(dir) => Ok(Some(dir)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The folders in `dir`, without those that go away meanwhile.
fn folders(dir: &HeldDir) -> io::Result<Vec<HeldDir>> {
    let entries = dir.entries()?.into_iter();
    let dirs = entries.filter(|entry| entry.kind == EntryKind::Dir);
    dirs.filter_map(|entry| match dir.open_dir(OsStr::new(&entry.name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        result => Some(result),
    })
    .collect()
}

/// Fail unless the program ended well.
pub(crate) fn done(program: &str, output: ToolOutput) -> Result<ToolOutput> {
    if output.code == Some(0) {
        return Ok(output);
    }
    let why = output.stderr.trim();
    let message = format!("{program} failed with {:?}: {why}", output.code);
    Err(Error::operational("machine.host_command", message))
}

/// The id by which macOS knows the user, always the same for one name. So it finds the
/// protected folder of an earlier user with this name again.
fn user_uuid(name: &str) -> String {
    let hash = blake3::derive_key("xqua 2026-12-26 id of a job user on macOS", name.as_bytes());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    // Version 8, for own ways to make one.
    bytes[6] = bytes[6] & 0x0f | 0x80;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = xqua_os::hex(&bytes).to_uppercase();
    let parts = [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ];
    parts.join("-")
}

/// The launchd job of a runner. `ProcessType` and `SessionCreate` are as in GitHub's own
/// one.
fn property_list(program: &Path, name: &str) -> String {
    let args = [&program.display().to_string(), RUN_JOB[0], RUN_JOB[1], name]
        .map(|arg| {
            let arg = xml_text(arg);
            format!("    <string>{arg}</string>\n")
        })
        .concat();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{JOB_LABEL}{name}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>ExitTimeOut</key>
  <integer>2</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>SessionCreate</key>
  <true/>
</dict>
</plist>
"#
    )
}

/// `text` for a property list.
pub(crate) fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;")
}

/// Take the file that [`Mac::start_job`] wrote for the user `name` in the folder
/// `starts`, and remove it.
pub(crate) fn take_start(starts: &Path, name: &str) -> Result<Start> {
    let failed = |error| Error::from_io("machine.start", error);
    let dir = HeldDir::open(starts).map_err(failed)?;
    let file = format!("{name}.json");
    let file = OsStr::new(&file);
    let bytes = dir.read_file(file, 1 << 20).map_err(failed)?;
    dir.remove_file(file).map_err(failed)?;
    // The error of the parser could quote the registration.
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::operational("machine.start", "the file for this runner is damaged"))
}
