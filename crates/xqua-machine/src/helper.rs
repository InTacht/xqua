//! The part of xqua that runs as root on a machine. It gives homes to job users, starts
//! runners as them, and removes everything afterwards.
//!
//! It decides nothing about jobs. The supervisor asks through a socket for the six
//! things of [`crate::JobHost`], and nobody else can. The helper keeps its own record of
//! the users that `setup` made. It acts on no other user, takes no path and no program
//! from a request, and builds all paths itself.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::File,
    io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use xqua_os::{
    Error, FileMode, HeldDir, Host, IpcEndpoint, LocalIpcListener, LocalIpcStream, Result,
    atomic_write,
};

use crate::{
    Caches, HostFacts, HostStatus, JobUser, Phase, Source, Tools, Trust, UserIdentity,
    check::hook_script,
    check_read_only, clone_tree,
    config::is_org_name,
    host::check_system,
    macos::{
        Enabled, FIREWALL_AGE, GROUP, GROUP_ID, Holder, JobId, Kept, Mac, Places, RECORD,
        RealSystem, Start, System, take_start,
    },
    program::install_program,
};

mod rust;
#[cfg(test)]
pub(crate) mod tests;
mod wire;

pub use wire::HelperClient;
pub(crate) use wire::Request;
use wire::{Answer, receive_request, send};

const FIREWALL: &str = "firewall.json";
const VERSION: u32 = 1;
/// Folders in the state folder, and who may look into them.
const DIRS: [(&str, u32); 6] = [
    // Has the script and the verdict of each user, which its job reads.
    ("jobs", 0o755),
    ("bin", 0o755),
    ("caches", 0o700),
    // The home that every job starts from.
    ("prepared", 0o700),
    ("program", 0o700),
    ("start", 0o700),
];
/// In the folder of a user in `jobs`.
const HOOK: &str = "job-started.sh";
const VERDICT: &str = "allowed";
const REFUSAL: &str = "refused";
/// Seconds between a failed clean-up and the next try.
const RETRIES: [u64; 3] = [60, 5 * 60, 30 * 60];
/// Seconds between two checks of the network, and after a failed one.
const PROBE_AGE: u64 = 60 * 60;
const PROBE_RETRY: u64 = 60;
/// Seconds between two looks at the addresses of this machine.
const ADDRESS_AGE: u64 = 10;
/// A registration has about 5 KB.
const MAX_REGISTRATION: usize = 48 * 1024;
/// Characters of the reason of a refusal.
const MAX_REASON: usize = 500;

/// What the helper knows. Only root can read or change it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    /// The id of the only user that may ask for something.
    supervisor: u32,
    /// Where the supervisor keeps GitHub's runner program.
    program: PathBuf,
    /// The users that `setup` made, by name.
    users: BTreeMap<String, Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    identity: UserIdentity,
    id: JobId,
    stage: Stage,
    /// Failed clean-ups in a row.
    tries: u32,
    problem: Option<String>,
}

/// Where a user is. It is written before each step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Empty,
    Preparing,
    /// Unix seconds.
    Ready(u64),
    /// A runner was started. launchd knows whether it still runs.
    Started,
    Promoting,
    Cleaning,
    Blocked {
        step: String,
        /// Unix seconds of the next try.
        retry: u64,
    },
}

/// Work that goes on after the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Prepare(String),
    Promote(String),
    Clean(String),
}

impl Work {
    fn name(&self) -> &str {
        match self {
            Work::Prepare(name) | Work::Promote(name) | Work::Clean(name) => name,
        }
    }
}

#[derive(Default)]
struct Network {
    enabled: Option<Enabled>,
    /// The loaded rules, and when they were loaded.
    rules: Option<(String, u64)>,
    /// When the addresses were last read.
    looked_at: u64,
    /// When a check was good, and when the next one is due.
    good_at: Option<u64>,
    probe_at: u64,
    probing: bool,
}

struct State {
    record: Record,
    /// Users with a thread that works on them.
    busy: BTreeSet<String>,
    /// For the log.
    notes: Vec<String>,
}

/// The helper. Only one exists at a time.
pub struct Helper {
    system: Arc<dyn System>,
    places: Places,
    state: Mutex<State>,
    network: Mutex<Network>,
    /// Held while a home is made or a cache is replaced. One at a time, so that a cache
    /// does not change while it is copied.
    copying: Mutex<()>,
    _only: File,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn socket(places: &Places) -> PathBuf {
    places.state.join("helper.sock")
}

impl Helper {
    /// Make the folders and the record of the helper, or give an existing record another
    /// supervisor. `supervisor` is the id of its user and `program` the folder
    /// `machine/program` in its xqua home, without links. No helper may be running.
    ///
    /// The caller installs this program at [`Places::program`].
    pub(crate) fn install_with(
        system: Arc<dyn System>,
        places: Places,
        supervisor: u32,
        program: &Path,
    ) -> Result<Self> {
        if supervisor == 0 || JobId::try_from(supervisor).is_ok() || !program.is_absolute() {
            let message = "the supervisor needs its own user, which is neither root nor a job user";
            return Err(Error::usage("machine.supervisor", message));
        }
        let failed = |error| Error::from_io("machine.helper_state", error);
        let dir = HeldDir::create(&places.state).map_err(failed)?;
        let only = only_helper(&places)?;
        // Jobs reach their script through it.
        dir.set_mode(0o755).map_err(failed)?;
        rust::restore(&dir).map_err(failed)?;
        for (name, mode) in DIRS {
            let made = match dir.create_dir(OsStr::new(name)) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    dir.open_dir(OsStr::new(name))
                }
                made => made,
            };
            made.and_then(|dir| dir.set_mode(mode)).map_err(failed)?;
        }
        let users = match read_record(&places)? {
            Some(record) => record.users,
            None => BTreeMap::new(),
        };
        let record = Record {
            v: VERSION,
            supervisor,
            program: program.to_path_buf(),
            users,
        };
        write_json(&places, RECORD, &record)?;
        let helper = Self::open_locked(system, places, only)?;
        helper.caches().remove_forgotten()?;
        helper.mac().make_group(GROUP, GROUP_ID)?;
        Ok(helper)
    }

    /// The helper that `xqua machine setup` made.
    pub fn open() -> Result<Self> {
        check_system()?;
        let places = Places::real();
        for path in [places.state.as_path(), &places.users, &places.program()] {
            check_closed(path)?;
        }
        Self::open_with(Arc::new(RealSystem), places)
    }

    pub(crate) fn open_with(system: Arc<dyn System>, places: Places) -> Result<Self> {
        let only = only_helper(&places)?;
        Self::open_locked(system, places, only)
    }

    fn open_locked(system: Arc<dyn System>, places: Places, only: File) -> Result<Self> {
        HeldDir::open(&places.state)
            .and_then(|state| rust::restore(&state))
            .map_err(|error| Error::from_io("machine.helper_state", error))?;
        let mut record = read_record(&places)?.ok_or_else(|| {
            let message = "this machine is not set up; run `sudo xqua machine setup`";
            Error::operational("machine.not_set_up", message)
        })?;
        for entry in record.users.values_mut() {
            match entry.stage {
                // Part of a home. `resume` removes it.
                Stage::Preparing => entry.stage = Stage::Cleaning,
                Stage::Promoting => {
                    entry.stage = Stage::Started;
                    entry.problem = Some("the helper was started again".to_string());
                }
                _ => {}
            }
        }
        write_json(&places, RECORD, &record)?;
        let enabled = std::fs::read(places.state.join(FIREWALL)).ok();
        let enabled = enabled.and_then(|text| serde_json::from_slice(&text).ok());
        Ok(Self {
            system,
            places,
            state: Mutex::new(State {
                record,
                busy: BTreeSet::new(),
                notes: Vec::new(),
            }),
            network: Mutex::new(Network {
                enabled,
                ..Network::default()
            }),
            copying: Mutex::new(()),
            _only: only,
        })
    }

    fn mac(&self) -> Mac<'_> {
        Mac {
            system: self.system.as_ref(),
            places: &self.places,
        }
    }

    fn now(&self) -> u64 {
        self.system.wall_ms() / 1000
    }

    /// Create the users of `wanted` that do not exist, and repair the others. For
    /// `setup`. A name that somebody else has is refused.
    pub fn create_users(&self, wanted: &[UserIdentity]) -> Result<()> {
        for identity in wanted {
            check_identity(identity)?;
            let name = identity.system_name();
            let known = {
                let state = lock(&self.state);
                let entry = state.record.users.get(&name);
                entry.map(|entry| (entry.identity.clone(), entry.id))
            };
            let id = match known {
                Some((known, id)) if known == *identity => id,
                Some(_) => return Err(unknown_user(&name)),
                None => {
                    if self.mac().all_users()?.contains_key(&name) {
                        let message = format!("the user {name} exists, and xqua did not make it");
                        return Err(Error::operational("machine.foreign_name", message));
                    }
                    let mut state = lock(&self.state);
                    let known = state.record.users.iter();
                    let known = known
                        .map(|(name, entry)| (name.clone(), entry.id))
                        .collect();
                    let id = self.mac().id_for(&name, &known)?;
                    // First, so that a user that is only half made is known as ours.
                    let entry = Entry {
                        identity: identity.clone(),
                        id,
                        stage: Stage::Empty,
                        tries: 0,
                        problem: None,
                    };
                    state.record.users.insert(name.clone(), entry);
                    self.save(&state)?;
                    id
                }
            };
            self.mac().create_user(identity, id)?;
        }
        Ok(())
    }

    /// The users in the record, by name.
    pub fn users(&self) -> BTreeMap<String, UserIdentity> {
        let state = lock(&self.state);
        let users = state.record.users.iter();
        users
            .map(|(n, e)| (n.clone(), e.identity.clone()))
            .collect()
    }

    /// End everything that all users of the record do, and delete them with their files.
    /// For `remove`. Then take the firewall rules away. Returns what was left alone,
    /// because somebody else has the id of a job user now.
    pub fn remove_users(&self) -> Result<Vec<String>> {
        let mut kept = Vec::new();
        for name in self.users().into_keys() {
            let (id, _) = self.id(&name)?;
            if let Holder::Other(other) = self.mac().holder(&name, id)? {
                kept.push(self.forget_user(&name, id, &other)?);
                continue;
            }
            self.set_stage(&name, Stage::Cleaning)?;
            self.run(Work::Clean(name.clone()));
            let mut state = lock(&self.state);
            let entry = entry(&mut state, &name)?;
            if let Stage::Blocked { step, .. } = &entry.stage {
                let why = entry.problem.as_deref().unwrap_or_default();
                let message = format!("{name} cannot be cleaned: {step}: {why}");
                return Err(Error::operational("machine.clean", message));
            }
            drop(state);
            self.mac().delete_user(&name, id.into())?;
            self.drop_entry(&name)?;
        }
        let mut network = lock(&self.network);
        let enabled = network.enabled.take();
        self.mac().unload_firewall(enabled.as_ref(), &boot())?;
        *network = Network::default();
        self.remove_file(&self.places.state, FIREWALL)?;
        Ok(kept)
    }

    fn drop_entry(&self, name: &str) -> Result<()> {
        let mut state = lock(&self.state);
        state.record.users.remove(name);
        self.save(&state)
    }

    /// Take the user `name` out of the record. The account `other` has its id `id`, so
    /// nothing is done by id: it would be done to that account.
    fn forget_user(&self, name: &str, id: JobId, other: &str) -> Result<String> {
        let id = u32::from(id);
        let mac = self.mac();
        mac.stop_job(name)?;
        let note = if other == name {
            // The account is another one now, and so are its files.
            format!("the user {name} stays, because it does not have its id {id} any more")
        } else {
            let failed = |error| Error::from_io("machine.clean", error);
            mac.remove_home(name).map_err(failed)?;
            mac.delete_user(name, id)?;
            format!(
                "the account {other:?} has the id {id} of the job user {name}; its files and \
                 programs were left alone, also those that a job left outside its home"
            )
        };
        self.remove_job_files(name)?;
        self.drop_entry(name)?;
        Ok(note)
    }

    /// Answer the supervisor until this process is asked to end. Runners go on without
    /// the helper. `log` gets one line at a time.
    pub fn serve(self: &Arc<Self>, log: &dyn Fn(&str)) -> Result<()> {
        let path = socket(&self.places);
        // Of a helper that was killed. Another live one would hold the lock.
        self.remove_file(&self.places.state, "helper.sock")?;
        let supervisor = lock(&self.state).record.supervisor;
        let endpoint = IpcEndpoint::UnixSocket(path);
        let mut listener = LocalIpcListener::bind_for_user(&endpoint, supervisor)
            .map_err(|error| Error::from_io("machine.helper_socket", error))?;
        for work in self.resume() {
            self.spawn(work);
        }
        while !xqua_os::termination_requested() {
            match listener.accept_timeout(Duration::from_secs(1)) {
                Ok(Some(stream)) => self.answer(stream),
                Ok(None) => {}
                Err(error) => {
                    log(&format!("a connection was refused: {error}"));
                    self.system.pause(Duration::from_millis(100));
                }
            }
            self.tick();
            for note in std::mem::take(&mut lock(&self.state).notes) {
                log(&note);
            }
        }
        Ok(())
    }

    fn answer(self: &Arc<Self>, mut stream: LocalIpcStream) {
        let (answer, work) = match receive_request(&mut stream) {
            Ok(request) => self.handle(request).unwrap_or_else(|error| {
                let answer = Answer::Error {
                    code: error.code,
                    message: error.message,
                    exit: error.exit,
                };
                (answer, None)
            }),
            Err(error) => {
                let answer = Answer::Error {
                    code: "machine.bad_request".to_string(),
                    message: error.to_string(),
                    exit: xqua_os::EXIT_USAGE,
                };
                (answer, None)
            }
        };
        if let Some(work) = work {
            self.spawn(work);
        }
        // The supervisor asks for the status if it did not get this.
        let _ = send(&mut stream, &answer);
    }

    fn spawn(self: &Arc<Self>, work: Work) {
        let helper = Arc::clone(self);
        std::thread::spawn(move || helper.run(work));
    }

    /// Do one request. Returns the answer, and the work that goes on after it.
    fn handle(&self, request: Request) -> Result<(Answer, Option<Work>)> {
        let work = match request {
            Request::Status => return Ok((Answer::Status(self.status()?), None)),
            Request::Prepare { user } => self.prepare(&user)?,
            Request::Start {
                name,
                registration,
                xcode,
            } => {
                self.start(&name, registration, xcode.as_deref())?;
                None
            }
            Request::Allow { name } => {
                self.allow(&name)?;
                None
            }
            Request::Refuse { name, reason } => {
                self.refuse(&name, &reason)?;
                None
            }
            Request::Promote { name } => self.promote(&name)?,
            Request::Clean { name } => self.clean(&name)?,
            Request::Forget { org } => {
                self.caches().forget(&org)?;
                None
            }
        };
        Ok((Answer::Done, work))
    }

    fn prepare(&self, user: &UserIdentity) -> Result<Option<Work>> {
        check_identity(user)?;
        let name = user.system_name();
        let mut state = lock(&self.state);
        let entry = entry(&mut state, &name)?;
        if entry.identity != *user {
            return Err(unknown_user(&name));
        }
        if !matches!(entry.stage, Stage::Empty | Stage::Ready(_)) {
            return Err(wrong_stage(&name, entry));
        }
        self.begin(&mut state, Work::Prepare(name), Stage::Preparing)
    }

    fn promote(&self, name: &str) -> Result<Option<Work>> {
        let running = self.mac().jobs()?;
        let mut state = lock(&self.state);
        let entry = entry(&mut state, name)?;
        // A job without a verdict ran no step, so its files are nobody's result.
        if entry.stage != Stage::Started
            || running.get(name) == Some(&true)
            || !self.is_allowed(name)?
        {
            return Err(wrong_stage(name, entry));
        }
        self.begin(
            &mut state,
            Work::Promote(name.to_string()),
            Stage::Promoting,
        )
    }

    fn clean(&self, name: &str) -> Result<Option<Work>> {
        let mut state = lock(&self.state);
        let entry = entry(&mut state, name)?;
        if entry.stage == Stage::Cleaning {
            return Ok(None);
        }
        entry.stage = Stage::Cleaning;
        entry.problem = None;
        // A full disk must not keep a job from being cleaned.
        self.save_or_note(&mut state);
        // The thread that works on this user cleans it when it is done.
        let free = state.busy.insert(name.to_string());
        Ok(free.then(|| Work::Clean(name.to_string())))
    }

    /// Note that `work` is going on, before it begins.
    fn begin(&self, state: &mut State, work: Work, stage: Stage) -> Result<Option<Work>> {
        let name = work.name().to_string();
        if state.busy.contains(&name) {
            let message = format!("{name} is in use");
            return Err(Error::operational("machine.busy", message));
        }
        let entry = entry(state, &name)?;
        let old = std::mem::replace(&mut entry.stage, stage);
        entry.problem = None;
        if let Err(error) = self.save(state) {
            entry_of(state, &name).stage = old;
            return Err(error);
        }
        state.busy.insert(name);
        Ok(Some(work))
    }

    /// Work that an earlier helper did not finish.
    fn resume(&self) -> Vec<Work> {
        let mut state = lock(&self.state);
        let State { record, busy, .. } = &mut *state;
        let users = record.users.iter();
        let open = users.filter(|(_, entry)| entry.stage == Stage::Cleaning);
        open.filter(|(name, _)| busy.insert((*name).clone()))
            .map(|(name, _)| Work::Clean(name.clone()))
            .collect()
    }

    /// Do a request and the work after it.
    #[cfg(test)]
    pub(crate) fn do_now(&self, request: Request) -> Result<()> {
        let (_, work) = self.handle(request)?;
        if let Some(work) = work {
            self.run(work);
        }
        Ok(())
    }

    /// Do `work` to its end, and then the clean-up, if one was asked for or is needed.
    fn run(&self, work: Work) {
        let name = work.name().to_string();
        let mut problem = None;
        match work {
            Work::Prepare(_) => match self.make_home(&name) {
                Ok(()) => {
                    let ready = Stage::Ready(self.now());
                    self.finish(&name, &Stage::Preparing, ready, None);
                }
                Err(error) => {
                    problem = Some(error.to_string());
                    // What is there of the home goes again.
                    self.finish(&name, &Stage::Preparing, Stage::Cleaning, None);
                }
            },
            Work::Promote(_) => {
                let problem = self.keep_caches(&name).err().map(|error| error.to_string());
                self.finish(&name, &Stage::Promoting, Stage::Started, problem);
            }
            Work::Clean(_) => {}
        }
        loop {
            let mut state = lock(&self.state);
            if entry_of(&mut state, &name).stage != Stage::Cleaning {
                state.busy.remove(&name);
                return;
            }
            drop(state);
            self.clean_up(&name, problem.take());
        }
    }

    /// Enter `stage`, unless something else was asked for meanwhile.
    fn finish(&self, name: &str, from: &Stage, stage: Stage, problem: Option<String>) {
        let mut state = lock(&self.state);
        let entry = entry_of(&mut state, name);
        if entry.stage == *from {
            entry.stage = stage;
            entry.problem = problem;
            self.save_or_note(&mut state);
        }
    }

    fn set_stage(&self, name: &str, stage: Stage) -> Result<()> {
        let mut state = lock(&self.state);
        entry(&mut state, name)?.stage = stage;
        self.save(&state)
    }

    fn save(&self, state: &State) -> Result<()> {
        write_json(&self.places, RECORD, &state.record)
    }

    fn save_or_note(&self, state: &mut State) {
        if let Err(error) = self.save(state) {
            state.notes.push(error.to_string());
        }
    }

    fn id(&self, name: &str) -> Result<(JobId, UserIdentity)> {
        let mut state = lock(&self.state);
        let entry = entry(&mut state, name)?;
        Ok((entry.id, entry.identity.clone()))
    }

    /// Make the new home of a user, as root. The user gets it at the very end, so no
    /// process of it can interfere. It has none now anyway.
    fn make_home(&self, name: &str) -> Result<()> {
        let _one = lock(&self.copying);
        let failed = |error| Error::from_io("machine.home", error);
        let (id, identity) = self.id(name)?;
        let mac = self.mac();
        mac.check_user(name, id)?;
        // Of the unused home before this one, if there is one.
        mac.stop(name, id)?;
        mac.wipe(name, id).map_err(|(_, error)| error)?;
        self.remove_job_files(name)?;
        let host = Host::real();
        let (from, supervisor) = {
            let state = lock(&self.state);
            (state.record.program.clone(), state.record.supervisor)
        };
        let to = self.places.state.join("program");
        let program = install_program(&host, &from, supervisor, &to)?;

        let home = self.places.home(name);
        let users = HeldDir::open(&self.places.users).map_err(failed)?;
        let dir = users.create_dir(OsStr::new(name)).map_err(failed)?;
        clone_tree(&self.places.state.join("prepared"), &home)?;
        for folder in ["actions-runner", "tmp"] {
            dir.create_dir(OsStr::new(folder)).map_err(failed)?;
        }
        clone_tree(&program, &home.join("actions-runner"))?;
        self.caches()
            .clone_into(&host, identity.trust, &identity.org, &home)?;
        self.write_hook(name)?;
        mac.check_holder(name, id)?;
        let (user, group) = self.system.owner(id);
        users
            .set_owner(OsStr::new(name), user, group)
            .map_err(failed)
    }

    fn caches(&self) -> Caches {
        Caches::new(self.places.state.join("caches"))
    }

    fn job_dir(&self, name: &str) -> PathBuf {
        self.places.state.join("jobs").join(name)
    }

    /// The script that holds the job of a user back until its verdict.
    fn write_hook(&self, name: &str) -> Result<()> {
        let failed = |error| Error::from_io("machine.hook", error);
        let path = self.job_dir(name);
        let jobs = HeldDir::open(&self.places.state.join("jobs")).map_err(failed)?;
        let dir = jobs.create_dir(OsStr::new(name)).map_err(failed)?;
        let text = hook_script(&path.join(VERDICT), &path.join(REFUSAL), "/bin/sleep");
        dir.write(OsStr::new(HOOK), text.as_bytes(), 0o755)
            .and_then(|()| dir.set_mode(0o755))
            .map_err(failed)
    }

    fn remove_job_files(&self, name: &str) -> Result<()> {
        let removed = HeldDir::open(&self.places.state.join("jobs"))
            .and_then(|jobs| jobs.remove_tree(OsStr::new(name)));
        removed.map_err(|error| Error::from_io("machine.hook", error))?;
        self.remove_file(&self.places.starts(), &format!("{name}.json"))
    }

    fn remove_file(&self, dir: &Path, name: &str) -> Result<()> {
        let removed = HeldDir::open(dir).and_then(|dir| dir.remove_tree(OsStr::new(name)));
        removed.map_err(|error| Error::from_io("machine.helper_state", error))
    }

    fn is_allowed(&self, name: &str) -> Result<bool> {
        let path = self.job_dir(name).join(VERDICT);
        let stat = xqua_os::file_stat(&path);
        let stat = stat.map_err(|error| Error::from_io("machine.hook", error))?;
        Ok(stat.is_some())
    }

    fn start(&self, name: &str, registration: String, xcode: Option<&str>) -> Result<()> {
        let id = {
            let mut state = lock(&self.state);
            let entry = entry(&mut state, name)?;
            match entry.stage {
                Stage::Ready(_) => entry.id,
                _ => return Err(wrong_stage(name, entry)),
            }
        };
        let base64 = |b: u8| b.is_ascii_alphanumeric() || b"+/=-_".contains(&b);
        if registration.is_empty()
            || registration.len() > MAX_REGISTRATION
            || !registration.bytes().all(base64)
        {
            let message = "the registration of the runner is not one";
            return Err(Error::usage("machine.bad_request", message));
        }
        if lock(&self.network).rules.is_none() {
            let message = "the firewall rules for jobs are not loaded";
            return Err(Error::operational("machine.network_open", message));
        }
        let mac = self.mac();
        mac.check_user(name, id)?;
        if self.is_allowed(name)? {
            let message = format!("the home of {name} has a verdict already");
            return Err(Error::invariant("machine.used_home", message));
        }
        // macOS may have started something for this user since its home was made.
        mac.stop(name, id)?;
        let home = self.places.home(name);
        let mut env = self.tools()?.environment(&home, xcode)?;
        let hook = self.job_dir(name).join(HOOK).display().to_string();
        let tmp = home.join("tmp").display().to_string();
        for (key, value) in [
            ("ACTIONS_RUNNER_HOOK_JOB_STARTED", hook),
            // The runner removes it from its environment before it starts a job.
            ("ACTIONS_RUNNER_INPUT_JITCONFIG", registration),
            ("LANG", "en_US.UTF-8".to_string()),
            ("LOGNAME", name.to_string()),
            ("SHELL", "/bin/zsh".to_string()),
            // It goes with the home.
            ("TMPDIR", tmp),
            ("USER", name.to_string()),
        ] {
            env.insert(key.to_string(), value);
        }
        let dir = home.join("actions-runner");
        let start = Start {
            id,
            program: dir.join("run.sh"),
            dir,
            env,
        };
        // Before the start, so that this home never gets a second runner.
        self.set_stage(name, Stage::Started)?;
        mac.start_job(name, &start)
    }

    /// The tools that an administrator installed.
    fn tools(&self) -> Result<Tools> {
        let xcodes = self.places.xcodes();
        let rustup = self.places.state.join("prepared/.cargo/bin/rustup");
        Ok(Tools {
            rust: rustup.is_file(),
            xcodes: xcodes.map_err(|error| Error::from_io("machine.tool_check", error))?,
        })
    }

    fn allow(&self, name: &str) -> Result<()> {
        self.tell(name, VERDICT, b"")
    }

    /// The script prints the reason and still ends no earlier than the runner.
    fn refuse(&self, name: &str, reason: &str) -> Result<()> {
        // One line, so that it can give no other order to the runner.
        let shown = |c: char| if c.is_ascii_graphic() { c } else { ' ' };
        let reason: String = reason.chars().map(shown).take(MAX_REASON).collect();
        let reason = reason.replace('%', "%25");
        let text = format!("::error::xqua: this machine did not accept the job: {reason}\n");
        self.tell(name, REFUSAL, text.as_bytes())
    }

    /// Write the file `what`, which the script of a started runner waits for.
    fn tell(&self, name: &str, what: &str, text: &[u8]) -> Result<()> {
        let mut state = lock(&self.state);
        let entry = entry(&mut state, name)?;
        if entry.stage != Stage::Started {
            return Err(wrong_stage(name, entry));
        }
        let written = HeldDir::open(&self.job_dir(name))
            .and_then(|dir| dir.write(OsStr::new(what), text, 0o644));
        written.map_err(|error| Error::from_io("machine.hook", error))
    }

    fn keep_caches(&self, name: &str) -> Result<()> {
        let (id, identity) = self.id(name)?;
        // From here on nobody changes the home while root reads it.
        self.mac().stop(name, id)?;
        let _one = lock(&self.copying);
        let (owner, _) = self.system.owner(id);
        let home = self.places.home(name);
        self.caches().promote(
            &Host::real(),
            identity.trust,
            &identity.org,
            &home,
            Some(owner),
        )
    }

    /// Remove everything of a user, and note the result. `problem` is why its last work
    /// failed.
    fn clean_up(&self, name: &str, problem: Option<String>) {
        let result = self.try_clean(name);
        let now = self.now();
        let mut state = lock(&self.state);
        let entry = entry_of(&mut state, name);
        let note = match result {
            Ok(Kept { left, closed }) => {
                entry.stage = Stage::Empty;
                entry.tries = 0;
                entry.problem = problem;
                (left + closed > 0).then(|| {
                    format!(
                        "{name}: macOS keeps {left} of its entries in /var/folders, and {closed} \
                         folders of others were not searched"
                    )
                })
            }
            Err((step, error)) => {
                let wait = RETRIES[(entry.tries as usize).min(RETRIES.len() - 1)];
                entry.tries = entry.tries.saturating_add(1);
                entry.problem = Some(error.to_string());
                let note = format!("{name}: clean-up failed: {step}: {error}");
                let retry = now + wait;
                entry.stage = Stage::Blocked { step, retry };
                Some(note)
            }
        };
        state.notes.extend(note);
        self.save_or_note(&mut state);
    }

    fn try_clean(&self, name: &str) -> std::result::Result<Kept, (String, Error)> {
        let step = |step: &str| {
            let step = step.to_string();
            |error| (step, error)
        };
        let (id, _) = self.id(name).map_err(step("record"))?;
        let mac = self.mac();
        mac.stop(name, id).map_err(step("processes"))?;
        self.remove_job_files(name).map_err(step("verdict"))?;
        let kept = mac.wipe(name, id)?;
        // Something could have started from a file that was still there.
        match mac.processes(id).map_err(step("processes"))? {
            0 => Ok(kept),
            n => {
                let message = format!("{n} came back");
                let error = Error::operational("machine.processes_left", message);
                Err(step("processes")(error))
            }
        }
    }

    pub(crate) fn status(&self) -> Result<HostStatus> {
        let running = self.mac().jobs()?;
        let state = lock(&self.state);
        let mut users = BTreeMap::new();
        for (name, entry) in &state.record.users {
            let phase = match &entry.stage {
                Stage::Empty => Phase::Empty,
                Stage::Preparing => Phase::Preparing,
                Stage::Ready(at) => Phase::Ready(*at),
                Stage::Started if running.get(name) == Some(&true) => Phase::Alive,
                Stage::Started => Phase::Ended,
                Stage::Promoting => Phase::Promoting,
                Stage::Cleaning => Phase::Cleaning,
                Stage::Blocked { step, .. } => Phase::Blocked(step.clone()),
            };
            let user = JobUser {
                phase,
                allowed: self.is_allowed(name)?,
                problem: entry.problem.clone(),
            };
            users.insert(name.clone(), user);
        }
        drop(state);
        Ok(HostStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            users,
            facts: HostFacts {
                free_bytes: xqua_os::free_bytes(&self.places.users).ok().flatten(),
                network_checked_at: lock(&self.network).good_at,
                tools_read_only: self.tools_read_only(),
                tools: self.tools().ok().map(|tools| tools.labels()),
            },
        })
    }

    /// Whether no job user can change what all jobs start from.
    fn tools_read_only(&self) -> Option<bool> {
        let state = &self.places.state;
        let own = ["prepared", "program", "jobs", "bin"].map(|name| state.join(name));
        let xcodes = self.places.xcodes().ok()?;
        let apps = xcodes.into_iter().map(|xcode| xcode.app);
        let mut good = true;
        for path in own.into_iter().chain(apps) {
            match check_read_only(Host::real().fs, &path) {
                Ok(()) => {}
                Err(error) if error.code == "machine.tool_writable" => good = false,
                Err(_) => return None,
            }
        }
        Some(good)
    }

    /// What is due without a request: failed clean-ups, the firewall and its check.
    fn tick(self: &Arc<Self>) {
        for work in self.due_retries() {
            self.spawn(work);
        }
        self.keep_firewall();
        if let Some((name, id)) = self.due_probe() {
            let helper = Arc::clone(self);
            std::thread::spawn(move || helper.probe(&name, id));
        }
    }

    fn due_retries(&self) -> Vec<Work> {
        let now = self.now();
        let mut state = lock(&self.state);
        let mut due = Vec::new();
        for (name, entry) in &mut state.record.users {
            if matches!(entry.stage, Stage::Blocked { retry, .. } if retry <= now) {
                entry.stage = Stage::Cleaning;
                due.push(name.clone());
            }
        }
        if !due.is_empty() {
            self.save_or_note(&mut state);
        }
        due.retain(|name| state.busy.insert(name.clone()));
        due.into_iter().map(Work::Clean).collect()
    }

    /// Load the rules when an address changed, and every minute. Without rules nothing
    /// counts as checked.
    pub(crate) fn keep_firewall(&self) {
        let now = self.now();
        let mut network = lock(&self.network);
        if network.rules.is_some() && now.abs_diff(network.looked_at) < ADDRESS_AGE {
            return;
        }
        network.looked_at = now;
        if let Err(error) = self.load_firewall(&mut network, now) {
            network.rules = None;
            network.good_at = None;
            network.probe_at = 0;
            lock(&self.state).notes.push(error.to_string());
        }
    }

    fn load_firewall(&self, network: &mut Network, now: u64) -> Result<()> {
        let mac = self.mac();
        let rules = mac.firewall_rules()?;
        if let Some((old, at)) = &network.rules
            && *old == rules
            && now.abs_diff(*at) < FIREWALL_AGE
        {
            return Ok(());
        }
        let enabled = mac.load_firewall(&rules, network.enabled.as_ref(), &boot())?;
        if network.enabled.as_ref() != Some(&enabled) {
            network.enabled = Some(enabled);
            write_json(&self.places, FIREWALL, &network.enabled)?;
        }
        network.rules = Some((rules, now));
        Ok(())
    }

    /// The user for a check of the network, if one is due. It has no job at the moment.
    fn due_probe(&self) -> Option<(String, JobId)> {
        let now = self.now();
        let state = lock(&self.state);
        let mut users = state.record.users.iter();
        let free = users.find(|(name, entry)| {
            !state.busy.contains(*name) && matches!(entry.stage, Stage::Empty | Stage::Ready(_))
        });
        let (name, entry) = free?;
        let user = (name.clone(), entry.id);
        drop(state);
        let mut network = lock(&self.network);
        if network.probing || network.rules.is_none() || now < network.probe_at {
            return None;
        }
        network.probing = true;
        Some(user)
    }

    fn probe(&self, name: &str, id: JobId) {
        let result = self.mac().probe_network(name, id);
        let now = self.now();
        let mut network = lock(&self.network);
        network.probing = false;
        network.good_at = result.is_ok().then_some(now);
        network.probe_at = now
            + if result.is_ok() {
                PROBE_AGE
            } else {
                PROBE_RETRY
            };
        drop(network);
        if let Err(error) = result {
            lock(&self.state).notes.push(error.to_string());
        }
    }
}

/// Become the runner of the user `name`. launchd starts this as root, see
/// [`crate::RUN_JOB`]. Returns only after an error.
pub fn run_job(name: &str) -> Error {
    let start = check_system().and_then(|()| {
        // It comes from launchd, but it becomes part of a path.
        let hex = name.strip_prefix("xq").unwrap_or("");
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(unknown_user(name));
        }
        take_start(&Places::real().starts(), name)
    });
    match start {
        Ok(start) => {
            let mac = Mac {
                system: &RealSystem,
                places: &Places::real(),
            };
            if let Err(error) = mac.check_holder(name, start.id) {
                return error;
            }
            let user = RealSystem.owner(start.id);
            let error = xqua_os::exec_as(xqua_os::Exec {
                program: &start.program,
                args: &[],
                env: &start.env,
                dir: &start.dir,
                user,
                input: None,
            });
            Error::from_io("machine.start", error)
        }
        Err(error) => error,
    }
}

/// Hold the lock of the helper. It ends with the file or the process.
fn only_helper(places: &Places) -> Result<File> {
    let only = File::create(places.state.join("lock"));
    let only = only.map_err(|error| Error::from_io("machine.helper_state", error))?;
    if only.try_lock().is_err() {
        let message = "another helper is running on this machine";
        return Err(Error::operational("machine.helper_running", message));
    }
    Ok(only)
}

fn boot() -> String {
    xqua_os::boot_id().map_or_else(String::new, |boot| boot.to_string())
}

fn entry<'a>(state: &'a mut State, name: &str) -> Result<&'a mut Entry> {
    let entry = state.record.users.get_mut(name);
    entry.ok_or_else(|| unknown_user(name))
}

/// Like [`entry`] for a name that comes from the record. Only `remove` takes users out
/// of it, and it works alone.
fn entry_of<'a>(state: &'a mut State, name: &str) -> &'a mut Entry {
    let entry = state.record.users.get_mut(name);
    entry.expect("a user of the record")
}

fn unknown_user(name: &str) -> Error {
    let name: String = name.chars().take(40).collect();
    let message = format!("{name:?} is not a job user of this machine");
    Error::invariant("machine.unknown_user", message)
}

fn wrong_stage(name: &str, entry: &Entry) -> Error {
    let message = format!("this cannot be done while {name} is {:?}", entry.stage);
    Error::operational("machine.wrong_phase", message)
}

fn check_identity(user: &UserIdentity) -> Result<()> {
    let good = user.source == Source::Gh
        && user.trust != Trust::Untrusted
        && is_org_name(&user.org)
        && (1..=999).contains(&user.slot);
    if good {
        return Ok(());
    }
    let message = "there is no job user for this source, class, organization and slot";
    Err(Error::invariant("machine.unknown_user", message))
}

/// Fail unless only root can change `path` and what leads to it.
pub(crate) fn check_closed(path: &Path) -> Result<()> {
    for part in path.ancestors() {
        let meta = std::fs::symlink_metadata(part).map_err(|error| {
            let message = format!("{}: {error}", part.display());
            Error::operational("machine.helper_state", message)
        })?;
        if meta.is_symlink() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            let message = format!("others than root can change {}", part.display());
            return Err(Error::invariant("machine.helper_open", message));
        }
    }
    Ok(())
}

/// The names of the users in the record of the helper.
pub(crate) fn known_users(places: &Places) -> Result<BTreeSet<String>> {
    let users = read_record(places)?.map(|record| record.users);
    Ok(users.unwrap_or_default().into_keys().collect())
}

fn read_record(places: &Places) -> Result<Option<Record>> {
    let failed = |why: String| {
        let path = places.state.join(RECORD);
        let message = format!("{}: {why}", path.display());
        Error::operational("machine.helper_state", message)
    };
    let text = match std::fs::read(places.state.join(RECORD)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error.to_string())),
    };
    let record: Record = serde_json::from_slice(&text).map_err(|e| failed(e.to_string()))?;
    let ours = |(name, entry): (&String, &Entry)| *name == entry.identity.system_name();
    if record.v != VERSION || !record.users.iter().all(ours) {
        return Err(failed("it is of another version or damaged".to_string()));
    }
    Ok(Some(record))
}

fn write_json(places: &Places, name: &str, value: &impl Serialize) -> Result<()> {
    let failed = |error| Error::from_io("machine.helper_state", error);
    let text = serde_json::to_vec(value).map_err(|error| failed(error.into()))?;
    let (dir, path) = (&places.state, places.state.join(name));
    let fs = Host::real().fs;
    atomic_write(fs, dir, &path, &text, FileMode::Private).map_err(failed)
}
