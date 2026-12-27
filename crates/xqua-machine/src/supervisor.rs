//! The loop that gives waiting jobs a runner, one [`Supervisor::tick`] after another.
//! It decides, and a [`JobHost`] acts.
//!
//! Every job has a record in `machine/jobs/`, which is written before each step. So a
//! new supervisor knows after a restart which runners it can keep.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use serde::{Deserialize, Serialize};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{
    Finding, Github, GithubOrg, Groups, HostStatus, Jit, JitRequest, JobHost, JobIdentity, JobUser,
    LiveJob, MachineConfig, Phase, Poll, Removal, TakenJob, Token, Trust, Untaken, UserIdentity,
    WaitingJob,
    check::{self, UNTRUSTED, VERDICT_SECS},
    config::change,
    current_program,
    github::mono_seconds,
    may_promote, missing_labels, next_job,
    tools::XCODE,
};

#[cfg(test)]
mod tests;

/// Has the record of each job.
pub(crate) const JOBS: &str = "machine/jobs";
const DRAIN: &str = "machine/drain";
const VERSION: u32 = 1;
/// The longest wait between two rounds, in seconds.
const INTERVAL: u64 = 10;
/// Seconds that a runner waits for a job.
const IDLE_LIMIT: u64 = 5 * 60;
/// Seconds after [`IDLE_LIMIT`] in which GitHub must confirm that a runner has no job.
/// Then it is stopped anyway: no job begins without a verdict.
const REMOVAL_LIMIT: u64 = 2 * 60;
/// Seconds after the start of a job in which it can be allowed. Its script gives up a
/// little later, and a verdict after that would leave it waiting.
const VERDICT_LIMIT: u64 = VERDICT_SECS - 20;
/// The same two limits for [`Supervisor::waited`].
const LAST_VERDICT: i64 = VERDICT_LIMIT as i64;
const GIVEN_UP: i64 = VERDICT_SECS as i64;
/// Seconds in which the runner can send the reason of a refusal to GitHub, before it is
/// stopped.
const REFUSAL_SHOWN: i64 = 10;
/// How many refusals are kept for `xqua machine ls`.
const REFUSALS: usize = 20;
/// Seconds between two searches for left over runners at GitHub.
const SWEEP_AGE: u64 = 60 * 60;
/// Seconds in which GitHub must report the result of an ended job, for its caches.
const RESULT_LIMIT: u64 = 2 * 60;
const PROMOTION_LIMIT: u64 = 30 * 60;
/// Used while there is no readable `machine.toml`.
const JOB_MINUTES: u32 = 120;
/// Longest wait between two rounds of an organization whose runner waits for a verdict.
const URGENT: u64 = 30;
const MAX_ORG_WAIT: u64 = 10 * 60;
const MAX_HOLD: u64 = 40 * 60;
/// Seconds after which a runner group is read again.
const GROUP_AGE: u64 = 10 * 60;
/// Seconds after which an unused home is made anew, because caches, tools and the
/// runner program change.
const HOME_AGE: u64 = 24 * 60 * 60;
/// Seconds between two requests to prepare the same home.
const PREPARE_RETRY: u64 = 60;

/// Where a job is on its way through a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Its runner is being registered.
    Creating,
    /// The runner waits for a job.
    Assigned,
    /// The runner has a job, which waits for its verdict.
    Checking,
    Running,
    /// The job has ended, and its caches are kept if it may do that.
    Promoting,
    Cleaning,
    /// The clean-up failed. Nothing starts in this slot.
    Blocked,
}

/// The record of a job. It holds no secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    v: u32,
    identity: JobIdentity,
    /// The name of its runner at GitHub. It is new for every job, so that an old job
    /// can never be taken for this one.
    runner: String,
    /// Known once the runner is registered.
    runner_id: Option<u64>,
    /// The waiting job for which the runner was started. It can get another one.
    wanted: u64,
    state: State,
    /// Unix seconds when `state` began, for people and the next supervisor.
    since: u64,
    /// The same as [`mono_seconds`], for all limits. The time of day can jump.
    #[serde(skip)]
    entered: i64,
    /// The start of the last look at GitHub at which the runner had no job. Its job is not
    /// older. `None` after a restart.
    #[serde(skip)]
    idle_at: Option<i64>,
    /// When its script was told that the job is refused.
    #[serde(skip)]
    refused_at: Option<i64>,
    taken: Option<TakenJob>,
    /// Whether the host was asked to keep the caches.
    promoted: bool,
    /// Why it is being cleaned.
    reason: Option<String>,
}

/// What is known about a connected organization. All times are [`mono_seconds`].
#[derive(Default)]
struct Org {
    /// With the time when it was read.
    groups: Option<(Groups, u64)>,
    waiting: Vec<WaitingJob>,
    taken: Vec<TakenJob>,
    excluded: BTreeMap<String, BTreeSet<String>>,
    /// The time of the next round.
    next: u64,
    /// Seconds between the last two rounds.
    wait: u64,
    /// Why the last round failed.
    problem: Option<String>,
    /// How many registrations failed in a row, why, and until when none is tried.
    failures: u32,
    failure: Option<String>,
    held_until: u64,
    /// When left over runners were last looked for.
    swept: Option<u64>,
}

pub struct Supervisor<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    github: &'a Github<'a>,
    machine: &'a dyn JobHost,
    /// The last readable one.
    config: Option<MachineConfig>,
    /// By the name of their user.
    jobs: BTreeMap<String, Job>,
    /// By name in lower case.
    orgs: BTreeMap<String, Org>,
    untaken: Vec<Untaken>,
    /// When the host was last asked to prepare the home of a user.
    prepared: BTreeMap<String, u64>,
    /// Whether the records of an earlier supervisor were read.
    adopted: bool,
    refusals: Vec<Refusal>,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// What the machine does at the moment.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Seconds until the next round.
    pub wait: u64,
    pub draining: bool,
    /// Why nothing new starts, if there is an entry.
    pub blocked: Vec<Finding>,
    /// Other things that need attention.
    pub problems: Vec<String>,
    pub jobs: Vec<JobReport>,
    pub orgs: Vec<OrgReport>,
    /// The last jobs that a runner of this machine got and must not run, the newest last.
    pub refusals: Vec<Refusal>,
    /// What happened in this round, for the log.
    pub notes: Vec<String>,
}

/// A job that was ended before its first step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub org: String,
    /// Both are unknown if GitHub did not name the job.
    pub repo: Option<String>,
    pub job_id: Option<u64>,
    pub reason: String,
    /// Unix seconds.
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobReport {
    /// The label of the slot.
    pub user: String,
    /// The label of the job.
    pub job: String,
    pub state: State,
    /// Unix seconds.
    pub since: u64,
    /// The repository and GitHub's number of the job, once it has one.
    pub repo: Option<String>,
    pub job_id: Option<u64>,
    /// Why it is cleaned or blocked.
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OrgReport {
    pub org: String,
    pub problem: Option<String>,
    /// Waiting jobs that no machine of this kind takes, with the reason.
    pub refused: Vec<String>,
    /// Labels that this machine lacks, with the repositories that ask for them.
    pub missing: BTreeMap<String, BTreeSet<String>>,
    /// Repositories of the App that the runner group keeps out, by what to change.
    pub excluded: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> Supervisor<'a> {
    /// Only one supervisor may work on a home at a time. The caller makes sure of it.
    pub fn new(
        home: &'a Home,
        host: &'a Host<'a>,
        github: &'a Github<'a>,
        machine: &'a dyn JobHost,
    ) -> Self {
        Self {
            home,
            host,
            github,
            machine,
            config: None,
            jobs: BTreeMap::new(),
            orgs: BTreeMap::new(),
            untaken: Vec::new(),
            prepared: BTreeMap::new(),
            adopted: false,
            refusals: Vec::new(),
            problems: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// The last readable configuration.
    #[cfg(unix)]
    pub(crate) fn config(&self) -> Option<&MachineConfig> {
        self.config.as_ref()
    }

    /// Look at everything once and do what is due. Call it again after
    /// [`Report::wait`] seconds.
    pub fn tick(&mut self) -> Report {
        self.problems.clear();
        self.notes.clear();
        let draining = self.host.fs.metadata(&self.home.path(DRAIN)).is_ok();
        let blocked = self.round(draining).unwrap_or_else(|error| {
            self.problems.push(error.to_string());
            Vec::new()
        });
        self.report(draining, blocked)
    }

    /// Seconds since a fixed moment, for limits. It is read anew in every step, because
    /// GitHub and the host can take long to answer.
    fn mono(&self) -> i64 {
        mono_seconds(self.host.clock)
    }

    /// The same for everything that is no part of a [`Job`].
    fn now(&self) -> u64 {
        self.mono().unsigned_abs()
    }

    /// Unix seconds, for people and for times that somebody else noted.
    fn wall(&self) -> u64 {
        self.host.clock.wall_ms() / 1000
    }

    fn round(&mut self, draining: bool) -> Result<Vec<Finding>> {
        match crate::load(self.home, self.host) {
            Ok(config) => self.config = config,
            Err(error) => self.problems.push(error.to_string()),
        }
        let status = self.machine.status()?;
        if !self.adopted {
            self.adopt(&status)?;
            self.adopted = true;
        }
        self.note_tools(&status);
        let config = self.config.clone();
        if let Some(config) = &config {
            self.poll(config);
        }
        let minutes = config.as_ref().map_or(JOB_MINUTES, |c| c.job_minutes);
        let names: Vec<_> = self.jobs.keys().cloned().collect();
        for name in names {
            let user = status.users.get(&name);
            // A few steps can follow each other at once.
            loop {
                match self.step(&name, user, draining, minutes) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        self.problems.push(format!("{name}: {error}"));
                        break;
                    }
                }
            }
        }
        let users = config.as_ref().map(MachineConfig::users);
        let users = users.unwrap_or_default();
        let busy = self.clean_unknown(&status, &users);
        let missing: Vec<_> = users
            .iter()
            .filter(|user| !status.users.contains_key(&user.system_name()))
            .map(UserIdentity::label)
            .collect();
        if !missing.is_empty() {
            self.problems.push(format!(
                "job users are missing: {}; run `sudo xqua machine setup`",
                missing.join(", ")
            ));
        }
        let program = current_program(self.home, self.host)?;
        let blocked = check::findings(&status, program.as_ref(), self.wall());
        if let Some(config) = config
            && blocked.is_empty()
            && !draining
        {
            while self.start_next(&config, &users, &status, busy) {}
            self.prepare_next(&users, &status);
        }
        Ok(blocked)
    }

    /// Write the tools that the host has into `machine.toml`, where they become labels.
    fn note_tools(&mut self, status: &HostStatus) {
        let Some(tools) = &status.facts.tools else {
            return;
        };
        if self.config.as_ref().is_none_or(|own| own.tools == *tools) {
            return;
        }
        let changed = change(self.home, self.host, |config| {
            config.tools = tools.clone();
            Ok(())
        });
        match changed {
            Ok(config) => self.config = Some(config),
            Err(error) => self.problems.push(error.to_string()),
        }
    }

    /// Read the records of an earlier supervisor. Runners that still run are kept, all
    /// others are cleaned.
    fn adopt(&mut self, status: &HostStatus) -> Result<()> {
        let dir = self.home.path(JOBS);
        let entries = match self.host.fs.read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(Error::from_io("machine.job_read", error)),
        };
        for entry in entries {
            let path = dir.join(&entry.name);
            let read = self.host.fs.read(&path);
            let bytes = read.map_err(|error| Error::from_io("machine.job_read", error))?;
            let job = serde_json::from_slice::<Job>(&bytes).ok();
            let job = job.filter(|job| {
                let name = format!("{}.json", job.identity.user.system_name());
                job.v == VERSION && name == entry.name
            });
            let Some(mut job) = job else {
                // A runner without a record is cleaned like any unknown one.
                self.notes.push(format!("{} is not a record", entry.name));
                let _ = self.host.fs.remove_file(&path);
                continue;
            };
            let name = job.identity.user.system_name();
            let phase = status.users.get(&name).map(|user| &user.phase);
            let keep = match job.state {
                State::Assigned | State::Checking | State::Running => phase == Some(&Phase::Alive),
                State::Promoting => job.promoted && phase == Some(&Phase::Promoting),
                State::Blocked => true,
                State::Creating | State::Cleaning => false,
            };
            let age = self.wall().saturating_sub(job.since);
            job.entered = self.mono().saturating_sub_unsigned(age);
            if !keep {
                job.state = State::Cleaning;
                job.since = self.wall();
                job.reason
                    .get_or_insert_with(|| "xqua was started again".to_string());
            }
            self.jobs.insert(name, job);
        }
        Ok(())
    }

    /// Ask GitHub about every organization that is due.
    fn poll(&mut self, config: &MachineConfig) {
        let known = |key: &String| config.github.iter().any(|org| org.is(key));
        self.orgs.retain(|key, _| known(key));
        for org in &config.github {
            let key = org.org.to_ascii_lowercase();
            let mut state = self.orgs.remove(&key).unwrap_or_default();
            if state.next <= self.now() {
                let asked = self.mono();
                let result = self.ask(config, org, &mut state);
                let urgent = self.jobs.values().any(|job| {
                    org.is(&job.identity.user.org)
                        && matches!(job.state, State::Assigned | State::Checking)
                });
                match result {
                    Ok(poll) => {
                        state.wait = poll.wait(state.wait, self.wall());
                        if urgent && poll.calls_left > 0 {
                            state.wait = state.wait.min(URGENT);
                        }
                        if poll.calls_left > 0 {
                            self.note_idle(org, &poll.taken, asked);
                            self.sweep(config, org, &mut state);
                        }
                        state.waiting = poll.jobs;
                        state.taken = poll.taken;
                        state.excluded = poll.excluded;
                        state.problem = None;
                    }
                    Err(error) => {
                        let longest = if urgent { URGENT } else { MAX_ORG_WAIT };
                        state.wait = (state.wait * 2).clamp(INTERVAL, longest);
                        state.waiting.clear();
                        state.taken.clear();
                        state.groups = None;
                        state.problem = Some(error.to_string());
                    }
                }
                state.next = self.now() + state.wait;
            }
            self.orgs.insert(key, state);
        }
    }

    /// Note which runners of `org` had no job yet when GitHub was asked at `asked`.
    fn note_idle(&mut self, org: &GithubOrg, taken: &[TakenJob], asked: i64) {
        for job in self.jobs.values_mut() {
            if job.state == State::Assigned
                && org.is(&job.identity.user.org)
                && !taken.iter().any(|taken| taken.runner == job.runner)
            {
                job.idle_at = Some(asked);
            }
        }
    }

    /// Remove runners of this machine at GitHub that have ended and that no record
    /// knows. They are left when GitHub could not be reached at the end of a job.
    fn sweep(&mut self, config: &MachineConfig, org: &GithubOrg, state: &mut Org) {
        let now = self.now();
        if state.swept.is_some_and(|at| now - at < SWEEP_AGE) {
            return;
        }
        state.swept = Some(now);
        let known = |name: &String| self.jobs.values().any(|job| job.runner == *name);
        let result = self.token(&org.org).and_then(|token| {
            for runner in self.github.runners(&token, &org.org)? {
                if runner.status == "offline"
                    && !runner.busy
                    && config.is_own_runner(&runner.name)
                    && !known(&runner.name)
                {
                    self.github.delete_runner(&token, &org.org, runner.id)?;
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            self.notes.push(format!("left over runners: {error}"));
        }
    }

    fn ask(&self, config: &MachineConfig, org: &GithubOrg, state: &mut Org) -> Result<Poll> {
        let now = self.now();
        let token = self.token(&org.org)?;
        let known = state.groups.take();
        let (groups, _) = state.groups.insert(match known {
            Some((groups, at)) if now.saturating_sub(at) < GROUP_AGE => (groups, at),
            _ => (self.github.groups(&token, org)?, now),
        });
        self.github.waiting_jobs(&token, &org.org, groups, config)
    }

    fn token(&self, org: &str) -> Result<Token> {
        let connected = self.config.iter().flat_map(|config| &config.github);
        let Some(entry) = connected.into_iter().find(|entry| entry.is(org)) else {
            return Err(Error::operational(
                "machine.not_connected",
                format!("{org} is not connected to this machine any more"),
            ));
        };
        let key = check::read_key(self.home, self.host, org, entry.app_id)?;
        self.github.installation_token(entry, &key)
    }

    /// Do the next step of one job. Returns whether another one can follow now.
    fn step(
        &mut self,
        name: &str,
        user: Option<&JobUser>,
        draining: bool,
        minutes: u32,
    ) -> Result<bool> {
        let Some(mut job) = self.jobs.get(name).cloned() else {
            return Ok(false);
        };
        let age = u64::try_from(self.mono() - job.entered).unwrap_or(0);
        let phase = match user {
            None => &Phase::Empty,
            Some(user) => &user.phase,
        };
        match phase {
            Phase::Empty => {
                self.finish(name, &job);
                return Ok(false);
            }
            Phase::Blocked(step) if job.state != State::Blocked => {
                let problem = user.and_then(|user| user.problem.as_deref());
                job.reason = Some(blocked(name, step, problem));
                self.force(name, job, State::Blocked);
                return Ok(false);
            }
            _ => {}
        }
        let alive = *phase == Phase::Alive;
        match job.state {
            State::Creating => self.clean(name, job, "it was interrupted"),
            State::Assigned if !alive => {
                self.not_taken(&job);
                self.clean(name, job, "its runner ended without a job");
            }
            State::Assigned => {
                if let Some(taken) = self.taken(&job) {
                    job.taken = Some(taken);
                    self.force(name, job, State::Checking);
                    return Ok(true);
                }
                if age < IDLE_LIMIT && !draining {
                    return Ok(false);
                }
                match self.unregister(&job) {
                    Ok(Removal::Removed) => {
                        if !draining {
                            self.not_taken(&job);
                        }
                        self.clean(name, job, "no job came");
                    }
                    Ok(Removal::Busy) => {
                        // The lists are older than this answer.
                        let key = job.identity.user.org.to_ascii_lowercase();
                        if let Some(org) = self.orgs.get_mut(&key) {
                            org.waiting.clear();
                            org.next = 0;
                        }
                        self.force(name, job, State::Checking);
                        return Ok(false);
                    }
                    _ if age >= IDLE_LIMIT + REMOVAL_LIMIT => {
                        self.not_taken(&job);
                        self.clean(name, job, "GitHub did not remove its runner");
                    }
                    other => return other.map(|_| false),
                }
            }
            State::Checking if !alive => {
                if job.refused_at.is_none() {
                    self.note_refusal(&job, "it ended before its check");
                }
                let reason = job.reason.clone();
                let reason = reason.unwrap_or("it ended before its check".to_string());
                self.clean(name, job, &reason);
            }
            State::Checking if user.is_some_and(|user| user.allowed) => {
                // An earlier supervisor could have allowed it, and its job is running.
                // But if this one did it too late, the script does not go on.
                if job.idle_at.is_some_and(|at| self.mono() - at >= GIVEN_UP) {
                    self.refuse_late(name, job);
                    return Ok(true);
                }
                self.force(name, job, State::Running);
            }
            State::Checking if job.refused_at.is_some() => {
                if job
                    .refused_at
                    .is_some_and(|at| self.mono() - at < REFUSAL_SHOWN)
                {
                    return Ok(false);
                }
                let reason = job.reason.clone().unwrap_or_default();
                self.clean(name, job, &reason);
            }
            State::Checking => {
                let taken = self.taken(&job).or_else(|| job.taken.clone());
                if let Some(taken) = &taken
                    && let Err(why) = check::verdict(&job.identity.user, taken)
                {
                    job.taken = Some(taken.clone());
                    self.note_refusal(&job, &why);
                    let reason = format!("refused {} job {}: {why}", taken.repo, taken.job_id);
                    // The reason in the log of the job is only a help.
                    match self.machine.refuse(name, &why) {
                        Ok(()) => {
                            job.reason = Some(reason);
                            job.refused_at = Some(self.mono());
                            self.jobs.insert(name.to_string(), job);
                            return Ok(false);
                        }
                        Err(error) => self.notes.push(format!("{}: {error}", job.runner)),
                    }
                    self.clean(name, job, &reason);
                    return Ok(true);
                }
                job.taken = taken;
                let Some(waited) = self.waited(&job) else {
                    if age < VERDICT_LIMIT {
                        return Ok(false);
                    }
                    let reason = "GitHub did not say which job it has and since when";
                    self.note_refusal(&job, reason);
                    self.clean(name, job, reason);
                    return Ok(true);
                };
                if waited >= LAST_VERDICT {
                    self.refuse_late(name, job);
                    return Ok(true);
                }
                self.put(name, job.clone())?;
                self.machine.allow(name)?;
                // The answer of the host can have taken long.
                if self.waited(&job).is_none_or(|waited| waited >= GIVEN_UP) {
                    self.refuse_late(name, job);
                    return Ok(true);
                }
                self.force(name, job, State::Running);
                return Ok(false);
            }
            State::Running if alive => {
                if age < u64::from(minutes) * 60 {
                    return Ok(false);
                }
                let reason = format!("it ran longer than {minutes} minutes");
                self.clean(name, job, &reason);
            }
            State::Running => {
                // If this could never be kept, GitHub need not be asked.
                if job
                    .taken
                    .as_ref()
                    .is_some_and(|t| may_promote(t, "success"))
                {
                    self.force(name, job, State::Promoting);
                } else {
                    self.clean(name, job, "it has ended");
                }
            }
            State::Promoting if job.promoted => {
                if *phase == Phase::Promoting && age < PROMOTION_LIMIT {
                    return Ok(false);
                }
                if let Some(problem) = user.and_then(|user| user.problem.as_ref()) {
                    self.notes
                        .push(format!("{}: caches are not kept: {problem}", job.runner));
                }
                self.clean(name, job, "it has ended");
            }
            State::Promoting => match self.result(&job) {
                Ok(Some((taken, result))) if may_promote(&taken, &result) => {
                    job.promoted = true;
                    self.put(name, job)?;
                    self.machine.promote(name)?;
                    return Ok(false);
                }
                Ok(Some(_)) => self.clean(name, job, "it has ended"),
                _ if age >= RESULT_LIMIT => {
                    self.clean(name, job, "GitHub did not report its result");
                }
                other => return other.map(|_| false),
            },
            State::Cleaning => {
                if *phase != Phase::Cleaning {
                    self.machine.clean(name)?;
                }
                return Ok(false);
            }
            State::Blocked => {
                // The host tries again by itself, or an administrator helped.
                if matches!(phase, Phase::Blocked(_) | Phase::Cleaning) {
                    return Ok(false);
                }
                self.clean(name, job, "its slot is free again");
            }
        }
        Ok(true)
    }

    /// Seconds that the job of `job` has waited for its verdict, the longest that is
    /// possible. `None` if GitHub did not say when it began.
    ///
    /// `ceiling: after GitHub could not be reached for longer than LAST_VERDICT, a job that
    /// began at the very end of that time is refused too, revisit: when that is seen`.
    fn waited(&self, job: &Job) -> Option<i64> {
        let by_github = job.taken.as_ref()?.started?;
        let since = job.idle_at.map_or(by_github, |at| at.min(by_github));
        Some(self.mono() - since)
    }

    fn refuse_late(&mut self, name: &str, job: Job) {
        let reason = "the check came too late";
        self.note_refusal(&job, reason);
        self.clean(name, job, reason);
    }

    fn note_refusal(&mut self, job: &Job, reason: &str) {
        if self.refusals.len() == REFUSALS {
            self.refusals.remove(0);
        }
        self.refusals.push(Refusal {
            org: job.identity.user.org.clone(),
            repo: job.taken.as_ref().map(|taken| taken.repo.clone()),
            job_id: job.taken.as_ref().map(|taken| taken.job_id),
            reason: reason.to_string(),
            at: self.wall(),
        });
    }

    /// The job that GitHub shows for the runner of `job`.
    fn taken(&self, job: &Job) -> Option<TakenJob> {
        let org = self.orgs.get(&job.identity.user.org.to_ascii_lowercase())?;
        org.taken.iter().find(|t| t.runner == job.runner).cloned()
    }

    /// The result of an ended job, once GitHub has it.
    fn result(&self, job: &Job) -> Result<Option<(TakenJob, String)>> {
        let Some(taken) = &job.taken else {
            return Ok(None);
        };
        let org = &job.identity.user.org;
        let token = self.token(org)?;
        let result = self
            .github
            .job_result(&token, org, &taken.repo, taken.job_id)?;
        Ok(result.map(|result| (taken.clone(), result)))
    }

    /// Remove the runner of `job` at GitHub, unless it has a job.
    fn unregister(&self, job: &Job) -> Result<Removal> {
        let org = &job.identity.user.org;
        let token = self.token(org)?;
        let id = match job.runner_id {
            Some(id) => Some(id),
            // It may have been registered right before a restart.
            None => {
                let runners = self.github.runners(&token, org)?;
                let own = runners.into_iter().find(|r| r.name == job.runner);
                own.map(|runner| runner.id)
            }
        };
        match id {
            Some(id) => self.github.delete_runner(&token, org, id),
            None => Ok(Removal::Removed),
        }
    }

    /// Let the job that `job` was started for wait before it counts again.
    fn not_taken(&mut self, job: &Job) {
        let now = self.now();
        match self.untaken.iter_mut().find(|u| u.job_id == job.wanted) {
            Some(untaken) => {
                untaken.times = untaken.times.saturating_add(1);
                untaken.last = now;
            }
            None => self.untaken.push(Untaken {
                job_id: job.wanted,
                times: 1,
                last: now,
            }),
        }
        // Later than the longest wait, an entry says nothing.
        self.untaken
            .retain(|u| now.saturating_sub(u.last) < HOME_AGE);
    }

    /// The slot is empty: forget the job.
    fn finish(&mut self, name: &str, job: &Job) {
        // GitHub removes a runner itself after its job.
        if job.taken.is_none()
            && let Err(error) = self.unregister(job)
        {
            self.notes.push(format!("{}: {error}", job.runner));
        }
        self.forget(name);
        self.notes.push(format!("{}: cleaned", job.runner));
    }

    fn forget(&mut self, name: &str) {
        self.jobs.remove(name);
        let removed = self.host.fs.remove_file(&self.record(name));
        if let Err(error) = removed
            && error.kind() != io::ErrorKind::NotFound
        {
            self.problems.push(format!("{name}: {error}"));
        }
    }

    fn record(&self, name: &str) -> std::path::PathBuf {
        self.home.path(JOBS).join(format!("{name}.json"))
    }

    /// Write the record of a job, then use it.
    fn put(&mut self, name: &str, job: Job) -> Result<()> {
        let failed = |error| Error::from_io("machine.job_write", error);
        let text = serde_json::to_vec(&job).map_err(|error| failed(error.into()))?;
        let path = self.record(name);
        let temp = self.home.cas_tmp();
        atomic_write(self.host.fs, &temp, &path, &text, FileMode::Private).map_err(failed)?;
        self.jobs.insert(name.to_string(), job);
        Ok(())
    }

    /// Begin a state also when the record cannot be written. A full disk must not keep a
    /// job from reaching its limits and from being cleaned.
    fn force(&mut self, name: &str, mut job: Job, state: State) {
        job.state = state;
        job.since = self.wall();
        job.entered = self.mono();
        let reason = job.reason.iter().map(|reason| format!(": {reason}"));
        let reason: String = reason.collect();
        self.notes
            .push(format!("{}: {state:?}{reason}", job.runner));
        if let Err(error) = self.put(name, job.clone()) {
            self.problems.push(format!("{name}: {error}"));
            self.jobs.insert(name.to_string(), job);
        }
    }

    fn clean(&mut self, name: &str, mut job: Job, reason: &str) {
        job.reason = Some(reason.to_string());
        self.force(name, job, State::Cleaning);
    }

    /// Clean users that are in use without a record, and new homes that no job of this
    /// machine can get. Returns how many slots are in use that way.
    fn clean_unknown(&mut self, status: &HostStatus, users: &[UserIdentity]) -> usize {
        let wanted: BTreeSet<_> = users.iter().map(UserIdentity::system_name).collect();
        let mut busy = 0;
        for (name, user) in &status.users {
            if self.jobs.contains_key(name) {
                continue;
            }
            let clean = match user.phase {
                Phase::Alive | Phase::Ended | Phase::Promoting => {
                    busy += 1;
                    true
                }
                Phase::Cleaning => {
                    busy += 1;
                    false
                }
                Phase::Ready(_) => !wanted.contains(name),
                Phase::Empty | Phase::Preparing | Phase::Blocked(_) => false,
            };
            if clean && let Err(error) = self.machine.clean(name) {
                self.problems.push(format!("{name}: {error}"));
            }
            if let Phase::Blocked(step) = &user.phase {
                let why = blocked(name, step, user.problem.as_deref());
                self.problems.push(format!("{name} is blocked: {why}"));
            } else if let Some(problem) = &user.problem {
                self.problems.push(format!("{name}: {problem}"));
            }
        }
        busy
    }

    /// Start a runner for the next waiting job. Returns whether another one may follow.
    fn start_next(
        &mut self,
        config: &MachineConfig,
        users: &[UserIdentity],
        status: &HostStatus,
        busy: usize,
    ) -> bool {
        let now = self.now();
        // The newest home of an organization and class, because it has the newest caches.
        let ready = |org: &str, trust: Trust| {
            let own = users.iter().filter(|user| {
                user.trust == trust
                    && user.org.eq_ignore_ascii_case(org)
                    && !self.jobs.contains_key(&user.system_name())
            });
            own.filter_map(|user| match status.users.get(&user.system_name())?.phase {
                Phase::Ready(at) => Some((at, user)),
                _ => None,
            })
            .max_by_key(|(at, _)| *at)
            .map(|(_, user)| user.clone())
        };
        let waiting: Vec<_> = self
            .orgs
            .values()
            .filter(|org| org.held_until <= now)
            .flat_map(|org| &org.waiting)
            .filter(|job| ready(&job.org, job.trust).is_some())
            .cloned()
            .collect();
        let live: Vec<_> = self
            .jobs
            .values()
            .filter(|job| job.state != State::Blocked)
            .map(|job| LiveJob {
                org: job.identity.user.org.clone(),
                trust: job.identity.user.trust,
                running: !matches!(job.state, State::Creating | State::Assigned),
            })
            .collect();
        let limited = MachineConfig {
            jobs: config.jobs.saturating_sub(busy),
            ..config.clone()
        };
        let Some(wanted) = next_job(&limited, &live, &waiting, &self.untaken, now) else {
            return false;
        };
        let Some(user) = ready(&wanted.org, wanted.trust) else {
            return false;
        };
        self.start(config, user, wanted).unwrap_or_else(|error| {
            self.problems.push(error.to_string());
            false
        })
    }

    fn start(
        &mut self,
        config: &MachineConfig,
        user: UserIdentity,
        wanted: &WaitingJob,
    ) -> Result<bool> {
        let random = xqua_os::random_16_hex();
        let random = random.map_err(|error| Error::from_io("machine.random", error))?;
        let run = random[..16].to_string();
        let name = user.system_name();
        let key = user.org.to_ascii_lowercase();
        let mut job = Job {
            v: VERSION,
            runner: config.runner_name(&run),
            identity: JobIdentity { user, run },
            runner_id: None,
            wanted: wanted.job_id,
            state: State::Creating,
            since: self.wall(),
            entered: self.mono(),
            idle_at: None,
            refused_at: None,
            taken: None,
            promoted: false,
            reason: None,
        };
        self.put(&name, job.clone())?;
        let labels = config.labels(wanted.trust, &wanted.labels);
        let labels = labels.unwrap_or_default();
        let xcode = labels
            .iter()
            .find(|label| label.starts_with(XCODE))
            .cloned();
        let registered = self.register(&job, labels);
        let now = self.now();
        let org = self.orgs.entry(key).or_default();
        let jit = match registered {
            Ok(jit) => jit,
            Err(error) => {
                org.held_until = now + (60 << org.failures.min(6)).min(MAX_HOLD);
                org.failures += 1;
                org.failure = Some(error.to_string());
                // The home was not used.
                self.forget(&name);
                return Ok(true);
            }
        };
        org.failures = 0;
        org.failure = None;
        org.next = org.next.min(now + URGENT);
        self.prepared.remove(&name);
        job.runner_id = Some(jit.runner_id);
        job.state = State::Assigned;
        job.since = self.wall();
        job.entered = self.mono();
        job.idle_at = Some(self.mono());
        self.notes.push(format!("{}: {:?}", job.runner, job.state));
        let started = self
            .put(&name, job.clone())
            .and_then(|()| self.machine.start(&name, &jit.encoded, xcode.as_deref()));
        if let Err(error) = started {
            self.not_taken(&job);
            self.clean(&name, job, "its runner did not start");
            return Err(error);
        }
        Ok(true)
    }

    fn register(&self, job: &Job, labels: Vec<String>) -> Result<Jit> {
        let org = &job.identity.user.org;
        let token = self.token(org)?;
        let state = self.orgs.get(&org.to_ascii_lowercase());
        let groups = state.and_then(|state| state.groups.as_ref());
        let Some((groups, _)) = groups else {
            return Err(Error::operational(
                "machine.no_group",
                format!("the runner group of {org} is not known"),
            ));
        };
        let request = JitRequest {
            name: job.runner.clone(),
            runner_group_id: groups.of(job.identity.user.trust).id,
            labels,
        };
        self.github.jit_config(&token, org, &request)
    }

    /// Have the next home made, one at a time, so that it is ready before a job waits.
    /// Classes without one come first, and among them those with a waiting job.
    fn prepare_next(&mut self, users: &[UserIdentity], status: &HostStatus) {
        let (now, wall) = (self.now(), self.wall());
        let phase = |user: &UserIdentity| {
            let name = user.system_name();
            let free = !self.jobs.contains_key(&name);
            status.users.get(&name).filter(|_| free).map(|u| &u.phase)
        };
        if status.users.values().any(|u| u.phase == Phase::Preparing) {
            return;
        }
        let rank = |user: &UserIdentity| {
            let same = |other: &&UserIdentity| other.org == user.org && other.trust == user.trust;
            let is_ready = |other: &&UserIdentity| matches!(phase(other), Some(Phase::Ready(_)));
            let ready = users.iter().filter(same).filter(is_ready).count();
            let waits = |job: &WaitingJob| {
                job.trust == user.trust && job.org.eq_ignore_ascii_case(&user.org)
            };
            let waits = self.orgs.values().flat_map(|org| &org.waiting).any(waits);
            (is_ready(&user), ready > 0, !waits, ready)
        };
        let due = |user: &&UserIdentity| {
            let asked = self.prepared.get(&user.system_name());
            let old = match phase(user) {
                Some(Phase::Empty) => true,
                Some(Phase::Ready(at)) => wall.saturating_sub(*at) >= HOME_AGE,
                _ => false,
            };
            old && asked.is_none_or(|at| now.saturating_sub(*at) >= PREPARE_RETRY)
        };
        let Some(next) = users.iter().filter(due).min_by_key(|user| rank(user)) else {
            return;
        };
        self.prepared.insert(next.system_name(), now);
        if let Err(error) = self.machine.prepare(next) {
            self.problems.push(format!("{}: {error}", next.label()));
        }
    }

    fn report(&mut self, draining: bool, blocked: Vec<Finding>) -> Report {
        let next = self.orgs.values().map(|org| org.next).min();
        let wait = next.map_or(INTERVAL, |next| next.saturating_sub(self.now()));
        let jobs = self.jobs.values().map(|job| JobReport {
            user: job.identity.user.label(),
            job: job.identity.label(),
            state: job.state,
            since: job.since,
            repo: job.taken.as_ref().map(|taken| taken.repo.clone()),
            job_id: job.taken.as_ref().map(|taken| taken.job_id),
            reason: job.reason.clone(),
        });
        let connected = self.config.iter().flat_map(|config| {
            let known = |org: &str| self.orgs.get(&org.to_ascii_lowercase());
            let orgs = config.github.iter();
            orgs.filter_map(move |org| Some((config, org, known(&org.org)?)))
        });
        let orgs = connected.map(|(config, org, state)| OrgReport {
            org: org.org.clone(),
            problem: state.problem.clone().or_else(|| state.failure.clone()),
            refused: state
                .waiting
                .iter()
                .filter(|job| job.trust == Trust::Untrusted)
                .map(|job| format!("{} job {}: {UNTRUSTED}", job.repo, job.job_id))
                .collect(),
            missing: missing_labels(config, &state.waiting),
            excluded: state.excluded.clone(),
        });
        Report {
            wait: wait.clamp(1, INTERVAL),
            draining,
            blocked,
            jobs: jobs.collect(),
            orgs: orgs.collect(),
            problems: std::mem::take(&mut self.problems),
            refusals: self.refusals.clone(),
            notes: std::mem::take(&mut self.notes),
        }
    }
}

/// Why the slot of the user `name` is blocked, and what a person can do.
fn blocked(name: &str, step: &str, problem: Option<&str>) -> String {
    let problem = problem.unwrap_or("no reason is known");
    format!(
        "the clean-up failed at {step}: {problem}. When that is solved, run `sudo xqua machine \
         unblock {name}`"
    )
}

/// Finish the present jobs and start no new ones, until this is called with `false`.
/// The supervisor sees it in its next round.
pub fn set_drain(home: &Home, host: &Host<'_>, on: bool) -> Result<()> {
    let path = home.path(DRAIN);
    let result = if on {
        atomic_write(host.fs, &home.cas_tmp(), &path, b"", FileMode::Private)
    } else {
        host.fs.remove_file(&path)
    };
    match result {
        Err(error) if on || error.kind() != io::ErrorKind::NotFound => {
            Err(Error::from_io("machine.drain", error))
        }
        _ => Ok(()),
    }
}
