//! GitHub's REST API, as far as a machine needs it: a short token per
//! organization, the jobs that wait there, and one-job runner registrations.
//!
//! Every token belongs to one organization, and every cache is kept per
//! organization. Keys and tokens are in no error and no `Debug` output.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Read as _, Write},
    net::{IpAddr, SocketAddr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use ring::{digest, rand::SystemRandom, signature};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use xqua_home::Env;
use xqua_os::{Clock, Error, Result};

use crate::{GithubOrg, MachineConfig, Trust, WaitingJob, config::contains};

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
pub(crate) mod test_key;
#[cfg(test)]
mod tests;

const API: &str = "https://api.github.com";
/// Replaces [`API`]. Only https, or plain http to a loopback address.
const API_VARIABLE: &str = "XQUA_GITHUB_API";
const MAX_BODY: u64 = 32 * 1024 * 1024;
/// The archives of the runner program have about 90 to 140 MB.
const MAX_DOWNLOAD: u64 = 1024 * 1024 * 1024;
const MAX_PAGES: u32 = 100;
/// A token is renewed this many seconds before it expires.
const TOKEN_MARGIN: u64 = 300;
/// Seconds between two rounds while enough calls are left.
const INTERVAL: u64 = 10;

const MISSING: &str = "machine.github_missing";
const RATE_LIMITED: &str = "machine.rate_limited";

/// A text that must not be shown. `Debug` prints no part of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The text itself, for the one place that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// An installation token. It works only for its own organization.
#[derive(Clone, Debug)]
pub struct Token {
    org: String,
    secret: Secret,
    expires_at: u64,
}

/// A runner group and what it lets its runners do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub id: u64,
    pub name: String,
    /// `owner/name` of the allowed repositories. `None`: all of them.
    pub repos: Option<Vec<String>>,
    pub public_allowed: bool,
    /// The allowed workflows, as `owner/name/path@ref`. `None`: all of them.
    pub workflows: Option<Vec<String>>,
}

/// The runner group of each class. Often it is the same one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    pub private: Group,
    pub public: Group,
}

impl Groups {
    /// The group for `trust`. No runner is registered for untrusted jobs.
    pub(crate) fn of(&self, trust: Trust) -> &Group {
        match trust {
            Trust::Private => &self.private,
            Trust::Public | Trust::Untrusted => &self.public,
        }
    }
}

/// A job that a runner has taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakenJob {
    /// The name of its runner.
    pub runner: String,
    /// `owner/name`.
    pub repo: String,
    pub trust: Trust,
    pub job_id: u64,
    pub event: Option<String>,
    /// The branch or tag of the run.
    pub branch: Option<String>,
    pub default_branch: Option<String>,
    /// When it began, as [`mono_seconds`] of this machine: its age by GitHub's clock is
    /// counted back from the answer. `None` in a record, and if GitHub did not say it.
    #[serde(skip)]
    pub started: Option<i64>,
}

/// The result of one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    /// When the calls ran out during the round, only the jobs found until then.
    pub jobs: Vec<WaitingJob>,
    /// Jobs in progress, also those of other machines and of GitHub's own runners.
    pub taken: Vec<TakenJob>,
    /// Repositories of the App that the runner group keeps out, by what to change.
    pub excluded: BTreeMap<String, BTreeSet<String>>,
    pub calls_left: u32,
    /// Calls that GitHub allows per hour.
    pub calls_limit: u32,
    /// Unix seconds when `calls_left` is full again.
    pub reset_at: u64,
}

impl Poll {
    /// Seconds until the next round, where `last` is the previous wait. The wait
    /// doubles while less than a fifth of the calls is left.
    pub fn wait(&self, last: u64, now: u64) -> u64 {
        let reset = self.reset_at.saturating_sub(now).max(INTERVAL);
        if self.calls_left == 0 {
            reset
        } else if u64::from(self.calls_left) * 5 < u64::from(self.calls_limit) {
            last.max(INTERVAL).saturating_mul(2).min(reset)
        } else {
            INTERVAL
        }
    }
}

/// What became of a request to remove a runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// The runner is not registered any more.
    Removed,
    /// It runs a job and stays.
    Busy,
    /// GitHub refused, but no job runs. Try again.
    Retry,
}

/// A registration for exactly one job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JitRequest {
    pub name: String,
    pub runner_group_id: u64,
    pub labels: Vec<String>,
}

/// The answer to a [`JitRequest`].
#[derive(Clone, Debug)]
pub struct Jit {
    pub runner_id: u64,
    /// What the runner program needs to start. Whoever has it can take the job.
    pub encoded: Secret,
}

/// The newest runner program for this system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub url: String,
    /// 64 lowercase hex digits.
    pub sha256: String,
}

/// A GitHub App right after it was made.
#[derive(Clone, Debug)]
pub(crate) struct NewApp {
    pub(crate) id: u64,
    /// Its name in addresses.
    pub(crate) slug: String,
    pub(crate) owner: String,
    /// Its private key.
    pub(crate) key: Secret,
}

/// A runner that is registered at GitHub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRunner {
    pub id: u64,
    pub name: String,
    /// `online` or `offline`.
    pub status: String,
    pub busy: bool,
    pub labels: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RepoItem {
    full_name: String,
    private: bool,
    default_branch: Option<String>,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    disabled: bool,
}

#[derive(Serialize, Deserialize)]
struct RunItem {
    id: u64,
    path: String,
    event: Option<String>,
    head_branch: Option<String>,
    repository: Option<IdItem>,
    /// Where the code comes from. Missing when that repository was deleted.
    head_repository: Option<IdItem>,
    referenced_workflows: Option<Vec<WorkflowItem>>,
}

/// The events whose jobs a machine takes. Others can start code of the repository with
/// content from outside, or do not say what triggered them. So an event that is not here
/// is refused, also one that GitHub adds later.
const EVENTS: [&str; 6] = [
    "push",
    "pull_request",
    "schedule",
    "workflow_dispatch",
    "repository_dispatch",
    "release",
];

impl RunItem {
    /// Whether the run has one of the [`EVENTS`] and is known to come from the
    /// repository itself, not from a fork.
    fn is_own(&self) -> bool {
        let known = |event: &String| EVENTS.contains(&event.as_str());
        self.event.as_ref().is_some_and(known)
            && self.repository.is_some()
            && self.head_repository == self.repository
    }
}

#[derive(PartialEq, Serialize, Deserialize)]
struct IdItem {
    id: u64,
}

#[derive(Serialize, Deserialize)]
struct WorkflowItem {
    path: String,
}

#[derive(Serialize, Deserialize)]
struct JobItem {
    id: u64,
    status: String,
    created_at: String,
    labels: Vec<String>,
    /// Both are missing until a runner has the job.
    runner_name: Option<String>,
    started_at: Option<String>,
}

#[derive(Deserialize)]
struct ResultItem {
    status: String,
    conclusion: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct GroupItem {
    id: u64,
    name: String,
    visibility: String,
    allows_public_repositories: bool,
    #[serde(default)]
    restricted_to_workflows: bool,
    #[serde(default)]
    selected_workflows: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RunnerItem {
    id: u64,
    name: String,
    status: String,
    busy: bool,
    labels: Vec<LabelItem>,
}

#[derive(Serialize, Deserialize)]
struct LabelItem {
    name: String,
}

#[derive(Deserialize)]
struct DownloadItem {
    os: String,
    architecture: String,
    download_url: String,
    filename: String,
    sha256_checksum: Option<String>,
}

#[derive(Deserialize)]
struct TokenAnswer {
    token: String,
    expires_at: String,
}

/// It has no `Debug`, because it holds a key.
#[derive(Deserialize)]
struct AppAnswer {
    id: u64,
    slug: String,
    owner: OwnerItem,
    pem: String,
}

#[derive(Deserialize)]
struct OwnerItem {
    login: String,
}

#[derive(Deserialize)]
struct InstallationItem {
    id: u64,
    app_id: u64,
}

#[derive(Deserialize)]
struct JitAnswer {
    runner: IdItem,
    encoded_jit_config: String,
}

/// One page of a list that GitHub need not send again while it is unchanged.
struct Page {
    etag: String,
    more: bool,
    /// The needed fields of the entries, as JSON.
    items: Vec<u8>,
}

/// Pages by request path.
type Pages = BTreeMap<String, Page>;

#[derive(Clone, Copy)]
struct Rate {
    left: u32,
    limit: u32,
    reset_at: u64,
}

struct Answer {
    status: u16,
    etag: Option<String>,
    more: bool,
    rate: Option<Rate>,
    time: Option<Time>,
    body: Vec<u8>,
}

/// GitHub's clock next to the one of this machine.
#[derive(Clone, Copy)]
struct Time {
    /// Unix seconds when GitHub answered.
    github: u64,
    /// [`mono_seconds`] right before the request, so that nothing looks too young.
    here: i64,
}

impl Time {
    fn here(self, github: u64) -> Option<i64> {
        self.here
            .checked_add_unsigned(github)?
            .checked_sub_unsigned(self.github)
    }
}

/// Seconds by the clock of this machine that nobody can set.
pub(crate) fn mono_seconds(clock: &dyn Clock) -> i64 {
    (clock.mono_ns() / 1_000_000_000) as i64
}

/// The client. It is shared by all organizations of a machine.
pub struct Github<'a> {
    clock: &'a dyn Clock,
    api: String,
    agent: ureq::Agent,
    /// By organization, App id and installation id.
    tokens: Mutex<BTreeMap<(String, u64, u64), Token>>,
    /// By organization, because some paths are the same for all of them.
    pages: Mutex<BTreeMap<String, Pages>>,
}

impl<'a> Github<'a> {
    pub fn new(env: &dyn Env, clock: &'a dyn Clock) -> Result<Self> {
        Ok(Self {
            clock,
            api: api_base(env.var(API_VARIABLE).as_deref().unwrap_or(API))?,
            // Without redirects a token cannot reach another host.
            agent: ureq::AgentBuilder::new()
                .redirects(0)
                .timeout_connect(Duration::from_secs(10))
                .timeout(Duration::from_secs(60))
                .user_agent(concat!("xqua/", env!("CARGO_PKG_VERSION")))
                .build(),
            tokens: Mutex::default(),
            pages: Mutex::default(),
        })
    }

    /// A token for `org`, from the App's private key `pem`.
    pub fn installation_token(&self, org: &GithubOrg, pem: &[u8]) -> Result<Token> {
        let key = (
            org.org.to_ascii_lowercase(),
            org.app_id,
            org.installation_id,
        );
        let now = self.now();
        if let Some(token) = lock(&self.tokens).get(&key)
            && now + TOKEN_MARGIN < token.expires_at
        {
            return Ok(token.clone());
        }
        let jwt = Secret(app_jwt(org.app_id, pem, now)?);
        let path = format!("/app/installations/{}/access_tokens", org.installation_id);
        let answer = self.send("POST", &path, &org.org, Some(&jwt), None, None)?;
        let answer: TokenAnswer = read(&check(answer, 201, &org.org, &path)?, &path)?;
        // An unusable header would be repeated in the error of the HTTP client.
        if answer.token.is_empty() || !answer.token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(unexpected(&path));
        }
        let token = Token {
            org: org.org.clone(),
            secret: Secret(answer.token),
            expires_at: unix_seconds(&answer.expires_at).ok_or_else(|| unexpected(&path))?,
        };
        lock(&self.tokens).insert(key, token.clone());
        Ok(token)
    }

    /// Exchange the `code` of a browser for the App that was made there. It works once.
    pub(crate) fn create_app(&self, org: &str, code: &str) -> Result<NewApp> {
        // The code is as good as the key, so it is in no error.
        let shown = "/app-manifests/CODE/conversions";
        let path = shown.replace("CODE", code);
        let answer = self.send("POST", &path, org, None, None, None)?;
        let app: AppAnswer = read(&check(answer, 201, org, shown)?, shown)?;
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if app.id == 0 || app.slug.is_empty() || !app.slug.bytes().all(word) {
            return Err(unexpected(shown));
        }
        Ok(NewApp {
            id: app.id,
            slug: app.slug,
            owner: app.owner.login,
            key: Secret(app.pem),
        })
    }

    /// Whether the App `app_id` still exists.
    pub(crate) fn has_app(&self, org: &str, app_id: u64, pem: &[u8]) -> Result<bool> {
        let answer = self.ask_as_app("/app", org, app_id, pem)?;
        match answer.status {
            404 => Ok(false),
            _ => check(answer, 200, org, "/app").map(|_| true),
        }
    }

    /// The installation of the App `app_id` in `org`, if there is one.
    pub(crate) fn installation(&self, org: &str, app_id: u64, pem: &[u8]) -> Result<Option<u64>> {
        let path = format!("/orgs/{org}/installation");
        let answer = self.ask_as_app(&path, org, app_id, pem)?;
        if answer.status == 404 {
            return Ok(None);
        }
        let found: InstallationItem = read(&check(answer, 200, org, &path)?, &path)?;
        Ok((found.app_id == app_id).then_some(found.id))
    }

    fn ask_as_app(&self, path: &str, org: &str, app_id: u64, pem: &[u8]) -> Result<Answer> {
        let jwt = Secret(app_jwt(app_id, pem, self.now())?);
        self.send("GET", path, org, Some(&jwt), None, None)
    }

    /// The runner group `name` of `org`.
    pub fn group(&self, token: &Token, org: &str, name: &str) -> Result<Group> {
        let path = format!("/orgs/{org}/actions/runner-groups");
        let mut round = Round::new(self, token, org, Pages::new())?;
        let groups: Vec<GroupItem> = round.list(&path, "runner_groups")?;
        let Some(group) = groups.iter().find(|g| g.name.eq_ignore_ascii_case(name)) else {
            let names: Vec<_> = groups.iter().map(|g| format!("{:?}", g.name)).collect();
            return Err(Error::operational(
                "machine.no_group",
                format!(
                    "{org} has no runner group {name:?}, only {}",
                    names.join(", ")
                ),
            ));
        };
        let repos = if group.visibility == "selected" {
            let path = format!("{path}/{}/repositories", group.id);
            let repos: Vec<RepoItem> = round.list(&path, "repositories")?;
            Some(repos.into_iter().map(|repo| repo.full_name).collect())
        } else {
            None
        };
        Ok(Group {
            id: group.id,
            name: group.name.clone(),
            repos,
            public_allowed: group.allows_public_repositories && group.visibility != "private",
            workflows: group
                .restricted_to_workflows
                .then(|| group.selected_workflows.clone()),
        })
    }

    /// The runner groups that `org` names.
    pub fn groups(&self, token: &Token, org: &GithubOrg) -> Result<Groups> {
        let [private, public] = [Trust::Private, Trust::Public].map(|trust| org.group_of(trust));
        let first = self.group(token, &org.org, private)?;
        let second = if private == public {
            first.clone()
        } else {
            self.group(token, &org.org, public)?
        };
        Ok(Groups {
            private: first,
            public: second,
        })
    }

    /// The queued jobs of `org` that ask for a runner of this machine in the group of
    /// their class.
    ///
    /// Two kinds of jobs are included that must not be taken, so that the caller can
    /// say why: jobs of forks or of unknown origin are [`Trust::Untrusted`], and jobs
    /// that name the pool can have [`MachineConfig::missing_labels`].
    pub fn waiting_jobs(
        &self,
        token: &Token,
        org: &str,
        groups: &Groups,
        config: &MachineConfig,
    ) -> Result<Poll> {
        let key = org.to_ascii_lowercase();
        let known = lock(&self.pages).remove(&key).unwrap_or_default();
        let mut round = Round::new(self, token, org, known)?;
        let mut found = Found::default();
        let result = round.waiting_jobs(groups, config, &mut found);
        let Round {
            known: mut pages,
            seen,
            rate,
            ..
        } = round;
        if result.is_ok() {
            // Pages that were not needed belong to finished runs.
            pages.clear();
        }
        pages.extend(seen);
        lock(&self.pages).insert(key, pages);
        match result {
            Err(error) if error.code != RATE_LIMITED => Err(error),
            _ => Ok(Poll {
                jobs: found.jobs,
                taken: found.taken,
                excluded: found.excluded,
                calls_left: rate.left,
                calls_limit: rate.limit,
                reset_at: rate.reset_at,
            }),
        }
    }

    /// Register a runner that takes one job and is then removed by GitHub.
    pub fn jit_config(&self, token: &Token, org: &str, req: &JitRequest) -> Result<Jit> {
        let path = format!("/orgs/{org}/actions/runners/generate-jitconfig");
        let body = json!({
            "name": req.name,
            "runner_group_id": req.runner_group_id,
            "labels": req.labels,
        });
        let answer = self.call("POST", &path, token, org, Some(&body))?;
        let answer: JitAnswer = read(&check(answer, 201, org, &path)?, &path)?;
        Ok(Jit {
            runner_id: answer.runner.id,
            encoded: Secret(answer.encoded_jit_config),
        })
    }

    /// The runner program that GitHub offers `org` for this system.
    pub fn runner_program(&self, token: &Token, org: &str) -> Result<Release> {
        let path = format!("/orgs/{org}/actions/runners/downloads");
        let answer = self.call("GET", &path, token, org, None)?;
        let list: Vec<DownloadItem> = read(&check(answer, 200, org, &path)?, &path)?;
        let (os, chip) = program_target();
        let own = |item: &DownloadItem| item.os == os && item.architecture == chip;
        let Some(item) = list.into_iter().find(own) else {
            return Err(Error::operational(
                "machine.unsupported_os",
                format!("GitHub has no runner program for {os} on {chip}"),
            ));
        };
        // For example `actions-runner-osx-arm64-2.339.1.tar.gz`.
        let name = item.filename.trim_end_matches(".tar.gz");
        let version = name.trim_end_matches(".zip").rsplit('-').next();
        let version = version.filter(|text| {
            text.bytes().all(|b| b.is_ascii_digit() || b == b'.') && !text.is_empty()
        });
        let sha256 = item
            .sha256_checksum
            .unwrap_or_default()
            .to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::operational(
                "machine.program_unchecked",
                format!("GitHub names no checksum for {:?}", item.filename),
            ));
        }
        Ok(Release {
            version: version.ok_or_else(|| unexpected(&path))?.to_string(),
            url: Some(item.download_url)
                .filter(|url| self.may_download(url))
                .ok_or_else(|| unexpected(&path))?,
            sha256,
        })
    }

    /// Write the file at `url` to `out` and return its SHA-256. No token is sent.
    pub fn download(&self, url: &str, out: &mut dyn Write) -> Result<String> {
        if !self.may_download(url) {
            return Err(unexpected("a download"));
        }
        let failed = |reason: &dyn fmt::Debug| {
            Error::operational(
                "machine.download",
                format!("cannot download the runner program: {reason:?}"),
            )
        };
        // GitHub redirects to another host. The address there is signed, so it is in no
        // error.
        let agent = ureq::AgentBuilder::new()
            .https_only(self.api.starts_with("https:"))
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(60))
            .build();
        let mut body = match agent.get(url).call() {
            Ok(response) => response.into_reader().take(MAX_DOWNLOAD),
            Err(ureq::Error::Status(status, _)) => return Err(failed(&status)),
            Err(ureq::Error::Transport(error)) => return Err(failed(&error.kind())),
        };
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = body
                .read(&mut buffer)
                .map_err(|error| failed(&error.kind()))?;
            if n == 0 {
                return Ok(xqua_os::hex(hash.finish().as_ref()));
            }
            hash.update(&buffer[..n]);
            out.write_all(&buffer[..n])
                .map_err(|error| Error::from_io("machine.download", error))?;
        }
    }

    /// What GitHub reports for a job that has ended, for example `success`. `None` while
    /// it has not.
    pub fn job_result(
        &self,
        token: &Token,
        org: &str,
        repo: &str,
        job_id: u64,
    ) -> Result<Option<String>> {
        let path = format!("/repos/{repo}/actions/jobs/{job_id}");
        let answer = self.call("GET", &path, token, org, None)?;
        let job: ResultItem = read(&check(answer, 200, org, &path)?, &path)?;
        Ok(job.conclusion.filter(|_| job.status == "completed"))
    }

    /// All runners of `org`, also those of other machines.
    pub fn runners(&self, token: &Token, org: &str) -> Result<Vec<RemoteRunner>> {
        let path = format!("/orgs/{org}/actions/runners");
        let runners: Vec<RunnerItem> =
            Round::new(self, token, org, Pages::new())?.list(&path, "runners")?;
        Ok(runners
            .into_iter()
            .map(|runner| RemoteRunner {
                id: runner.id,
                name: runner.name,
                status: runner.status,
                busy: runner.busy,
                labels: runner.labels.into_iter().map(|label| label.name).collect(),
            })
            .collect())
    }

    /// Remove the runner `id`, unless it runs a job.
    pub fn delete_runner(&self, token: &Token, org: &str, id: u64) -> Result<Removal> {
        let all = format!("/orgs/{org}/actions/runners");
        let path = format!("{all}/{id}");
        let answer = self.call("DELETE", &path, token, org, None)?;
        match answer.status {
            204 => Ok(Removal::Removed),
            // Gone, or hidden because the App lost its permission. In the second case
            // a job may still run, and reading the list fails too.
            404 => {
                let answer = self.call("GET", &format!("{all}?per_page=1"), token, org, None)?;
                check(answer, 200, org, &all).map(|_| Removal::Removed)
            }
            422 => {
                let answer = self.call("GET", &path, token, org, None)?;
                if answer.status == 404 {
                    return Ok(Removal::Retry);
                }
                let runner: RunnerItem = read(&check(answer, 200, org, &path)?, &path)?;
                Ok(if runner.busy {
                    Removal::Busy
                } else {
                    Removal::Retry
                })
            }
            _ => check(answer, 204, org, &path).map(|_| Removal::Removed),
        }
    }

    /// Only a GitHub on a loopback address may name another plain address.
    fn may_download(&self, url: &str) -> bool {
        allowed_url(url) && (url.starts_with("https:") || self.api.starts_with("http:"))
    }

    fn now(&self) -> u64 {
        self.clock.wall_ms() / 1000
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        token: &Token,
        org: &str,
        body: Option<&Value>,
    ) -> Result<Answer> {
        own_token(token, org)?;
        self.send(method, path, org, Some(&token.secret), None, body)
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        org: &str,
        auth: Option<&Secret>,
        etag: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Answer> {
        let here = mono_seconds(self.clock);
        let mut request = self
            .agent
            .request(method, &format!("{}{path}", self.api))
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", "2022-11-28");
        if let Some(auth) = auth {
            request = request.set("Authorization", &format!("Bearer {}", auth.expose()));
        }
        if let Some(etag) = etag {
            request = request.set("If-None-Match", etag);
        }
        let result = match body {
            Some(body) => request
                .set("Content-Type", "application/json")
                .send_string(&body.to_string()),
            None => request.call(),
        };
        let response = match result {
            Ok(response) | Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(error)) => return Err(unreachable(org, error.kind())),
        };
        let status = response.status();
        if status == 401 {
            // The next attempt starts with a new token.
            lock(&self.tokens).retain(|_, token| !token.org.eq_ignore_ascii_case(org));
        }
        let mut answer = Answer {
            status,
            etag: response.header("ETag").map(String::from),
            more: response
                .header("Link")
                .is_some_and(|link| link.contains("rel=\"next\"")),
            rate: rate(&response, self.now()),
            time: response
                .header("Date")
                .and_then(http_seconds)
                .map(|github| Time { github, here }),
            body: Vec::new(),
        };
        response
            .into_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut answer.body)
            .map_err(|error| unreachable(org, error.kind()))?;
        if answer.body.len() as u64 > MAX_BODY {
            return Err(unexpected(path));
        }
        Ok(answer)
    }
}

/// What a round has found so far.
#[derive(Default)]
struct Found {
    jobs: Vec<WaitingJob>,
    taken: Vec<TakenJob>,
    excluded: BTreeMap<String, BTreeSet<String>>,
}

/// The calls for one list or one round of one organization.
struct Round<'r, 'a> {
    github: &'r Github<'a>,
    token: &'r Token,
    org: &'r str,
    /// Pages of earlier rounds that this one has not asked for yet.
    known: Pages,
    seen: Pages,
    rate: Rate,
    /// Of the last answer.
    time: Option<Time>,
}

impl<'r, 'a> Round<'r, 'a> {
    fn new(github: &'r Github<'a>, token: &'r Token, org: &'r str, known: Pages) -> Result<Self> {
        own_token(token, org)?;
        Ok(Self {
            github,
            token,
            org,
            known,
            seen: Pages::new(),
            // Until GitHub says otherwise.
            rate: Rate {
                left: 5000,
                limit: 5000,
                reset_at: 0,
            },
            time: None,
        })
    }

    fn waiting_jobs(
        &mut self,
        groups: &Groups,
        config: &MachineConfig,
        found: &mut Found,
    ) -> Result<()> {
        let repos: Vec<RepoItem> = self.list("/installation/repositories", "repositories")?;
        for repo in repos {
            let class = if repo.private {
                Trust::Private
            } else {
                Trust::Public
            };
            let group = groups.of(class);
            if repo.archived || repo.disabled {
                continue;
            }
            if let Some(what) = group.excludes(&repo, self.org) {
                let repos = found.excluded.entry(what).or_default();
                repos.insert(repo.full_name);
                continue;
            }
            let (repo, default_branch) = (repo.full_name, repo.default_branch);
            // In this order a run that starts in between is still seen.
            let mut runs = BTreeMap::new();
            for status in ["queued", "in_progress"] {
                let path = format!("/repos/{repo}/actions/runs?status={status}");
                let list: Vec<RunItem> = self.list_if_present(&path, "workflow_runs")?;
                runs.extend(list.into_iter().map(|run| (run.id, run)));
            }
            for run in runs.into_values() {
                if !group.allows_run(&repo, &run) {
                    continue;
                }
                let trust = if run.is_own() {
                    class
                } else {
                    Trust::Untrusted
                };
                let path = format!("/repos/{repo}/actions/runs/{}/jobs?filter=latest", run.id);
                let jobs: Vec<JobItem> = self.list_if_present(&path, "jobs")?;
                let time = self.time;
                for job in jobs {
                    if let ("in_progress", Some(runner)) = (job.status.as_str(), &job.runner_name) {
                        let started_at = job.started_at.as_deref().and_then(unix_seconds);
                        let started_at = started_at.ok_or_else(|| unexpected(&path))?;
                        found.taken.push(TakenJob {
                            runner: runner.clone(),
                            repo: repo.clone(),
                            trust,
                            job_id: job.id,
                            event: run.event.clone(),
                            branch: run.head_branch.clone(),
                            default_branch: default_branch.clone(),
                            started: time.and_then(|time| time.here(started_at)),
                        });
                    }
                    if job.status != "queued" {
                        continue;
                    }
                    let mut job = WaitingJob {
                        org: self.org.to_string(),
                        repo: repo.clone(),
                        trust: class,
                        job_id: job.id,
                        labels: job.labels,
                        queued_at: unix_seconds(&job.created_at)
                            .ok_or_else(|| unexpected(&path))?,
                    };
                    let names_pool = config
                        .pool_label(class)
                        .is_some_and(|pool| contains(&job.labels, &pool));
                    if names_pool || config.missing_labels(&job).is_empty() {
                        job.trust = trust;
                        found.jobs.push(job);
                    }
                }
            }
        }
        Ok(())
    }

    /// Like [`Round::list`], but empty for a repository or run that was deleted
    /// or moved since it was listed.
    fn list_if_present<T: Serialize + DeserializeOwned>(
        &mut self,
        path: &str,
        key: &str,
    ) -> Result<Vec<T>> {
        match self.list(path, key) {
            Err(error) if error.code == MISSING => Ok(Vec::new()),
            result => result,
        }
    }

    /// All pages of the list `key` at `path`.
    fn list<T: Serialize + DeserializeOwned>(&mut self, path: &str, key: &str) -> Result<Vec<T>> {
        let separator = if path.contains('?') { '&' } else { '?' };
        let mut all = Vec::new();
        for page in 1..=MAX_PAGES {
            let url = format!("{path}{separator}per_page=100&page={page}");
            let (items, more) = self.page(&url, key)?;
            all.extend::<Vec<T>>(items);
            if !more {
                return Ok(all);
            }
        }
        Err(Error::operational(
            "machine.github_answer",
            format!("GitHub's list at {path} has more than {MAX_PAGES} pages"),
        ))
    }

    fn page<T: Serialize + DeserializeOwned>(
        &mut self,
        url: &str,
        key: &str,
    ) -> Result<(Vec<T>, bool)> {
        if self.rate.left == 0 {
            return Err(rate_limited(self.org));
        }
        let known = self.known.remove(url);
        let etag = known.as_ref().map(|page| page.etag.as_str());
        let secret = &self.token.secret;
        let answer = self
            .github
            .send("GET", url, self.org, Some(secret), etag, None)?;
        self.time = answer.time;
        if let Some(rate) = answer.rate {
            self.rate = rate;
        }
        if let (304, Some(page)) = (answer.status, known) {
            let items = serde_json::from_slice(&page.items).map_err(|_| unexpected(url))?;
            let more = page.more;
            self.seen.insert(url.to_string(), page);
            return Ok((items, more));
        }
        let (etag, more) = (answer.etag.clone(), answer.more);
        let mut body: BTreeMap<String, Value> = read(&check(answer, 200, self.org, url)?, url)?;
        let items = body.remove(key).ok_or_else(|| unexpected(url))?;
        let items: Vec<T> = serde_json::from_value(items).map_err(|_| unexpected(url))?;
        if let Some(etag) = etag {
            let items = serde_json::to_vec(&items).map_err(|_| unexpected(url))?;
            self.seen
                .insert(url.to_string(), Page { etag, more, items });
        }
        Ok((items, more))
    }
}

impl Group {
    /// What to change at GitHub so that this group serves `repo`. `None` if it does.
    fn excludes(&self, repo: &RepoItem, org: &str) -> Option<String> {
        let listed = |repos: &Vec<String>| contains(repos, &repo.full_name);
        let what = if !repo.private && !self.public_allowed {
            "allow public repositories"
        } else if !self.repos.as_ref().is_none_or(listed) {
            "add the repositories"
        } else {
            return None;
        };
        Some(format!(
            "the runner group {:?} keeps repositories out; {what} in the settings of {org} at \
             GitHub under Actions, Runner groups, or take them out of the installation of the \
             GitHub App",
            self.name
        ))
    }

    /// Whether the run uses an allowed workflow. The ref is not compared, because
    /// a run does not always name it. GitHub still enforces it, and a job that is
    /// refused there counts as untaken.
    fn allows_run(&self, repo: &str, run: &RunItem) -> bool {
        let Some(allowed) = &self.workflows else {
            return true;
        };
        let bare = |path: &str| {
            let path = path.split('@').next().unwrap_or(path);
            path.to_ascii_lowercase()
        };
        let called = run.referenced_workflows.iter().flatten();
        let used: BTreeSet<_> = called
            .map(|workflow| bare(&workflow.path))
            .chain([bare(&format!("{repo}/{}", run.path))])
            .collect();
        allowed.iter().any(|path| used.contains(&bare(path)))
    }
}

/// GitHub's names of this system and processor in the list of runner programs.
pub(crate) fn program_target() -> (&'static str, &'static str) {
    let os = match std::env::consts::OS {
        "macos" => "osx",
        "windows" => "win",
        other => other,
    };
    let chip = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    (os, chip)
}

/// The signed statement with which the App `app_id` asks for a token. It is valid
/// for nine minutes, and starts a minute ago because clocks differ.
pub fn app_jwt(app_id: u64, pem: &[u8], now_secs: u64) -> Result<String> {
    let bad_key = || {
        Error::operational(
            "machine.bad_key",
            format!("the private key of the GitHub App {app_id} is damaged or not an RSA key"),
        )
    };
    let der = pem_to_der(pem).ok_or_else(bad_key)?;
    let key = signature::RsaKeyPair::from_der(&der).map_err(|_| bad_key())?;
    let header = json!({"alg": "RS256", "typ": "JWT"}).to_string();
    let claims = json!({
        "iat": now_secs.saturating_sub(60),
        "exp": now_secs + 540,
        "iss": app_id,
    })
    .to_string();
    let message = format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(claims.as_bytes())
    );
    let mut signed = vec![0; key.public().modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signed,
    )
    .map_err(|_| bad_key())?;
    Ok(format!("{message}.{}", base64url(&signed)))
}

/// The PKCS#1 bytes of a PEM file as GitHub makes it.
fn pem_to_der(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let (_, rest) = text.split_once("-----BEGIN RSA PRIVATE KEY-----")?;
    let (body, _) = rest.split_once("-----END RSA PRIVATE KEY-----")?;
    base64_decode(body)
}

fn base64url(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | usize::from(chunk.get(i).copied().unwrap_or(0))
        });
        for digit in 0..=chunk.len() {
            out.push(DIGITS[bits >> (18 - 6 * digit) & 63] as char);
        }
    }
    out
}

/// Decode standard base64 and ignore white space.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0_u32, 0);
    for byte in text.trim_end().trim_end_matches('=').bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ if byte.is_ascii_whitespace() => continue,
            _ => return None,
        };
        bits = bits << 6 | u32::from(digit);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// Unix seconds of a UTC time like `2026-12-26T10:00:00Z`.
fn unix_seconds(text: &str) -> Option<u64> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let numbers = |text: &str, separator| -> Option<[u64; 3]> {
        let parts: Option<Vec<_>> = text.split(separator).map(|n| n.parse().ok()).collect();
        parts?.try_into().ok()
    };
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(time.split('.').next()?, ':')?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Years start in March here, so that a leap day is the last day of its year.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = 365 * year + year / 4 - year / 100 + year / 400 + day_of_year;
    // Days from 0000-03-01 to 1970-01-01.
    let days = days.checked_sub(719_468)?;
    Some(((days * 24 + hour) * 60 + minute) * 60 + second)
}

/// Unix seconds of the `Date` header, like `Sat, 26 Dec 2026 10:00:00 GMT`.
fn http_seconds(text: &str) -> Option<u64> {
    const MONTHS: &str = "JanFebMarAprMayJunJulAugSepOctNovDec";
    let words: Vec<_> = text.split(' ').collect();
    let [_, day, month, year, time, "GMT"] = words[..] else {
        return None;
    };
    let month = MONTHS
        .find(month)
        .filter(|at| month.len() == 3 && at % 3 == 0)?
        / 3
        + 1;
    unix_seconds(&format!("{year}-{month}-{day}T{time}Z"))
}

/// Whether `url` is an https address, or http with a loopback IP address.
fn allowed_url(url: &str) -> bool {
    let plain = |rest: &str| {
        rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '[')
            && rest
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"@?#\\".contains(&b))
    };
    let loopback = |rest: &str| {
        let host = rest.split('/').next().unwrap_or(rest);
        host.parse::<SocketAddr>()
            .map(|address| address.ip())
            .or_else(|_| host.parse::<IpAddr>())
            .is_ok_and(|ip| ip.is_loopback())
    };
    match url.split_once("://") {
        Some(("https", rest)) => plain(rest),
        Some(("http", rest)) => plain(rest) && loopback(rest),
        _ => false,
    }
}

fn api_base(raw: &str) -> Result<String> {
    let base = raw.trim_end_matches('/');
    if !allowed_url(base) {
        return Err(Error::usage(
            "machine.bad_api",
            format!("{API_VARIABLE} must be an https address, or http with a loopback IP address"),
        ));
    }
    Ok(base.to_string())
}

/// The calls that are left, from the headers of an answer. A refusal that names a
/// time to wait counts as none left.
fn rate(response: &ureq::Response, now: u64) -> Option<Rate> {
    fn number<T: std::str::FromStr>(response: &ureq::Response, name: &str) -> Option<T> {
        response.header(name)?.trim().parse().ok()
    }
    let status = response.status();
    let wait = match number::<u64>(response, "Retry-After") {
        Some(wait) if matches!(status, 403 | 429) => Some(wait),
        _ => None,
    };
    let left = number(response, "X-RateLimit-Remaining");
    let limit = number(response, "X-RateLimit-Limit").unwrap_or(5000);
    if let Some(wait) = wait.or((status == 429 && left != Some(0)).then_some(60)) {
        return Some(Rate {
            left: 0,
            limit,
            reset_at: now.saturating_add(wait),
        });
    }
    Some(Rate {
        left: left?,
        limit,
        reset_at: number(response, "X-RateLimit-Reset")?,
    })
}

/// The body of an answer with the status `wanted`, else the error for it.
fn check(answer: Answer, wanted: u16, org: &str, path: &str) -> Result<Vec<u8>> {
    if answer.status == wanted {
        return Ok(answer.body);
    }
    let refused = matches!(answer.status, 403 | 429);
    if refused && answer.rate.is_some_and(|rate| rate.left == 0) {
        return Err(rate_limited(org));
    }
    let status = answer.status;
    Err(match status {
        401 => Error::operational(
            "machine.unauthorized",
            format!(
                "GitHub refused the key of {org}; the clock of this Mac may be wrong, so let \
                 macOS set it; if it is right, delete the GitHub App of {org} at GitHub and \
                 connect {org} again"
            ),
        ),
        403 => Error::operational(
            "machine.github_forbidden",
            format!("the GitHub App of {org} has no permission for {path}"),
        ),
        // GitHub redirects requests for a repository that was moved.
        301 | 302 | 307 | 308 | 404 | 410 => {
            Error::operational(MISSING, format!("GitHub shows {org} nothing at {path}"))
        }
        _ => Error::operational(
            "machine.github_status",
            format!("GitHub answered {status} to {path} for {org}"),
        ),
    })
}

fn read<T: DeserializeOwned>(body: &[u8], path: &str) -> Result<T> {
    // The parser's message can repeat a part of the body, which can be a token.
    serde_json::from_slice(body).map_err(|_| unexpected(path))
}

fn unexpected(path: &str) -> Error {
    Error::operational(
        "machine.github_answer",
        format!("GitHub's answer to {path} is not as expected"),
    )
}

fn unreachable(org: &str, reason: impl fmt::Debug) -> Error {
    Error::operational(
        "machine.github_unreachable",
        format!("cannot reach GitHub for {org}: {reason:?}"),
    )
}

fn rate_limited(org: &str) -> Error {
    Error::operational(
        RATE_LIMITED,
        format!("no GitHub calls are left for {org} at the moment"),
    )
}

/// Refuse a token of another organization before any request is made with it.
fn own_token(token: &Token, org: &str) -> Result<()> {
    if token.org.eq_ignore_ascii_case(org) {
        return Ok(());
    }
    Err(Error::invariant(
        "machine.wrong_token",
        format!("a token of {} was used for {org}", token.org),
    ))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
