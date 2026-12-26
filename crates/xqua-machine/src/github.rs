//! GitHub's REST API, as far as a machine needs it: a short token per
//! organization, the jobs that wait there, and one-job runner registrations.
//!
//! Every token belongs to one organization, and every cache is kept per
//! organization. Keys and tokens are in no error and no `Debug` output.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Read as _,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use ring::{rand::SystemRandom, signature};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use xqua_home::Env;
use xqua_os::{Clock, Error, Result};

use crate::{GithubOrg, MachineConfig, Trust, WaitingJob, config::contains};

#[cfg(test)]
mod test_key;
#[cfg(test)]
mod tests;

const API: &str = "https://api.github.com";
/// Replaces [`API`]. Only https, or plain http to a loopback address.
const API_VARIABLE: &str = "XQUA_GITHUB_API";
const MAX_BODY: u64 = 32 * 1024 * 1024;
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
    /// `owner/name` of the allowed repositories. `None`: all of them.
    pub repos: Option<Vec<String>>,
    pub public_allowed: bool,
    /// The allowed workflows, as `owner/name/path@ref`. `None`: all of them.
    pub workflows: Option<Vec<String>>,
}

/// The result of one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    /// When the calls ran out during the round, only the jobs found until then.
    pub jobs: Vec<WaitingJob>,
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
    repository: Option<IdItem>,
    /// Where the code comes from. Missing when that repository was deleted.
    head_repository: Option<IdItem>,
    referenced_workflows: Option<Vec<WorkflowItem>>,
}

impl RunItem {
    /// Whether the run is known to come from the repository itself, not from a fork.
    ///
    /// `ceiling: every workflow_run is of unknown origin, because GitHub's API does
    /// not say which run triggered it, revisit: when the API names that run`.
    fn is_own(&self) -> bool {
        let known = |event: &String| event != "workflow_run";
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
struct TokenAnswer {
    token: String,
    expires_at: String,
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
    body: Vec<u8>,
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
        let answer = self.send("POST", &path, &org.org, &jwt, None, None)?;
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
            repos,
            public_allowed: group.allows_public_repositories && group.visibility != "private",
            workflows: group
                .restricted_to_workflows
                .then(|| group.selected_workflows.clone()),
        })
    }

    /// The queued jobs of `org` that ask for a runner of this machine in `group`.
    ///
    /// Two kinds of jobs are included that must not be taken, so that the caller can
    /// say why: jobs of forks or of unknown origin are [`Trust::Untrusted`], and jobs
    /// that name the pool can have [`MachineConfig::missing_labels`].
    pub fn waiting_jobs(
        &self,
        token: &Token,
        org: &str,
        group: &Group,
        config: &MachineConfig,
    ) -> Result<Poll> {
        let key = org.to_ascii_lowercase();
        let known = lock(&self.pages).remove(&key).unwrap_or_default();
        let mut round = Round::new(self, token, org, known)?;
        let mut jobs = Vec::new();
        let result = round.waiting_jobs(group, config, &mut jobs);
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
                jobs,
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
        self.send(method, path, org, &token.secret, None, body)
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        org: &str,
        auth: &Secret,
        etag: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Answer> {
        let mut request = self
            .agent
            .request(method, &format!("{}{path}", self.api))
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", "2022-11-28")
            .set("Authorization", &format!("Bearer {}", auth.expose()));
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

/// The calls for one list or one round of one organization.
struct Round<'r, 'a> {
    github: &'r Github<'a>,
    token: &'r Token,
    org: &'r str,
    /// Pages of earlier rounds that this one has not asked for yet.
    known: Pages,
    seen: Pages,
    rate: Rate,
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
        })
    }

    fn waiting_jobs(
        &mut self,
        group: &Group,
        config: &MachineConfig,
        found: &mut Vec<WaitingJob>,
    ) -> Result<()> {
        let repos: Vec<RepoItem> = self.list("/installation/repositories", "repositories")?;
        for repo in repos {
            if repo.archived || repo.disabled || !group.allows_repo(&repo) {
                continue;
            }
            let class = if repo.private {
                Trust::Private
            } else {
                Trust::Public
            };
            let repo = repo.full_name;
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
                for job in jobs {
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
                        found.push(job);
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
        let answer = self.github.send("GET", url, self.org, secret, etag, None)?;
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
    fn allows_repo(&self, repo: &RepoItem) -> bool {
        let listed = |repos: &Vec<String>| {
            repos
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&repo.full_name))
        };
        (repo.private || self.public_allowed) && self.repos.as_ref().is_none_or(listed)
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

fn api_base(raw: &str) -> Result<String> {
    let base = raw.trim_end_matches('/');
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
    let allowed = match base.split_once("://") {
        Some(("https", rest)) => plain(rest),
        Some(("http", rest)) => plain(rest) && loopback(rest),
        _ => false,
    };
    if !allowed {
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
            format!("GitHub refused the connection of {org}; connect {org} again"),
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
