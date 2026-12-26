//! Connecting an organization: its administrator makes a GitHub App in the browser from
//! a form that is filled in already, and installs it. The App belongs to the
//! organization, and only this machine has its key.
//!
//! The browser needs a page of this machine for the form and for the way back. It is
//! served at a loopback address while the command runs. Every program on this machine can
//! read that page, so it has no secret. The random state in it only shows that a request
//! belongs to this run, and an App of another owner is refused.

use std::{
    io::{self, Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{
    Github, GithubOrg, MachineConfig, Token, Trust,
    check::{key_path, read_key},
    config::{DEFAULT_GROUP, change, contains, is_org_name},
    github::NewApp,
    load, upsert_org,
};

#[cfg(test)]
mod tests;

/// GitHub allows 34 characters for the name of an App.
const MAX_APP_NAME: usize = 34;
/// Time between two questions whether the App is installed.
const ASK: Duration = Duration::from_secs(2);
const MAX_REQUEST: usize = 16 * 1024;
/// Longest time for a browser to send its request.
const REQUEST_LIMIT: Duration = Duration::from_secs(2);

/// What to connect.
#[derive(Clone, Debug)]
pub struct ConnectRequest {
    pub org: String,
    /// Names of the runner groups, see [`GithubOrg`]. `None` keeps those of an earlier
    /// connection.
    pub group: Option<String>,
    pub private_group: Option<String>,
    pub public_group: Option<String>,
    /// How long to wait for the administrator.
    pub limit: Duration,
}

/// A finished connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Connected {
    pub org: String,
    pub app_id: u64,
    pub installation_id: u64,
    /// The App of the connection before this one. Nothing uses it any more.
    pub old_app: Option<u64>,
    /// Other runners of the organization with a label of this pool. They can take the
    /// jobs that are meant for this machine.
    pub other_runners: Vec<String>,
}

/// An App that exists and is not in use yet. With it, a run goes on where an earlier one
/// stopped. Its key is stored already.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    v: u32,
    /// As GitHub writes it.
    org: String,
    app_id: u64,
    slug: String,
}

impl Pending {
    /// Where the administrator installs it.
    fn install_url(&self) -> String {
        format!("https://github.com/apps/{}/installations/new", self.slug)
    }
}

/// Connect an organization, with the browser of its administrator at `listener`. `say`
/// gets lines for the person at the terminal.
///
/// A connection that exists goes on working until the new one is confirmed.
pub fn connect(
    home: &Home,
    host: &Host<'_>,
    github: &Github<'_>,
    listener: &TcpListener,
    request: &ConnectRequest,
    say: &dyn Fn(&str),
) -> Result<Connected> {
    let org = &request.org;
    if !is_org_name(org) {
        let message = format!("{org:?} is not the name of an organization");
        return Err(Error::usage("machine.bad_org", message));
    }
    let config = load(home, host)?.ok_or_else(not_joined)?;
    let failed = |error| Error::from_io("machine.connect_page", error);
    let address = listener.local_addr().map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let state = xqua_os::random_16_hex().map_err(failed)?;
    let mut run = Run {
        home,
        host,
        github,
        org,
        machine: &config.name,
        address,
        state,
        app: read_pending(home, host, org)?,
    };
    if let Some(app) = &run.app {
        let key = read_key(home, host, org, app.app_id)?;
        if !github.has_app(org, app.app_id, &key)? {
            // Somebody deleted it.
            remove(host, &pending_path(home, org))?;
            run.app = None;
        }
    }
    let result = run.serve(listener, request, say);
    let cleaned = remove_unused_keys(home, host, Some(org));
    let done = result?;
    cleaned.map(|()| done)
}

impl Run<'_> {
    /// Wait for the browser and for the installation.
    fn serve(
        &mut self,
        listener: &TcpListener,
        request: &ConnectRequest,
        say: &dyn Fn(&str),
    ) -> Result<Connected> {
        let (org, host, address) = (self.org, self.host, self.address);
        // Of a run that was killed.
        remove_unused_keys(self.home, host, Some(org))?;
        let limit = u64::try_from(request.limit.as_nanos()).unwrap_or(u64::MAX);
        let end = host.clock.mono_ns().saturating_add(limit);
        let mut ask_at = 0;
        if self.app.is_none() {
            say(&format!(
                "Open this page in a browser on this machine: http://{address}"
            ));
        }
        let mut told = false;
        let mut problem = None;
        loop {
            let now = host.clock.mono_ns();
            if let Some(app) = &self.app {
                if !told {
                    let url = app.install_url();
                    say(&format!(
                        "The GitHub App exists. Install it for {org}: {url}"
                    ));
                    told = true;
                }
                if now >= ask_at {
                    match self.installation(app) {
                        Ok(Some(id)) => return self.finish(app, id, request),
                        Ok(None) => problem = None,
                        // A new App is not known everywhere at once, and a line can fail for a
                        // moment.
                        Err(error) if WAIT_ON.contains(&error.code.as_str()) => {
                            problem = Some(error)
                        }
                        Err(error) => return Err(error),
                    }
                    ask_at = now + ASK.as_nanos() as u64;
                }
            }
            if now >= end {
                let what = match self.app {
                    None => "no GitHub App was made in time",
                    Some(_) => "the GitHub App was not installed in time",
                };
                let why = problem.map(|error| format!(" ({})", error.message));
                let why = why.unwrap_or_default();
                let message = format!("{what}{why}; run the same command again to go on");
                return Err(Error::operational("machine.connect_timeout", message));
            }
            match listener.accept() {
                Ok((stream, _)) => self.answer(stream)?,
                // Anything else concerns a single connection.
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

struct Run<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    github: &'a Github<'a>,
    org: &'a str,
    /// The name of the machine.
    machine: &'a str,
    address: SocketAddr,
    state: String,
    app: Option<Pending>,
}

/// An answer for the browser.
struct Page {
    status: u16,
    to: Option<String>,
    body: String,
}

fn page(status: u16, body: &str) -> Page {
    Page {
        status,
        to: None,
        body: body.to_string(),
    }
}

fn lead_to(url: String) -> Page {
    Page {
        status: 303,
        body: format!("<p><a href=\"{0}\">{0}</a></p>", escape(&url)),
        to: Some(url),
    }
}

impl Run<'_> {
    /// Answer one request. Fails only if this run cannot go on.
    fn answer(&mut self, mut stream: TcpStream) -> Result<()> {
        // Without a complete request there is nobody to answer.
        let Ok((path, host)) = read_request(&mut stream) else {
            return Ok(());
        };
        let (page, result) = match self.page(&path, &host) {
            Ok(page) => (page, Ok(())),
            Err(error) => {
                let text = "<p>This did not work. The terminal shows why.</p>";
                (page(502, text), Err(error))
            }
        };
        let _ = send(&mut stream, &page);
        result
    }

    fn page(&mut self, path: &str, host: &str) -> Result<Page> {
        // A page of the internet can give its own name to a loopback address.
        if host != self.address.to_string() {
            return Ok(page(400, "<p>This is not the address of this page.</p>"));
        }
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        match path {
            "/" => Ok(match &self.app {
                Some(app) => lead_to(app.install_url()),
                None => page(200, &self.form()),
            }),
            "/created" => self.created(query),
            _ => Ok(page(404, "<p>There is nothing here.</p>")),
        }
    }

    /// GitHub sent the browser back with a code for the new App.
    fn created(&mut self, query: &str) -> Result<Page> {
        let value = |name: &str| {
            let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
            pairs.find(|(key, _)| *key == name).map(|(_, value)| value)
        };
        let word =
            |text: &&str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric());
        let (Some(code), true) = (
            value("code").filter(word),
            value("state") == Some(self.state.as_str()),
        ) else {
            let text = "<p>This does not belong to the command that is running.</p>";
            return Ok(page(400, text));
        };
        if self.app.is_none() {
            let app = self.github.create_app(self.org, code)?;
            self.app = Some(self.keep(&app)?);
        }
        let app = self.app.as_ref().expect("an App");
        Ok(lead_to(app.install_url()))
    }

    /// Store the key of a new App, then its record.
    fn keep(&self, app: &NewApp) -> Result<Pending> {
        if !app.owner.eq_ignore_ascii_case(self.org) {
            let message = format!(
                "the GitHub App {} belongs to {} and not to {}; delete it at GitHub",
                app.slug, app.owner, self.org
            );
            return Err(Error::operational("machine.wrong_owner", message));
        }
        let key = key_path(self.home, self.org, app.id);
        self.write(&key, app.key.expose().as_bytes())?;
        let pending = Pending {
            v: 1,
            org: app.owner.clone(),
            app_id: app.id,
            slug: app.slug.clone(),
        };
        let text = serde_json::to_vec(&pending).map_err(|error| write_failed(error.into()))?;
        self.write(&pending_path(self.home, self.org), &text)?;
        Ok(pending)
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        let temp = self.home.cas_tmp();
        atomic_write(self.host.fs, &temp, path, bytes, FileMode::Private).map_err(write_failed)
    }

    /// The id of the installation of `app`, once there is one.
    fn installation(&self, app: &Pending) -> Result<Option<u64>> {
        let key = read_key(self.home, self.host, self.org, app.app_id)?;
        self.github.installation(self.org, app.app_id, &key)
    }

    /// Check the new connection, then use it.
    fn finish(
        &self,
        app: &Pending,
        installation: u64,
        request: &ConnectRequest,
    ) -> Result<Connected> {
        let config = load(self.home, self.host)?.ok_or_else(not_joined)?;
        let old = config.github.iter().find(|old| old.is(self.org)).cloned();
        let old_app = old.as_ref().map(|old| old.app_id);
        let mut entry = old.unwrap_or_else(|| GithubOrg {
            org: app.org.clone(),
            app_id: 0,
            installation_id: 0,
            group: DEFAULT_GROUP.to_string(),
            private_group: None,
            public_group: None,
            max_jobs: None,
        });
        // All else stays: the names of its users are made from its own one, and nobody
        // named the groups again.
        entry.app_id = app.app_id;
        entry.installation_id = installation;
        entry.group = request.group.clone().unwrap_or(entry.group);
        entry.private_group = request.private_group.clone().or(entry.private_group);
        entry.public_group = request.public_group.clone().or(entry.public_group);
        let key = read_key(self.home, self.host, self.org, app.app_id)?;
        let token = self.github.installation_token(&entry, &key)?;
        self.github.groups(&token, &entry)?;
        let other_runners = self.other_runners(&config, &token)?;
        // The supervisor reads the App and its key by this entry, so it changes from one
        // to the other in one step.
        let new = entry.clone();
        change(self.home, self.host, |config| {
            upsert_org(config, new);
            Ok(())
        })?;
        // The caller removes the old key.
        remove(self.host, &pending_path(self.home, self.org))?;
        Ok(Connected {
            org: entry.org,
            app_id: entry.app_id,
            installation_id: installation,
            old_app: old_app.filter(|id| *id != app.app_id),
            other_runners,
        })
    }

    fn other_runners(&self, config: &MachineConfig, token: &Token) -> Result<Vec<String>> {
        let pools = [Trust::Private, Trust::Public].map(|trust| config.pool_label(trust));
        let same = |labels: &[String]| pools.iter().flatten().any(|pool| contains(labels, pool));
        let runners = self.github.runners(token, self.org)?.into_iter();
        Ok(runners
            .filter(|runner| !config.is_own_runner(&runner.name) && same(&runner.labels))
            .map(|runner| runner.name)
            .collect())
    }

    /// The page with the form that GitHub turns into an App.
    fn form(&self) -> String {
        let manifest = json!({
            "name": self.app_name(),
            "url": "https://xqua.dev",
            "description": "Runs GitHub Actions jobs on a machine of this organization.",
            "redirect_url": format!("http://{}/created", self.address),
            "public": false,
            "default_permissions": {
                "organization_self_hosted_runners": "write",
                "actions": "read",
            },
        });
        format!(
            r#"<h1>Connect {org} to {machine}</h1>
<p>GitHub makes an App that belongs to {org}. Only this machine gets its key. It may:</p>
<ul><li>add and remove self-hosted runners of {org}</li>
<li>read the runs of GitHub Actions in the repositories that you choose</li></ul>
<form action="https://github.com/organizations/{org}/settings/apps/new?state={state}" method="post">
<input type="hidden" name="manifest" value="{manifest}">
<button type="submit">Go on at GitHub</button></form>"#,
            org = escape(self.org),
            machine = escape(self.machine),
            state = self.state,
            manifest = escape(&manifest.to_string()),
        )
    }

    /// Names of Apps are unique at GitHub, so it ends with four random digits.
    fn app_name(&self) -> String {
        let random = &self.state[self.state.len() - 4..];
        let room = MAX_APP_NAME - "xqua-".len() - 1 - random.len();
        let machine: String = self.machine.chars().take(room).collect();
        format!("xqua-{}-{random}", machine.trim_end_matches('-'))
    }
}

/// Errors of GitHub that can pass while an App is new.
const WAIT_ON: [&str; 4] = [
    "machine.unauthorized",
    "machine.github_unreachable",
    "machine.github_status",
    "machine.rate_limited",
];

/// Remove organizations, `org` or all, with the keys of their Apps, also of Apps that
/// were not installed yet. Returns their names. Refused while one of them has a job.
pub fn leave(home: &Home, host: &Host<'_>, org: Option<&str>) -> Result<Vec<String>> {
    let wanted = |entry: &GithubOrg| org.is_none_or(|org| entry.is(org));
    let config = load(home, host)?.ok_or_else(not_joined)?;
    let left: Vec<_> = config.github.into_iter().filter(wanted).collect();
    let pending: Vec<_> = pending_apps(home, host)?
        .into_iter()
        .filter(|app| org.is_none_or(|org| app.org.eq_ignore_ascii_case(org)))
        .collect();
    if left.is_empty() && pending.is_empty() {
        remove_unused_keys(home, host, org)?;
        let what = org.unwrap_or("any organization");
        let message = format!("this machine is not connected to {what}");
        return Err(Error::operational("machine.not_connected", message));
    }
    let busy = orgs_with_jobs(home, host)?;
    // A record without a readable name could belong to any of them.
    let is_busy = |name: &Option<String>| match name {
        Some(name) => left.iter().any(|entry| entry.is(name)),
        None => true,
    };
    if busy.iter().any(is_busy) {
        let message = "a job is still running; run `sudo xqua machine drain`, wait until \
                       `xqua machine ls` shows no job, and try again";
        return Err(Error::operational("machine.jobs_running", message));
    }
    change(home, host, |config| {
        config.github.retain(|entry| !wanted(entry));
        Ok(())
    })?;
    for app in &pending {
        remove(host, &pending_path(home, &app.org))?;
    }
    remove_unused_keys(home, host, org)?;
    let mut orgs: Vec<_> = left.into_iter().map(|entry| entry.org).collect();
    for app in pending {
        if !contains(&orgs, &app.org) {
            orgs.push(app.org);
        }
    }
    Ok(orgs)
}

/// Remove the keys of `org`, or of all organizations, that neither a connection nor an
/// App that waits for its installation uses.
fn remove_unused_keys(home: &Home, host: &Host<'_>, org: Option<&str>) -> Result<()> {
    let config = load(home, host)?;
    let connected = config.iter().flat_map(|config| &config.github);
    let connected = connected.map(|entry| key_path(home, &entry.org, entry.app_id));
    let pending = pending_apps(home, host)?.into_iter();
    let pending = pending.map(|app| key_path(home, &app.org, app.app_id));
    let used: Vec<_> = connected.chain(pending).collect();
    let dir = home.path("machine/keys");
    for name in names(host, &dir)? {
        // Names of organizations can have a `-` too.
        let owner = name.rsplit_once('-').map_or("", |(owner, _)| owner);
        let path = dir.join(&name);
        if org.is_none_or(|org| owner.eq_ignore_ascii_case(org)) && !used.contains(&path) {
            remove(host, &path)?;
        }
    }
    Ok(())
}

/// All Apps that wait for their installation.
fn pending_apps(home: &Home, host: &Host<'_>) -> Result<Vec<Pending>> {
    let mut apps = Vec::new();
    for name in names(host, &home.path("machine/connecting"))? {
        if let Some(org) = name.strip_suffix(".json") {
            apps.extend(read_pending(home, host, org)?);
        }
    }
    Ok(apps)
}

/// What is in the folder `dir`, if it exists.
fn names(host: &Host<'_>, dir: &Path) -> Result<Vec<String>> {
    match host.fs.read_dir(dir) {
        Ok(entries) => Ok(entries.into_iter().map(|entry| entry.name).collect()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(Vec::new())
        }
        Err(error) => Err(Error::from_io("machine.key_read", error)),
    }
}

/// The organization of each job that has a record.
fn orgs_with_jobs(home: &Home, host: &Host<'_>) -> Result<Vec<Option<String>>> {
    let failed = |error| Error::from_io("machine.job_read", error);
    let dir = home.path(crate::supervisor::JOBS);
    let entries = match host.fs.read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(failed(error)),
    };
    let mut orgs = Vec::new();
    for entry in entries {
        let text = match host.fs.read(&dir.join(&entry.name)) {
            Ok(text) => text,
            // It has just ended.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(failed(error)),
        };
        let job: Value = serde_json::from_slice(&text).unwrap_or_default();
        orgs.push(job["identity"]["user"]["org"].as_str().map(String::from));
    }
    Ok(orgs)
}

pub(crate) fn not_joined() -> Error {
    let message = "this machine takes no jobs yet; run `sudo xqua machine join --runner github`";
    Error::operational("machine.not_joined", message)
}

fn pending_path(home: &Home, org: &str) -> PathBuf {
    let name = format!("{}.json", org.to_ascii_lowercase());
    home.path("machine/connecting").join(name)
}

fn read_pending(home: &Home, host: &Host<'_>, org: &str) -> Result<Option<Pending>> {
    let path = pending_path(home, org);
    let text = match host.fs.read(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::from_io("machine.key_read", error)),
    };
    let pending: Option<Pending> = serde_json::from_slice(&text).ok();
    let pending = pending.filter(|pending| pending.v == 1);
    // Without its key the App cannot be used.
    let key = |pending: &Pending| key_path(home, org, pending.app_id);
    Ok(pending.filter(|pending| host.fs.metadata(&key(pending)).is_ok()))
}

fn remove(host: &Host<'_>, path: &Path) -> Result<()> {
    match host.fs.remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(write_failed(error)),
        _ => Ok(()),
    }
}

fn write_failed(error: io::Error) -> Error {
    Error::from_io("machine.key_write", error)
}

/// The path with its query, and the `Host` header, of a `GET` request.
fn read_request(stream: &mut TcpStream) -> io::Result<(String, String)> {
    let end = Instant::now() + REQUEST_LIMIT;
    // Some systems hand the mode of the listener on.
    stream.set_nonblocking(false)?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 2048];
    while !bytes.windows(4).any(|part| part == b"\r\n\r\n") {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || bytes.len() > MAX_REQUEST {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buffer)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => bytes.extend(&buffer[..n]),
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.split("\r\n");
    let mut words = lines.next().unwrap_or("").split(' ');
    let (Some("GET"), Some(path)) = (words.next(), words.next()) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let mut headers = lines.filter_map(|line| line.split_once(':'));
    let host = headers.find(|(name, _)| name.eq_ignore_ascii_case("host"));
    let host = host.map_or("", |(_, value)| value.trim());
    Ok((path.to_string(), host.to_string()))
}

fn send(stream: &mut TcpStream, page: &Page) -> io::Result<()> {
    let body = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>xqua</title>\
         <style>body{{font:16px system-ui;max-width:40em;margin:4em auto;padding:0 1em}}</style>\
         {}</html>",
        page.body
    );
    let to = page.to.iter().map(|url| format!("Location: {url}\r\n"));
    let head = format!(
        "HTTP/1.1 {} xqua\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; \
         frame-ancestors 'none'\r\n{}\r\n",
        page.status,
        body.len(),
        to.collect::<String>()
    );
    stream.set_write_timeout(Some(REQUEST_LIMIT))?;
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())
}

/// `text` for HTML, also inside double quotes.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
