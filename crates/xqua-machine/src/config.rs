//! `machine.toml`: what this machine runs and for which organizations. It holds
//! no secret. Unknown keys and versions are refused, because an ignored limit
//! would be unsafe.

use std::{fs::File, io};

use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, value};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{Source, Trust, UserIdentity, WaitingJob, connect::not_joined, tools::XCODE};

/// Added to the pool name in the label of runners for private repositories.
const PRIVATE_SUFFIX: &str = "-private";
/// How the labels of GitHub's own runners begin, in lower case.
const HOSTED_LABELS: [&str; 3] = ["macos", "ubuntu", "windows"];
/// Labels that GitHub's own documentation gives a meaning, in lower case.
const GENERAL_LABELS: &[&str] = &[
    "self-hosted",
    "macos",
    "linux",
    "windows",
    "arm64",
    "arm",
    "x64",
];
/// The group that every organization has.
pub(crate) const DEFAULT_GROUP: &str = "Default";
const VERSION: i64 = 1;
const PATH: &str = "machine/machine.toml";
const KEYS: &[&str] = &[
    "v",
    "id",
    "name",
    "pool",
    "jobs",
    "job_minutes",
    "tools",
    "github",
];
const ORG_KEYS: &[&str] = &[
    "org",
    "app_id",
    "installation_id",
    "group",
    "private_group",
    "public_group",
    "max_jobs",
];

/// The whole of `machine.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineConfig {
    /// Eight random hex characters, because two machines can share a host name.
    pub id: String,
    pub name: String,
    /// The label of this machine's runners is made from it.
    pub pool: String,
    /// Jobs at the same time, all organizations together.
    pub jobs: usize,
    /// Minutes after which a running job is stopped.
    pub job_minutes: u32,
    /// Labels of the installed tools, for example `rust` and `xcode-27`.
    pub tools: Vec<String>,
    pub github: Vec<GithubOrg>,
}

/// One connected organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GithubOrg {
    pub org: String,
    pub app_id: u64,
    pub installation_id: u64,
    /// Name of the runner group of all runners without one of their own class.
    pub group: String,
    /// The group of runners for private repositories.
    pub private_group: Option<String>,
    /// The group of runners for public repositories.
    pub public_group: Option<String>,
    /// Jobs of this organization at the same time. `None`: no limit of its own.
    pub max_jobs: Option<usize>,
}

impl MachineConfig {
    /// The labels of a runner that is registered for a job of the class `trust` that
    /// asks for the labels `asked`. `None` for untrusted jobs, because no runner here
    /// serves them.
    ///
    /// Private runners have no general label, so that only jobs which name their pool
    /// reach them. A runner has the Xcode label that the job asks for and no other,
    /// because it can use only one version.
    pub fn labels(&self, trust: Trust, asked: &[String]) -> Option<Vec<String>> {
        let mut labels = match trust {
            Trust::Public => vec![
                "self-hosted".to_string(),
                system_label().to_string(),
                chip_label().to_string(),
            ],
            Trust::Private => Vec::new(),
            Trust::Untrusted => return None,
        };
        labels.extend(self.pool_label(trust));
        let (xcodes, tools): (Vec<_>, Vec<_>) =
            self.tools.iter().partition(|tool| tool.starts_with(XCODE));
        labels.extend(tools.into_iter().cloned());
        let xcode = xcodes.into_iter().find(|tool| contains(asked, tool));
        labels.extend(xcode.cloned());
        Some(labels)
    }

    /// The labels of `job` that no runner of this machine can offer it. A job is
    /// taken only when there are none.
    pub fn missing_labels(&self, job: &WaitingJob) -> Vec<String> {
        let offered = self.labels(job.trust, &job.labels).unwrap_or_default();
        let missing = job.labels.iter().filter(|label| !contains(&offered, label));
        missing.cloned().collect()
    }

    /// The operating system users that this machine needs: one per organization, class
    /// and slot. An organization has as many slots as it may have jobs.
    pub fn users(&self) -> Vec<UserIdentity> {
        let mut users = Vec::new();
        for org in &self.github {
            let slots = org.max_jobs.unwrap_or(self.jobs).min(self.jobs);
            for trust in [Trust::Private, Trust::Public] {
                users.extend((1..=slots).map(|slot| UserIdentity {
                    source: Source::Gh,
                    trust,
                    org: org.org.clone(),
                    slot,
                }));
            }
        }
        users
    }

    /// The label that names this pool, which differs between the classes.
    pub(crate) fn pool_label(&self, trust: Trust) -> Option<String> {
        match trust {
            Trust::Public => Some(self.pool.clone()),
            Trust::Private => Some(format!("{}{PRIVATE_SUFFIX}", self.pool)),
            Trust::Untrusted => None,
        }
    }

    /// The name of a runner of this machine at GitHub. `run` has 16 hex characters.
    pub(crate) fn runner_name(&self, run: &str) -> String {
        format!("{}-{}-{run}", self.name, self.id)
    }

    /// Whether [`MachineConfig::runner_name`] made `runner`. Another machine can have the
    /// same name, or one that starts like it.
    pub(crate) fn is_own_runner(&self, runner: &str) -> bool {
        let run = runner.strip_prefix(&self.runner_name(""));
        run.is_some_and(|run| {
            let hex = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
            run.len() == 16 && run.bytes().all(hex)
        })
    }

    fn validate(&self) -> Result<()> {
        if self.id.len() != 8
            || !self
                .id
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid("id must be 8 lowercase hex characters"));
        }
        for (key, name) in [("name", &self.name), ("pool", &self.pool)] {
            let allowed = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
            if !is_word(name, 32, allowed) {
                return Err(invalid(format!(
                    "{key} {name:?} must be 1 to 32 characters of a-z, 0-9 and -, not starting with -"
                )));
            }
        }
        if self.pool.ends_with(PRIVATE_SUFFIX) {
            return Err(invalid(format!(
                "pool {:?} must not end with {PRIVATE_SUFFIX}, which marks runners for private repositories",
                self.pool
            )));
        }
        // Jobs that ask for GitHub's own runners would come here.
        if GENERAL_LABELS.contains(&self.pool.as_str())
            || HOSTED_LABELS
                .iter()
                .any(|label| self.pool.starts_with(label))
        {
            return Err(invalid(format!(
                "pool {:?} is a label of GitHub's own; choose another name, for example mini",
                self.pool
            )));
        }
        for (index, tool) in self.tools.iter().enumerate() {
            let allowed = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.');
            if !is_word(tool, 32, allowed) || self.tools[..index].contains(tool) {
                return Err(invalid(format!(
                    "tools: {tool:?} is not a tool or is listed twice"
                )));
            }
            // Such a tool would give a runner the label of another class or system.
            if GENERAL_LABELS.contains(&tool.as_str())
                || tool == &self.pool
                || tool.ends_with(PRIVATE_SUFFIX)
            {
                return Err(invalid(format!(
                    "tools: {tool:?} is a label with another meaning"
                )));
            }
        }
        for (key, number) in [
            ("jobs", self.jobs as u64),
            ("job_minutes", self.job_minutes.into()),
        ] {
            check_number(key, number)?;
        }
        for (index, org) in self.github.iter().enumerate() {
            org.validate()?;
            if self.github[..index].iter().any(|other| other.is(&org.org)) {
                return Err(invalid(format!("{} is listed twice", org.org)));
            }
        }
        Ok(())
    }
}

impl GithubOrg {
    /// Whether this is the entry of `org`. GitHub ignores the case of names.
    pub(crate) fn is(&self, org: &str) -> bool {
        self.org.eq_ignore_ascii_case(org)
    }

    /// Name of the runner group for the class `trust`.
    pub fn group_of(&self, trust: Trust) -> &str {
        let own = match trust {
            Trust::Private => &self.private_group,
            Trust::Public => &self.public_group,
            Trust::Untrusted => &None,
        };
        own.as_ref().unwrap_or(&self.group)
    }

    fn validate(&self) -> Result<()> {
        // The name becomes part of request paths.
        if !is_org_name(&self.org) {
            return Err(invalid(format!(
                "{:?} is not an organization name",
                self.org
            )));
        }
        let own = self.private_group.iter().chain(&self.public_group);
        for group in own.chain([&self.group]) {
            if group.is_empty() || group.chars().any(char::is_control) {
                return Err(invalid(format!("{group:?} is not a runner group name")));
            }
        }
        check_number("app_id", self.app_id)?;
        check_number("installation_id", self.installation_id)?;
        check_number("max_jobs", self.max_jobs.map_or(1, |n| n as u64))
    }
}

/// Whether `org` can be the name of an organization, and so also a file name.
pub(crate) fn is_org_name(org: &str) -> bool {
    is_word(org, 39, |b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `labels` has `label`. GitHub ignores the case of labels.
pub(crate) fn contains(labels: &[String], label: &str) -> bool {
    labels.iter().any(|own| own.eq_ignore_ascii_case(label))
}

/// GitHub's name of this system.
fn system_label() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macOS",
        "linux" => "Linux",
        "windows" => "Windows",
        other => other,
    }
}

/// GitHub's name of this processor type.
fn chip_label() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "ARM64",
        "x86_64" => "X64",
        other => other,
    }
}

/// Read `machine.toml`. `None` when this machine has none.
pub fn load(home: &Home, host: &Host<'_>) -> Result<Option<MachineConfig>> {
    let bytes = match host.fs.read(&home.path(PATH)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::from_io("machine.config_read", error)),
    };
    parse_config(&bytes).map(Some)
}

/// The configuration in the text of a `machine.toml`.
pub(crate) fn parse_config(bytes: &[u8]) -> Result<MachineConfig> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("not UTF-8"))?;
    let config = parse(text)?;
    config.validate()?;
    Ok(config)
}

/// Validate `config` and replace `machine.toml` with it atomically.
pub fn store(home: &Home, host: &Host<'_>, config: &MachineConfig) -> Result<()> {
    config.validate()?;
    atomic_write(
        host.fs,
        &home.cas_tmp(),
        &home.path(PATH),
        render(config)?.as_bytes(),
        FileMode::Private,
    )
    .map_err(|e| Error::from_io("machine.config_write", e))
}

/// Add `org`, or replace the entry of the same organization.
pub fn upsert_org(config: &mut MachineConfig, org: GithubOrg) {
    match config.github.iter_mut().find(|old| old.is(&org.org)) {
        Some(old) => *old = org,
        None => config.github.push(org),
    }
}

/// What `machine join` can set. `None` keeps what is there.
#[derive(Clone, Debug, Default)]
pub struct JoinRequest {
    pub pool: Option<String>,
    pub jobs: Option<usize>,
    pub job_minutes: Option<u32>,
}

/// Make this computer a machine that takes jobs, or change what it is. Its connections
/// stay. `host_name` becomes its name the first time.
pub fn join(
    home: &Home,
    host: &Host<'_>,
    host_name: &str,
    request: &JoinRequest,
) -> Result<MachineConfig> {
    let _one = lock(home, host)?;
    let mut config = match load(home, host)? {
        Some(config) => config,
        None => {
            let random = xqua_os::random_16_hex();
            let random = random.map_err(|error| Error::from_io("machine.random", error))?;
            MachineConfig {
                id: random[..8].to_string(),
                name: machine_name(host_name),
                pool: "mac".to_string(),
                jobs: 1,
                job_minutes: 120,
                tools: Vec::new(),
                github: Vec::new(),
            }
        }
    };
    config.pool = request.pool.clone().unwrap_or(config.pool);
    config.jobs = request.jobs.unwrap_or(config.jobs);
    config.job_minutes = request.job_minutes.unwrap_or(config.job_minutes);
    store(home, host, &config)?;
    Ok(config)
}

/// Read `machine.toml`, let `change` change it, and write it. The commands and the
/// supervisor do this one after the other.
pub(crate) fn change(
    home: &Home,
    host: &Host<'_>,
    change: impl FnOnce(&mut MachineConfig) -> Result<()>,
) -> Result<MachineConfig> {
    let _one = lock(home, host)?;
    let mut config = load(home, host)?.ok_or_else(not_joined)?;
    change(&mut config)?;
    store(home, host, &config)?;
    Ok(config)
}

/// Hold the lock of `machine.toml` until the file is dropped. It is held for one change
/// only, and no other lock is taken meanwhile.
fn lock(home: &Home, host: &Host<'_>) -> Result<File> {
    let failed = |error| Error::from_io("machine.config_write", error);
    host.fs
        .create_dir_all(&home.path("machine"))
        .map_err(failed)?;
    let file = File::create(home.path("machine/config.lock")).map_err(failed)?;
    file.lock().map_err(failed)?;
    Ok(file)
}

/// A name for a machine, from the one of its computer.
fn machine_name(host: &str) -> String {
    let host = host.split('.').next().unwrap_or(host).to_ascii_lowercase();
    let mut name = String::new();
    for c in host.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    name.truncate(32);
    match name.trim_end_matches('-') {
        "" => "mac".to_string(),
        name => name.to_string(),
    }
}

fn parse(text: &str) -> Result<MachineConfig> {
    let doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| invalid(e.to_string()))?;
    match doc.get("v").map(Item::as_integer) {
        Some(Some(VERSION)) => {}
        _ => {
            return Err(Error::operational(
                "machine.config_version",
                format!("{PATH} must have v = {VERSION}; a newer xqua may have written it"),
            ));
        }
    }
    known_keys(&doc, KEYS)?;
    let github = match doc.get("github") {
        None => Vec::new(),
        Some(item) => item
            .as_array_of_tables()
            .ok_or_else(|| invalid("github must be written as [[github]]"))?
            .iter()
            .map(parse_org)
            .collect::<Result<_>>()?,
    };
    let tools = match doc.get("tools") {
        None => Vec::new(),
        Some(item) => item
            .as_array()
            .and_then(|tools| tools.iter().map(|t| t.as_str().map(String::from)).collect())
            .ok_or_else(|| invalid("tools must be a list of strings"))?,
    };
    Ok(MachineConfig {
        id: string(&doc, "id")?,
        name: string(&doc, "name")?,
        pool: string(&doc, "pool")?,
        jobs: number(&doc, "jobs")?.unwrap_or(1),
        job_minutes: number(&doc, "job_minutes")?.unwrap_or(120),
        tools,
        github,
    })
}

fn parse_org(table: &Table) -> Result<GithubOrg> {
    known_keys(table, ORG_KEYS)?;
    Ok(GithubOrg {
        org: string(table, "org")?,
        app_id: required(number(table, "app_id")?, "app_id")?,
        installation_id: required(number(table, "installation_id")?, "installation_id")?,
        group: optional_string(table, "group")?.unwrap_or_else(|| DEFAULT_GROUP.to_string()),
        private_group: optional_string(table, "private_group")?,
        public_group: optional_string(table, "public_group")?,
        max_jobs: number(table, "max_jobs")?,
    })
}

fn render(config: &MachineConfig) -> Result<String> {
    let mut doc = DocumentMut::new();
    doc["v"] = value(VERSION);
    doc["id"] = value(&config.id);
    doc["name"] = value(&config.name);
    doc["pool"] = value(&config.pool);
    doc["jobs"] = integer("jobs", config.jobs as u64)?;
    doc["job_minutes"] = integer("job_minutes", config.job_minutes.into())?;
    doc["tools"] = value(config.tools.iter().collect::<Array>());
    let mut orgs = ArrayOfTables::new();
    for org in &config.github {
        let mut table = Table::new();
        table["org"] = value(&org.org);
        table["app_id"] = integer("app_id", org.app_id)?;
        table["installation_id"] = integer("installation_id", org.installation_id)?;
        table["group"] = value(&org.group);
        for (key, group) in [
            ("private_group", &org.private_group),
            ("public_group", &org.public_group),
        ] {
            if let Some(group) = group {
                table[key] = value(group);
            }
        }
        if let Some(max) = org.max_jobs {
            table["max_jobs"] = integer("max_jobs", max as u64)?;
        }
        orgs.push(table);
    }
    if !orgs.is_empty() {
        doc["github"] = Item::ArrayOfTables(orgs);
    }
    Ok(doc.to_string())
}

fn invalid(reason: impl std::fmt::Display) -> Error {
    Error::operational("machine.config", format!("{PATH}: {reason}"))
}

/// Whether `text` has 1 to `max` allowed characters and starts with a letter or digit.
fn is_word(text: &str, max: usize, allowed: impl Fn(u8) -> bool) -> bool {
    text.len() <= max
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text.bytes().all(allowed)
}

/// TOML integers are signed, so a larger number could not be read back.
fn check_number(key: &str, number: u64) -> Result<()> {
    if number == 0 {
        return Err(invalid(format!("{key} must be at least 1")));
    }
    integer(key, number).map(|_| ())
}

fn integer(key: &str, number: u64) -> Result<Item> {
    i64::try_from(number)
        .map(value)
        .map_err(|_| invalid(format!("{key} is too large")))
}

fn known_keys(table: &Table, known: &[&str]) -> Result<()> {
    match table.iter().find(|(key, _)| !known.contains(key)) {
        Some((key, _)) => Err(invalid(format!("unknown key {key:?}"))),
        None => Ok(()),
    }
}

fn required<T>(found: Option<T>, key: &str) -> Result<T> {
    found.ok_or_else(|| invalid(format!("{key} is missing")))
}

fn string(table: &Table, key: &str) -> Result<String> {
    let item = required(table.get(key), key)?;
    item.as_str()
        .map(String::from)
        .ok_or_else(|| invalid(format!("{key} must be a string")))
}

fn optional_string(table: &Table, key: &str) -> Result<Option<String>> {
    table.get(key).map(|_| string(table, key)).transpose()
}

fn number<T: TryFrom<i64>>(table: &Table, key: &str) -> Result<Option<T>> {
    let Some(item) = table.get(key) else {
        return Ok(None);
    };
    item.as_integer()
        .and_then(|number| T::try_from(number).ok())
        .map(Some)
        .ok_or_else(|| invalid(format!("{key} must be a number in its valid range")))
}

#[cfg(test)]
mod tests {
    use xqua_home::MapEnv;

    use super::*;

    fn home(tag: &str) -> Home {
        let root = xqua_test_support::home(tag);
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        Home::resolve(&env, &Host::real()).expect("resolve")
    }

    fn org(name: &str, app_id: u64) -> GithubOrg {
        GithubOrg {
            org: name.to_string(),
            app_id,
            installation_id: 456,
            group: "Default".to_string(),
            private_group: None,
            public_group: None,
            max_jobs: None,
        }
    }

    fn config() -> MachineConfig {
        MachineConfig {
            id: "0a1b2c3d".to_string(),
            name: "mac-mini-1".to_string(),
            pool: "mini".to_string(),
            jobs: 2,
            job_minutes: 90,
            tools: ["rust", "xcode-26", "xcode-27"].map(String::from).to_vec(),
            github: vec![
                org("Example-Org", 123),
                GithubOrg {
                    group: "Mac \"Minis\"".to_string(),
                    private_group: Some("private".to_string()),
                    max_jobs: Some(1),
                    ..org("other", 7)
                },
            ],
        }
    }

    fn load_text(home: &Home, text: &str) -> Result<Option<MachineConfig>> {
        let path = home.path("machine/machine.toml");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(path, text).expect("write");
        load(home, &Host::real())
    }

    const MINIMAL: &str = r#"
v = 1
id = "0a1b2c3d"
name = "mac-mini-1"
pool = "mini"

[[github]]
org = "Example-Org"
app_id = 123
installation_id = 456
"#;

    #[test]
    fn config_round_trips() {
        let home = home("mcfg");
        let host = Host::real();
        assert_eq!(load(&home, &host).expect("absent"), None);
        store(&home, &host, &config()).expect("store");
        assert_eq!(load(&home, &host).expect("load"), Some(config()));

        let read = load_text(&home, MINIMAL).expect("load").expect("some");
        assert_eq!((read.jobs, read.job_minutes), (1, 120));
        assert!(read.tools.is_empty());
        assert_eq!(read.github, [org("Example-Org", 123)]);
    }

    #[test]
    fn join_makes_the_machine_and_keeps_its_connections() {
        let home = home("mjoin");
        let host = Host::real();
        let request = JoinRequest::default();
        let first = join(&home, &host, "Mac mini\u{2019}s.local", &request).expect("join");
        assert_eq!(
            (first.name.as_str(), first.pool.as_str()),
            ("mac-mini-s", "mac")
        );
        assert_eq!((first.jobs, first.job_minutes), (1, 120));
        assert_eq!(first.id.len(), 8);
        assert_eq!(join(&home, &host, "", &request).expect("again"), first);

        let mut config = first.clone();
        config.github.push(org("Example-Org", 1));
        store(&home, &host, &config).expect("store");
        let request = JoinRequest {
            pool: Some("mini".to_string()),
            jobs: Some(3),
            job_minutes: Some(300),
        };
        let second = join(&home, &host, "renamed", &request).expect("join");
        config.pool = "mini".to_string();
        config.jobs = 3;
        config.job_minutes = 300;
        assert_eq!(second, config);
        let bad = JoinRequest {
            pool: Some("x-private".to_string()),
            ..JoinRequest::default()
        };
        join(&home, &host, "m", &bad).expect_err("label of another class");
        assert_eq!(load(&home, &host).expect("load"), Some(config));
    }

    #[test]
    fn unusable_host_name_becomes_mac() {
        for (name, wanted) in [
            ("", "mac"),
            ("---", "mac"),
            ("\u{65e5}\u{672c}", "mac"),
            ("-A.b", "a"),
            (&"x".repeat(50), &"x".repeat(32)),
        ] {
            assert_eq!(machine_name(name), wanted, "{name}");
        }
    }

    #[test]
    fn each_class_has_its_group() {
        let orgs = config().github;
        let groups = |org: &GithubOrg| {
            [Trust::Private, Trust::Public].map(|trust| org.group_of(trust).to_string())
        };
        assert_eq!(groups(&orgs[0]), ["Default", "Default"]);
        assert_eq!(groups(&orgs[1]), ["private", "Mac \"Minis\""]);
    }

    #[test]
    fn unknown_key_and_version_are_refused() {
        let home = home("mkey");
        for (from, to, code) in [
            ("v = 1", "v = 2", "machine.config_version"),
            ("v = 1\n", "", "machine.config_version"),
            ("v = 1", "v = 1\njob = 4", "machine.config"),
            (
                "app_id = 123",
                "app_id = 123\nmax_job = 1",
                "machine.config",
            ),
            ("app_id = 123", "app_id = \"123\"", "machine.config"),
            ("app_id = 123\n", "", "machine.config"),
            ("v = 1", "v = 1\ntools = \"rust\"", "machine.config"),
            ("v = 1", "v = 1\ntools = [1]", "machine.config"),
            ("[[github]]", "[github]", "machine.config"),
        ] {
            let text = MINIMAL.replace(from, to);
            let error = load_text(&home, &text).expect_err(to);
            assert_eq!(error.code, code, "{to}: {error}");
        }
    }

    #[test]
    fn bad_names_are_refused() {
        let home = home("mname");
        let host = Host::real();
        let refused = |change: &dyn Fn(&mut MachineConfig), what: &str| {
            let mut bad = config();
            change(&mut bad);
            let error = store(&home, &host, &bad).expect_err(what);
            assert_eq!(error.code, "machine.config", "{what}: {error}");
        };
        let long = "a".repeat(33);
        for name in ["", "../x", "-x", "Mini", "a.b", &long] {
            refused(&|c| c.name = name.to_string(), name);
            refused(&|c| c.pool = name.to_string(), name);
        }
        for org in ["", "../x", "a/b", "-x"] {
            refused(&|c| c.github[0].org = org.to_string(), org);
        }
        refused(
            &|c| c.pool = "mini-private".to_string(),
            "label of another class",
        );
        // Jobs that ask for GitHub's own runners must not come here.
        for pool in [
            "macos",
            "macos-26",
            "macos-latest-xlarge",
            "ubuntu-24-04",
            "windows-latest",
            "self-hosted",
            "linux",
            "arm64",
            "x64",
            "MacOS-26",
        ] {
            refused(&|c| c.pool = pool.to_string(), pool);
        }
        for tool in [
            "",
            "Rust",
            "a b",
            "xcode-26",
            "self-hosted",
            "arm64",
            "mini",
            "x-private",
        ] {
            refused(&|c| c.tools.push(tool.to_string()), tool);
        }
        refused(&|c| c.id = "0A1B2C3D".to_string(), "id");
        refused(&|c| c.github[0].group = "a\nb".to_string(), "group");
        refused(&|c| c.github[1].org = "example-org".to_string(), "same org");
        refused(&|c| c.jobs = 0, "no jobs");
        refused(&|c| c.github[0].max_jobs = Some(0), "no jobs for an org");
        refused(&|c| c.github[0].app_id = u64::MAX, "app id");
        assert!(!home.path("machine").exists(), "nothing is written");
    }

    #[test]
    fn every_org_class_and_slot_has_its_user() {
        let users = config().users();
        let labels: Vec<_> = users.iter().map(UserIdentity::label).collect();
        assert_eq!(
            labels,
            [
                "gh-ci-private--Example-Org--slot1",
                "gh-ci-private--Example-Org--slot2",
                "gh-ci-public--Example-Org--slot1",
                "gh-ci-public--Example-Org--slot2",
                // Its own limit is one job.
                "gh-ci-private--other--slot1",
                "gh-ci-public--other--slot1",
            ]
        );
    }

    fn strings(labels: &[&str]) -> Vec<String> {
        labels.iter().map(|label| label.to_string()).collect()
    }

    #[test]
    fn private_runner_has_no_general_label() {
        let config = config();
        let private = config.labels(Trust::Private, &[]).expect("private");
        assert_eq!(private, ["mini-private", "rust"]);
        let public = config.labels(Trust::Public, &[]).expect("public");
        let expected = ["self-hosted", system_label(), chip_label(), "mini", "rust"];
        assert_eq!(public, expected);
        assert_eq!(config.labels(Trust::Untrusted, &[]), None);
    }

    #[test]
    fn runner_has_at_most_one_xcode_label() {
        let config = config();
        for (asked, xcode) in [
            (vec!["mini"], None),
            (vec!["XCODE-26"], Some("xcode-26")),
            (vec!["xcode-27", "mini"], Some("xcode-27")),
            (vec!["xcode-27", "xcode-26"], Some("xcode-26")),
            (vec!["xcode-25"], None),
        ] {
            let labels = config
                .labels(Trust::Public, &strings(&asked))
                .expect("labels");
            let found: Vec<_> = labels.iter().filter(|l| l.starts_with("xcode")).collect();
            assert_eq!(found, xcode.iter().collect::<Vec<_>>(), "{asked:?}");
        }
    }

    #[test]
    fn missing_labels_are_named() {
        let config = config();
        let missing = |trust, labels: &[&str]| {
            config.missing_labels(&WaitingJob {
                org: "o".to_string(),
                repo: "o/r".to_string(),
                trust,
                job_id: 1,
                labels: strings(labels),
                queued_at: 0,
            })
        };
        let none: [&str; 0] = [];
        assert_eq!(
            missing(Trust::Public, &["Self-Hosted", "mini", "rust", "xcode-27"]),
            none
        );
        assert_eq!(
            missing(Trust::Public, &["mini", "android", "mini-private"]),
            ["android", "mini-private"]
        );
        assert_eq!(
            missing(Trust::Private, &["mini-private", "self-hosted"]),
            ["self-hosted"]
        );
        // No runner can use two versions.
        assert_eq!(
            missing(Trust::Private, &["xcode-27", "xcode-26"]),
            ["xcode-27"]
        );
        assert_eq!(missing(Trust::Untrusted, &["mini"]), ["mini"]);
    }

    #[test]
    fn upsert_replaces_same_org_ignoring_case() {
        let mut config = config();
        upsert_org(&mut config, org("EXAMPLE-org", 999));
        assert_eq!(config.github.len(), 2);
        assert_eq!(config.github[0], org("EXAMPLE-org", 999));
        upsert_org(&mut config, org("third", 3));
        assert_eq!(config.github.len(), 3);
    }
}
