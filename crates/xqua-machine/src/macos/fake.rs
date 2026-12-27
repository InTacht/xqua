//! A Mac without a Mac: it understands the programs that the helper calls, and nothing
//! else. What must never happen is a panic here.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use super::*;

#[derive(Clone)]
pub(crate) struct FakeMac {
    state: Arc<Mutex<MacState>>,
    /// The user and group of the tests, who own the files of all job users.
    owner: (u32, u32),
}

#[derive(Default)]
pub(crate) struct MacState {
    ns: u64,
    /// All users with their properties.
    pub(crate) users: BTreeMap<String, BTreeMap<String, String>>,
    pub(crate) groups: BTreeMap<String, i64>,
    /// More groups of all new users.
    pub(crate) more_groups: Vec<u32>,
    pub(crate) processes: Vec<Process>,
    /// The launchd jobs by name, and whether they run.
    pub(crate) jobs: BTreeMap<String, bool>,
    /// More lines of `ps`.
    pub(crate) more_ps: String,
    pub(crate) crontabs: BTreeSet<String>,
    pub(crate) mounts: Vec<Mount>,
    /// The owner and the disks of each attached image.
    pub(crate) images: Vec<(u32, Vec<String>)>,
    /// The user and the number of each entry.
    pub(crate) at: Vec<(u32, u32)>,
    /// What every runner got.
    pub(crate) starts: Vec<Start>,
    /// Every call as `user program arguments`, with `root` or the id.
    pub(crate) calls: Vec<String>,
    pub(crate) rules: String,
    pub(crate) firewall_on: bool,
    pub(crate) tokens: Vec<String>,
    /// Whether the firewall lets job users reach this Mac, and the internet.
    pub(crate) inside_open: bool,
    pub(crate) outside_closed: bool,
    /// The services of xqua that launchd knows.
    pub(crate) services: BTreeSet<String>,
    /// One of them that does not end.
    pub(crate) stuck_service: Option<&'static str>,
    /// The script that installs Rust fails.
    pub(crate) fail_rust: bool,
    /// Where an installed Rust puts one more link.
    pub(crate) rust_link: Option<PathBuf>,
    /// Who signed every package.
    pub(crate) signed_by: String,
    /// Programs that say no.
    pub(crate) refuse: Vec<&'static str>,
    pub(crate) xcode_version: String,
    /// Versions of Xcode that do not work.
    pub(crate) broken_xcodes: Vec<&'static str>,
    /// launchd does not take new jobs.
    pub(crate) fail_bootstrap: bool,
    /// Programs that fail.
    pub(crate) broken: Vec<&'static str>,
}

pub(crate) struct Process {
    pub(crate) user: u32,
    /// How many times it comes back after a kill.
    pub(crate) lives: u32,
}

impl FakeMac {
    pub(crate) fn new(owner: (u32, u32)) -> Self {
        let root = BTreeMap::from([("UniqueID".to_string(), "0".to_string())]);
        Self {
            state: Arc::new(Mutex::new(MacState {
                ns: 1_000_000_000_000_000,
                users: BTreeMap::from([("root".to_string(), root)]),
                signed_by: "signed Apple Software".to_string(),
                xcode_version: "27.3".to_string(),
                groups: BTreeMap::from([("wheel".to_string(), 0), ("staff".to_string(), 20)]),
                ..MacState::default()
            })),
            owner,
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, MacState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn pass(&self, seconds: u64) {
        self.state().ns += seconds * 1_000_000_000;
    }

    /// The id of a user.
    pub(crate) fn id(&self, name: &str) -> u32 {
        let id = self.state().users[name]["UniqueID"].clone();
        id.parse().expect("id")
    }

    /// Whether the runner of a user has ended.
    pub(crate) fn end_job(&self, name: &str) {
        let id = self.id(name);
        let mut state = self.state();
        *state.jobs.get_mut(name).expect("job") = false;
        state.processes.retain(|process| process.user != id);
    }
}

impl Clock for FakeMac {
    fn mono_ns(&self) -> u64 {
        self.state().ns
    }

    fn wall_ms(&self) -> u64 {
        self.state().ns / 1_000_000
    }
}

impl System for FakeMac {
    fn run(&self, call: &Call<'_>) -> io::Result<ToolOutput> {
        self.state().run(call)
    }

    fn mounts(&self) -> io::Result<Vec<Mount>> {
        Ok(self.state().mounts.clone())
    }

    fn owner(&self, _id: JobId) -> (u32, u32) {
        self.owner
    }

    fn supervisor(&self) -> (u32, u32) {
        self.owner
    }

    fn admins(&self) -> u32 {
        self.owner.1
    }

    fn listen(&self, _address: Ipv4Addr) -> io::Result<TcpListener> {
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    }

    fn pause(&self, time: Duration) {
        self.state().ns += time.as_nanos() as u64;
        std::thread::yield_now();
    }
}

fn answer(code: i32, stdout: impl Into<String>) -> io::Result<ToolOutput> {
    Ok(ToolOutput {
        code: Some(code),
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

impl MacState {
    fn number(&self, name: &str) -> Option<i64> {
        self.users.get(name)?.get("UniqueID")?.parse().ok()
    }

    fn run(&mut self, call: &Call<'_>) -> io::Result<ToolOutput> {
        let user = call.user.map(|(_, id)| u32::from(id));
        let who = user.map_or("root".to_string(), |id| id.to_string());
        let line = format!("{who} {} {}", call.program, call.args.join(" "));
        assert!(
            !line.contains("SECRET") && !call.input.contains("SECRET"),
            "{line}"
        );
        self.calls.push(line.clone());
        // Each call takes a moment.
        self.ns += 1_000_000;
        if self.broken.contains(&call.program) {
            return answer(70, "");
        }
        let args = call.args;
        match (call.program, user, args) {
            (DSCL, None, [".", "-list", "/Users", "UniqueID"]) => {
                let mut text = String::new();
                for name in self.users.keys() {
                    if let Some(id) = self.number(name) {
                        text += &format!("{name:<24} {id}\n");
                    }
                }
                answer(0, text)
            }
            (DSCL, None, [".", "-list", "/Users"]) => {
                let lines = self.users.keys().map(|name| format!("{name}\n"));
                answer(0, lines.collect::<String>())
            }
            (DSCL, None, [".", "-list", "/Groups", "PrimaryGroupID"]) => {
                let lines = self.groups.iter().map(|(n, id)| format!("{n}   {id}\n"));
                answer(0, lines.collect::<String>())
            }
            (DSCL, None, [".", "-create", path, rest @ ..]) => {
                let name = path.strip_prefix("/Users/").expect("a user");
                if self.users.contains_key(name) && rest.first() == Some(&"GeneratedUID") {
                    return answer(40, "attribute status: eDSPermissionError");
                }
                let user = self.users.entry(name.to_string()).or_default();
                match rest {
                    [] => {}
                    [key, value] => {
                        user.insert(key.to_string(), value.to_string());
                    }
                    _ => panic!("{line}"),
                }
                answer(0, "")
            }
            (DSCL, None, [".", "-delete", path]) => {
                let name = path.strip_prefix("/Users/").expect("a user");
                self.users.remove(name).expect("a user");
                answer(0, "")
            }
            (DSEDITGROUP, None, ["-q", "-o", "create", "-i", id, name]) => {
                self.groups
                    .insert(name.to_string(), id.parse().expect("id"));
                answer(0, "")
            }
            (DSEDITGROUP, None, ["-q", "-o", "delete", name]) => {
                self.groups.remove(*name).expect("a group");
                answer(0, "")
            }
            (ID, None, ["-P", name]) => match self.users.get(*name) {
                Some(user) => {
                    let get = |key| user.get(key).map_or("", String::as_str);
                    let text = format!(
                        "{name}:********:{}:{}::0:0:{}:{}:{}\n",
                        get("UniqueID"),
                        get("PrimaryGroupID"),
                        get("RealName"),
                        get("NFSHomeDirectory"),
                        get("UserShell"),
                    );
                    answer(0, text)
                }
                None => answer(1, ""),
            },
            (ID, None, ["-G", name]) => {
                let more = self.more_groups.iter().map(|id| format!(" {id}"));
                let first = &self.users[*name]["PrimaryGroupID"];
                answer(0, format!("{first} 12 61{}\n", more.collect::<String>()))
            }
            (LAUNCHCTL, None, ["list"]) => {
                let mut text = "PID\tStatus\tLabel\n1\t0\tcom.apple.x\n".to_string();
                for (name, running) in &self.jobs {
                    let pid = if *running { "77" } else { "-" };
                    text += &format!("{pid}\t0\t{JOB_LABEL}{name}\n");
                }
                for label in &self.services {
                    text += &format!("55\t0\t{label}\n");
                }
                answer(0, text)
            }
            (LAUNCHCTL, None, ["bootstrap", "system", list]) if list.contains("/services/") => {
                use std::os::unix::fs::MetadataExt as _;
                let list = Path::new(list);
                let mode = std::fs::metadata(list).expect("list").mode();
                assert_eq!(mode & 0o777, 0o644);
                let name = list.file_stem().expect("name").to_str().expect("text");
                assert!(
                    self.services.insert(name.to_string()),
                    "it is loaded already"
                );
                answer(0, "")
            }
            (LAUNCHCTL, None, ["bootout", target])
                if [HELPER_LABEL, SUPERVISOR_LABEL]
                    .iter()
                    .any(|l| target.ends_with(l)) =>
            {
                let label = target.strip_prefix("system/").expect("a service");
                if self.stuck_service == Some(label) {
                    return answer(0, "");
                }
                let known = self.services.remove(label);
                answer(if known { 0 } else { 3 }, "")
            }
            (LAUNCHCTL, None, ["bootstrap", ..]) if self.fail_bootstrap => answer(5, ""),
            (LAUNCHCTL, None, ["bootstrap", "system", list]) => {
                use std::os::unix::fs::MetadataExt as _;
                let list = Path::new(list);
                let mode = std::fs::metadata(list).expect("list").mode();
                assert_eq!(mode & 0o777, 0o600);
                let text = std::fs::read_to_string(list).expect("list");
                assert!(!text.contains("SECRET"), "{text}");
                let name = list.file_stem().expect("name").to_str().expect("text");
                assert!(!self.jobs.contains_key(name), "it is loaded already");
                assert!(text.contains(&format!("<string>{JOB_LABEL}{name}</string>")));
                let start = take_start(list.parent().expect("folder"), name).expect("start");
                self.processes.push(Process {
                    user: start.id.into(),
                    lives: 0,
                });
                self.jobs.insert(name.to_string(), true);
                self.starts.push(start);
                answer(0, "")
            }
            (LAUNCHCTL, None, ["bootout", target]) => {
                if let Some(name) = target.strip_prefix(&format!("system/{JOB_LABEL}")) {
                    return answer(
                        if self.jobs.remove(name).is_some() {
                            0
                        } else {
                            3
                        },
                        "",
                    );
                }
                let id = target.strip_prefix("user/").expect("a user");
                assert!(JobId::try_from(id.parse::<u32>().expect("id")).is_ok());
                answer(3, "")
            }
            (KILL, Some(id), ["-9", "-1"]) => {
                self.processes.retain_mut(|process| {
                    let stays = process.user != id || process.lives > 0;
                    if process.user == id && process.lives != u32::MAX {
                        process.lives = process.lives.saturating_sub(1);
                    }
                    stays
                });
                answer(0, "")
            }
            (PS, None, ["-ax", "-o", "uid=", "-o", "ruid=", "-o", "stat="]) => {
                let lines = self.processes.iter();
                let lines = lines.map(|p| format!("{0:>5} {0:>5} S\n", p.user));
                let (lines, more) = (lines.collect::<String>(), &self.more_ps);
                answer(0, format!("    0     0 Ss\n{lines}{more}"))
            }
            // As root it would detach what anybody has, so that is not known here.
            (UMOUNT, Some(id), ["-f", path]) => {
                // The last one covers the others.
                let on = |mount: &Mount| mount.path == Path::new(path);
                let found = self.mounts.iter().rposition(on);
                let own = found.filter(|at| self.mounts[*at].owner == id);
                match own.filter(|_| !self.refuse.contains(&UMOUNT)) {
                    Some(at) => drop(self.mounts.remove(at)),
                    None => return answer(1, ""),
                }
                answer(0, "")
            }
            (HDIUTIL, None, ["info", "-plist"]) => {
                let images = self.images.iter().map(|(owner, disks)| {
                    let disk = |disk| serde_json::json!({"dev-entry": disk, "content-hint": ""});
                    let disks: Vec<_> = disks.iter().map(disk).collect();
                    serde_json::json!({"owner-uid": owner, "system-entities": disks})
                });
                let images: Vec<_> = images.collect();
                answer(0, serde_json::json!({ "images": images }).to_string())
            }
            (PLUTIL, None, ["-convert", "json", "-o", "-", "-"]) => answer(0, call.input),
            (program, Some(id), ["machine", "eject", disk]) if program.ends_with("bin/xqua") => {
                let has = |(_, disks): &(u32, Vec<String>)| disks.iter().any(|own| own == disk);
                let found = self.images.iter().position(has);
                let own = found.filter(|at| {
                    let (owner, disks) = &self.images[*at];
                    *owner == id && !self.mounts.iter().any(|m| disks.contains(&m.from))
                });
                match own.filter(|_| !self.refuse.contains(&"eject")) {
                    Some(at) => drop(self.images.remove(at)),
                    None => return answer(1, ""),
                }
                // A service for the settings of the user begins to run.
                self.processes.push(Process { user: id, lives: 0 });
                answer(0, "")
            }
            (CRONTAB | ATQ, ..) if self.refuse.contains(&call.program) => Ok(ToolOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: "you are not allowed to use this program\n".to_string(),
            }),
            (CRONTAB, None, ["-u", name, "-l"]) if !self.crontabs.contains(*name) => {
                Ok(ToolOutput {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: format!("crontab: no crontab for {name}\n"),
                })
            }
            (CRONTAB, None, ["-u", _, "-l"]) => answer(0, "* * * * * true\n"),
            (CRONTAB, None, ["-u", name, "-r"]) => {
                assert!(self.crontabs.remove(*name));
                answer(0, "")
            }
            (ATQ, Some(id), []) => {
                let own = self.at.iter().filter(|(user, _)| *user == id);
                let lines = own.map(|(_, n)| format!("{n}\tSat Dec 26 20:00:00 2026\n"));
                answer(0, lines.collect::<String>())
            }
            (ATRM, Some(id), [number]) => {
                let entry = (id, number.parse().expect("number"));
                self.at.retain(|own| *own != entry);
                answer(0, "")
            }
            (IFCONFIG, None, ["-a"]) => answer(
                0,
                "lo0: flags\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags\n\tinet 192.0.2.7 netmask 0xffffff00\n",
            ),
            (SCUTIL, None, ["--dns"]) => answer(0, "  nameserver[0] : 192.0.2.1\n"),
            (PFCTL, None, ["-a", "com.apple/xqua", "-f", "-"]) => {
                self.rules = call.input.to_string();
                answer(0, "")
            }
            (PFCTL, None, ["-a", "com.apple/xqua", "-F", "rules"]) => {
                self.rules.clear();
                answer(0, "")
            }
            (PFCTL, None, ["-s", "info"]) => {
                let on = if self.firewall_on {
                    "Enabled"
                } else {
                    "Disabled"
                };
                answer(0, format!("Status: {on} for 0 days\n"))
            }
            (PFCTL, None, ["-E"]) => {
                self.firewall_on = true;
                let token = format!("1234{}", self.tokens.len());
                self.tokens.push(token.clone());
                Ok(ToolOutput {
                    code: Some(0),
                    stdout: String::new(),
                    stderr: format!("pf enabled\nToken : {token}\n"),
                })
            }
            (PFCTL, None, ["-X", token]) => {
                self.tokens.retain(|own| own != token);
                self.firewall_on = !self.tokens.is_empty();
                answer(0, "")
            }
            (NC, Some(_), ["-z", "-G", _, "-w", _, host, _]) => {
                let open = if *host == "192.0.2.7" {
                    self.inside_open
                } else {
                    !self.outside_closed
                };
                answer(i32::from(!open), "")
            }
            (SH, Some(_), ["-s"]) if self.fail_rust => Ok(ToolOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: "no network\n".to_string(),
            }),
            (SH, Some(_), ["-s"]) => {
                let home = call.input.split('\'').nth(1).expect("home");
                install_rust(Path::new(home), self.rust_link.as_deref());
                answer(0, "")
            }
            (PKGUTIL, None, ["--check-signature", _]) => {
                let status = format!("Package \"x\":\n   Status: {}\n", self.signed_by);
                answer(0, status)
            }
            (SH, None, ["-c", script, dir, _]) => {
                assert_eq!(*script, "cd \"$0\" && exec /usr/bin/xip --expand \"$1\"");
                let app = Path::new(dir).join("Xcode.app/Contents");
                std::fs::create_dir_all(app.join("Developer")).expect("app");
                std::fs::write(app.join("version.plist"), "").expect("version");
                answer(0, "")
            }
            (CODESIGN, None, ["--verify", "--strict", rule, _]) => {
                assert_eq!(
                    *rule,
                    "-R=anchor apple and identifier \"com.apple.dt.Xcode\""
                );
                answer(i32::from(self.refuse.contains(&CODESIGN)), "")
            }
            (SPCTL, None, ["--assess", "--type", "execute", _]) => {
                answer(i32::from(self.refuse.contains(&SPCTL)), "")
            }
            (
                PLUTIL,
                None,
                [
                    "-extract",
                    "CFBundleShortVersionString",
                    "raw",
                    "-o",
                    "-",
                    _,
                ],
            ) => answer(0, format!("{}\n", self.xcode_version)),
            (CHOWN, None, ["-R", "root:wheel", _]) | (CHMOD, None, ["-R", "go-w", _]) => {
                answer(0, "")
            }
            (ENV, None, [variable, "/usr/bin/xcodebuild", rest @ ..]) => {
                let dir = variable.strip_prefix("DEVELOPER_DIR=").expect("a version");
                assert!(Path::new(dir).is_dir(), "{line}");
                match rest {
                    ["-license", "accept"] | ["-runFirstLaunch"] => answer(0, ""),
                    ["-checkFirstLaunchStatus"] => {
                        let mut broken = self.broken_xcodes.iter();
                        answer(i32::from(broken.any(|version| dir.contains(version))), "")
                    }
                    _ => panic!("{line}"),
                }
            }
            _ => panic!("unknown call: {line}"),
        }
    }
}

/// What rustup leaves in the home of the user that installs it.
fn install_rust(home: &Path, link: Option<&Path>) {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    let bin = home.join(".cargo/bin");
    let toolchain = home.join(".rustup/toolchains/stable/bin");
    for dir in [&bin, &toolchain] {
        std::fs::create_dir_all(dir).expect("dir");
    }
    for file in [bin.join("rustup"), toolchain.join("rustc")] {
        std::fs::write(&file, "new").expect("file");
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&file, mode).expect("mode");
    }
    symlink("rustup", bin.join("cargo")).expect("link");
    symlink(bin.join("rustup"), bin.join("rustc")).expect("link");
    std::fs::write(home.join(".rustup/settings.toml"), "").expect("settings");
    std::fs::write(home.join(".cargo/credentials.toml"), "x").expect("other file");
    if let Some(target) = link {
        symlink(target, bin.join("other")).expect("link");
    }
}
