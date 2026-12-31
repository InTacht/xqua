//! The sandbox and network of the test binaries: who decided them, and what to tell
//! the user when a sandboxed suite fails.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use xqua_home::{RepoPosture, TestConfig, TestSandboxMode};
use xqua_os::{
    Error, Host, RawTraceEvent, RawTraceKind, Result, SandboxMode, SandboxPolicy, SandboxStatus,
    TraceOutcome,
};

use crate::{RuntimeCapabilityProfile, argv::NativeCeiling};

/// Whether tests may use the network when nobody set it.
pub const DEFAULT_TEST_NETWORK: bool = true;

/// Who decided a part of a [`TestPosture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostureSource {
    /// The gate declaration.
    Gate,
    /// The task of a native run. No setting or flag can loosen its bound.
    Task,
    /// `--sandbox`.
    Flag,
    /// `[test]` in `xqua.toml`.
    Repo,
    /// `[test]` in the home's `config.toml`.
    Home,
    /// Nobody.
    Default,
}

/// The sandbox and network that test binaries run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestPosture {
    pub mode: TestSandboxMode,
    pub network: bool,
    pub mode_from: PostureSource,
    pub network_from: PostureSource,
    /// The task of a native run allows no network, whatever `[test]` says.
    pub task_denies_network: bool,
}

impl TestPosture {
    /// The posture outside a gate. `open_by_default` is [`DEFAULT_TEST_NETWORK`].
    /// The `network = false` that older versions wrote closes the network only in a
    /// sandbox that somebody turned on, as it did there.
    pub fn resolve(
        config: &TestConfig,
        flag: Option<TestSandboxMode>,
        open_by_default: bool,
    ) -> Self {
        let set_by = |repo| match repo {
            true => PostureSource::Repo,
            false => PostureSource::Home,
        };
        let (mode, mode_from) = match (flag, config.sandbox) {
            (Some(mode), _) => (mode, PostureSource::Flag),
            (None, Some(mode)) => (mode, set_by(config.repo.sandbox)),
            (None, None) => (TestSandboxMode::default(), PostureSource::Default),
        };
        let (network, network_from) = match config.network {
            Some(allowed) => (allowed, set_by(config.repo.network)),
            None => (
                open_by_default
                    && !(config.generated_posture && mode_from != PostureSource::Default),
                PostureSource::Default,
            ),
        };
        Self {
            mode,
            network,
            mode_from,
            network_from,
            task_denies_network: false,
        }
    }

    /// The posture of a gate: its own `sandbox` and `network`. A weaker `flag` is
    /// `gate.override_forbidden`, a stronger one is ignored.
    pub(crate) fn of_gate(
        sandbox: SandboxMode,
        network: bool,
        flag: Option<TestSandboxMode>,
    ) -> Result<Self> {
        let mode = TestSandboxMode::from(sandbox);
        if flag.is_some_and(|flag| flag.rank() < mode.rank()) {
            return Err(Error::usage(
                "gate.override_forbidden",
                "a gate run never accepts a --sandbox weaker than the gate sandbox",
            ));
        }
        Ok(Self {
            mode,
            network,
            mode_from: PostureSource::Gate,
            network_from: PostureSource::Gate,
            task_denies_network: false,
        })
    }

    /// This posture inside the bound of a native task: it can only be stricter than
    /// the task. A mode that confines nothing says nothing about the network, so the
    /// task decides, unless `[test] network` is set.
    pub fn within(self, ceiling: NativeCeiling) -> Self {
        let unset = self.network_from == PostureSource::Default;
        let allowed = self.network || (unset && !self.confines());
        Self {
            mode: ceiling.tighten_test(self.mode),
            network: allowed && ceiling.network,
            mode_from: PostureSource::Task,
            network_from: match allowed && !ceiling.network {
                true => PostureSource::Task,
                false => self.network_from,
            },
            task_denies_network: !ceiling.network,
        }
    }

    /// Tighten this posture to satisfy `profile` so neither `GateSpec` nor
    /// `--sandbox off|trace` can bypass capability restrictions.
    pub fn within_capability_profile(&mut self, profile: &RuntimeCapabilityProfile) {
        if !profile.allow_net {
            self.network = false;
            if self.mode.rank() < TestSandboxMode::Auto.rank() {
                self.mode = TestSandboxMode::Auto;
            }
        }
        if (!profile.allow_fs || !profile.allow_process)
            && self.mode.rank() < TestSandboxMode::Auto.rank()
        {
            self.mode = TestSandboxMode::Auto;
        }
    }

    /// True for `auto` and `require`.
    pub(crate) fn confines(&self) -> bool {
        matches!(self.mode, TestSandboxMode::Auto | TestSandboxMode::Require)
    }

    /// Where the user asked for a sandbox and nobody said anything about the network,
    /// which versions up to 0.10.3 then closed.
    pub(crate) fn open_network_note(&self, config_toml: &Path) -> Option<String> {
        let asked = matches!(self.mode_from, PostureSource::Home | PostureSource::Flag);
        let unset = self.network && self.network_from == PostureSource::Default;
        (asked && unset && self.confines()).then(|| {
            format!(
                "note: tests can use the network. Up to 0.10.3, sandbox = \"{}\" closed it. Set \
                 network = false or true under [test] in {}.",
                self.mode.as_str(),
                config_toml.display()
            )
        })
    }

    /// What `xqua.toml` asked for and did not get.
    pub(crate) fn refusals(&self, repo: &RepoPosture) -> Vec<String> {
        let mut notes = Vec::new();
        let rule = "a repository can only tighten this setting";
        if let Some(asked) = repo.refused_sandbox {
            notes.push(format!(
                "note: xqua.toml asks for [test] sandbox = \"{}\"; {rule}. Using {}.",
                asked.as_str(),
                self.mode.as_str()
            ));
        }
        if repo.refused_network && self.confines() && !self.network {
            notes.push(format!(
                "note: xqua.toml asks for [test] network = true; {rule}. The network stays closed."
            ));
        }
        if repo.refused_writable_workspace && self.confines() {
            notes.push(format!(
                "note: xqua.toml asks for [test] strict_ro_workspace = false; {rule}. The \
                 workspace stays read-only."
            ));
        }
        notes
    }
}

/// A failed suite as it ran.
pub(crate) struct FailedSuite<'a> {
    pub(crate) policy: &'a SandboxPolicy,
    pub(crate) status: &'a SandboxStatus,
    pub(crate) trace: &'a TraceOutcome,
    /// The user's home, when the suite had an empty one in its place.
    pub(crate) real_home: Option<&'a Path>,
}

impl FailedSuite<'_> {
    /// Why the sandbox may be the cause. Empty where nothing was limited.
    pub(crate) fn notes(
        &self,
        host: &Host<'_>,
        posture: &TestPosture,
        generated: bool,
        config_toml: &Path,
    ) -> Vec<String> {
        if matches!(self.status, SandboxStatus::Off | SandboxStatus::Unsupported) {
            return Vec::new();
        }
        let config = config_toml.display();
        // Inside the task, neither the flag nor the user's file can loosen it.
        let (rerun, rerun_long) = match posture.mode_from {
            PostureSource::Task => (
                "xqua test --sandbox trace outside the task",
                "run xqua test --sandbox trace once outside the task",
            ),
            _ => ("--sandbox trace", "run once with --sandbox trace"),
        };
        let events = match self.trace {
            TraceOutcome::Captured { events, .. } if self.status.is_enforced() => &events[..],
            _ => &[],
        };
        let mut notes = Vec::new();
        let own_pty_active = self.policy.own_pty && self.status.is_enforced();
        let outside = Outside::of(host, self.policy, own_pty_active, events);
        if outside.write.is_some() || !outside.reads.is_empty() {
            let what = match &outside.write {
                Some(path) => format!(
                    "tried to write {}, which it does not allow. This may be why they failed.",
                    path.display()
                ),
                None => outside.describe_reads(),
            };
            let instead = match (&outside.write, outside.config) {
                (Some(path), _) if is_terminal(path) => {
                    "The sandbox gives tests no terminal. Skip those that need one"
                }
                (Some(path), _) if is_cargo_lock(path) => {
                    "cargo cannot download anything in the tests. Run cargo fetch first"
                }
                (None, Some(Config::Git)) => {
                    "In the tests, set GIT_CONFIG_GLOBAL=/dev/null for git, and an empty \
                     git2::opts::set_search_path for the git2 crate, which ignores it"
                }
                (None, Some(Config::Cargo)) => {
                    "cargo stops at a config that it may not read. In the tests, set CARGO_HOME \
                     for it to a directory without one"
                }
                _ if self.is_in_real_home(host, &outside) => {
                    "HOME is a new, empty directory in the tests. Use that or the temp directory"
                }
                _ => "Use the temp directory",
            };
            let mut note =
                format!("note: tests ran in a sandbox and {what} {instead}, or {rerun_long}.");
            // Without a flag, and where the repository does not ask for it.
            if matches!(
                posture.mode_from,
                PostureSource::Home | PostureSource::Default
            ) {
                note.push_str(&format!(
                    " To keep it off, set [test] sandbox = \"trace\" in {config}."
                ));
                if generated {
                    note.push_str(
                        " Your config.toml has the old default; also delete the line \
                         network = false there.",
                    );
                }
            }
            notes.push(note);
        }
        let net_enforced = self.status.net_enforced();
        if net_enforced && let Some(socket) = events.iter().find_map(internet_socket) {
            let (denies, set) = match self.status.own_loopback() {
                true => (
                    "limits to connections inside one test program",
                    "If they need more, set",
                ),
                false => ("denies", "Set"),
            };
            let mut note = match posture.network_from {
                PostureSource::Task => {
                    format!("note: tests used the network ({socket}), which the task {denies}.")
                }
                PostureSource::Repo => format!(
                    "note: tests used the network ({socket}), which [test] network = false in \
                     xqua.toml {denies}."
                ),
                _ => format!(
                    "note: tests used the network ({socket}), which [test] network = false in \
                     your config.toml {denies}."
                ),
            };
            if let Some(error) = self.status.loopback_error() {
                note.push_str(&format!(
                    " Connections inside the run are refused too, because this system or an \
                     outer sandbox allows no private network ({error})."
                ));
            }
            if !matches!(
                posture.network_from,
                PostureSource::Task | PostureSource::Repo
            ) {
                note.push_str(&format!(" {set} [test] network = true in {config}."));
            }
            if posture.task_denies_network {
                if posture.network_from != PostureSource::Task {
                    note.push_str(" The task denies it too.");
                }
                note.push_str(&format!(
                    " Set network = true on the task in xqua.toml and allow it with a [[grants]] \
                     entry in {config}, or run xqua test outside the task."
                ));
            }
            notes.push(note);
        }
        if notes.is_empty() {
            notes.push(format!(
                "note: tests ran in a sandbox ({}). If they pass with {rerun}, the sandbox is \
                 the cause.",
                self.status.label()
            ));
        }
        notes
    }
}

impl FailedSuite<'_> {
    fn is_in_real_home(&self, host: &Host<'_>, outside: &Outside) -> bool {
        let Some(home) = self.real_home.map(|home| resolve(host, home).0) else {
            return false;
        };
        match &outside.write {
            Some(path) => path.starts_with(&home),
            None => outside.reads.iter().any(|path| path.starts_with(&home)),
        }
    }
}

fn internet_socket(event: &RawTraceEvent) -> Option<&str> {
    let label = std::str::from_utf8(&event.abs_path).ok()?;
    (event.kind == RawTraceKind::NetAttempt
        && matches!(label, "socket:af_inet" | "socket:af_inet6"))
    .then_some(label)
}

/// What a suite did outside the paths that its policy allows, links resolved.
struct Outside {
    /// The first write.
    write: Option<PathBuf>,
    /// Distinct paths that were looked up or read, a [`Config`] first. The trace does
    /// not tell the two apart, and a lookup succeeds in the sandbox.
    reads: Vec<PathBuf>,
    /// The kind of the first of `reads`.
    config: Option<Config>,
}

/// A config of the user that a program stops at when it may not read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Config {
    Git,
    Cargo,
}

impl Config {
    fn of(path: &Path) -> Option<Self> {
        // `git` only warns about `ignore` and `attributes`.
        if path.ends_with(".gitconfig") || path.ends_with("git/config") {
            Some(Self::Git)
        } else if path.ends_with(".cargo/config.toml") || path.ends_with(".cargo/config") {
            Some(Self::Cargo)
        } else {
            None
        }
    }
}

impl Outside {
    const NAMED_READS: usize = 3;

    fn of(
        host: &Host<'_>,
        policy: &SandboxPolicy,
        own_pty_active: bool,
        events: &[RawTraceEvent],
    ) -> Self {
        let resolve_all = |paths: &[PathBuf]| -> Vec<PathBuf> {
            paths.iter().map(|path| resolve(host, path).0).collect()
        };
        let mut writable = resolve_all(&policy.rw_paths);
        writable.extend(resolve_all(&policy.rw_files));
        let mut readable = resolve_all(&policy.ro_paths);
        readable.extend(resolve_all(&policy.optional_ro_paths));
        readable.extend(writable.iter().cloned());
        let inside =
            |path: &Path, roots: &[PathBuf]| roots.iter().any(|root| path.starts_with(root));
        // Only absolute paths: the others are labels such as `fd:3`.
        let paths_of = |kinds: &'static [RawTraceKind]| {
            events
                .iter()
                .filter(|event| kinds.contains(&event.kind))
                .filter_map(|event| std::str::from_utf8(&event.abs_path).ok())
                .map(Path::new)
                .filter(|path| path.is_absolute())
        };

        // cargo goes on without its lock when it has nothing to download.
        let (locks, writes): (Vec<PathBuf>, Vec<PathBuf>) =
            paths_of(&[RawTraceKind::WriteMutation])
                .map(|path| resolve(host, path).0)
                .filter(|path| !inside(path, &writable) && !(own_pty_active && is_terminal(path)))
                .partition(|path| is_cargo_lock(path));
        let (mut configs, mut other) = (Vec::new(), Vec::new());
        let mut seen = BTreeSet::new();
        for named in paths_of(&[RawTraceKind::Path, RawTraceKind::Content]) {
            let (path, exists) = resolve(host, named);
            // A missing file is missing without a sandbox too. The directories above
            // an allowed path are looked at on the way to it, and the runtime of any
            // program probes the kernel's own trees.
            if exists
                && !inside(&path, &readable)
                && !readable.iter().any(|root| root.starts_with(&path))
                && !is_probed_by_any_program(&path)
                && seen.insert(path.clone())
            {
                // By the name that was used, which is often a link into a dotfiles
                // repository.
                match Config::of(named) {
                    Some(config) => configs.push((config, path)),
                    None => other.push(path),
                }
            }
        }
        let config = configs.first().map(|(config, _)| *config);
        let mut write = writes.into_iter().next();
        if write.is_none() && config.is_none() {
            write = locks.into_iter().next();
        }
        let mut reads: Vec<PathBuf> = configs.into_iter().map(|(_, path)| path).collect();
        reads.append(&mut other);
        Self {
            write,
            reads,
            config,
        }
    }

    fn describe_reads(&self) -> String {
        let named: Vec<String> = self
            .reads
            .iter()
            .take(Self::NAMED_READS)
            .map(|path| path.display().to_string())
            .collect();
        let more = match self.reads.len() - named.len() {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        format!(
            "looked up or read paths outside what they may read: {}{more}. Looking up works, \
             reading does not, so this may be why they failed.",
            named.join(", ")
        )
    }
}

/// What cargo locks or updates in its home before it downloads.
fn is_cargo_lock(path: &Path) -> bool {
    path.ends_with(".package-cache") || path.ends_with(".global-cache")
}

fn is_terminal(path: &Path) -> bool {
    path.starts_with("/dev/pts") || path == Path::new("/dev/ptmx") || path == Path::new("/dev/tty")
}

fn is_probed_by_any_program(path: &Path) -> bool {
    ["/sys", "/dev", "/run"]
        .iter()
        .any(|tree| path.starts_with(tree))
        && !path.starts_with("/dev/shm")
        && !path.starts_with("/run/user")
}

/// `path` with the links of its existing part resolved, and whether all of it exists.
fn resolve(host: &Host<'_>, path: &Path) -> (PathBuf, bool) {
    for existing in path.ancestors() {
        if let Ok(real) = host.fs.canonicalize(existing) {
            let rest = path.strip_prefix(existing).unwrap_or(Path::new(""));
            let real = xqua_os::simplify_windows_verbatim(real);
            // Joining an empty path would add a separator.
            return match rest.as_os_str().is_empty() {
                true => (real, true),
                false => (real.join(rest), false),
            };
        }
    }
    (path.to_path_buf(), false)
}

#[cfg(test)]
mod tests {
    use xqua_os::{ReadPatchBackend, RealClock, RealFs, SandboxBackend};

    use super::*;

    const TRACE: Option<TestSandboxMode> = Some(TestSandboxMode::Trace);
    const AUTO: Option<TestSandboxMode> = Some(TestSandboxMode::Auto);
    const REQUIRE: Option<TestSandboxMode> = Some(TestSandboxMode::Require);

    fn config(sandbox: Option<TestSandboxMode>, network: Option<bool>) -> TestConfig {
        TestConfig {
            sandbox,
            network,
            ..TestConfig::default()
        }
    }

    #[test]
    fn unset_is_auto_with_the_default_network() {
        for open in [true, false] {
            let posture = TestPosture::resolve(&config(None, None), None, open);
            assert_eq!(posture.mode, TestSandboxMode::Auto);
            assert!(posture.confines());
            assert_eq!(posture.network, open);
            assert_eq!(posture.mode_from, PostureSource::Default);
            assert_eq!(posture.network_from, PostureSource::Default);
        }
    }

    #[test]
    fn sandbox_leaves_the_network_open_unless_a_file_closes_it() {
        for (mode, flag) in [(AUTO, None), (REQUIRE, None), (None, AUTO), (None, REQUIRE)] {
            let posture = |network| TestPosture::resolve(&config(mode, network), flag, true);
            assert!(posture(None).confines() && posture(None).network);
            assert!(!posture(Some(false)).network, "{mode:?} {flag:?}");
        }
        for open in [true, false] {
            let posture = TestPosture::resolve(&config(AUTO, Some(true)), None, open);
            assert!(posture.network);
            assert_eq!(posture.network_from, PostureSource::Home);
        }
    }

    #[test]
    fn open_network_is_noted_only_where_the_user_asked_for_a_sandbox() {
        let note = |config: &TestConfig, flag| {
            TestPosture::resolve(config, flag, true).open_network_note(Path::new("/h/config.toml"))
        };
        for (mode, flag) in [
            (AUTO, None),
            (REQUIRE, None),
            (None, AUTO),
            (TRACE, REQUIRE),
        ] {
            let text = note(&config(mode, None), flag).expect("note");
            assert!(text.contains("under [test] in /h/config.toml"), "{text}");
            for network in [true, false] {
                assert_eq!(note(&config(mode, Some(network)), flag), None);
            }
        }
        for (mode, flag) in [(None, None), (TRACE, None), (AUTO, TRACE), (None, TRACE)] {
            assert_eq!(note(&config(mode, None), flag), None);
        }
        let mut repo = config(AUTO, None);
        repo.repo.sandbox = true;
        assert_eq!(note(&repo, None), None);
        let generated = TestConfig {
            generated_posture: true,
            ..config(None, None)
        };
        assert_eq!(note(&generated, AUTO), None);
        // The task decides about the network of a native run.
        let bounded = TestPosture::resolve(&config(AUTO, None), None, true).within(NativeCeiling {
            mode: crate::argv::CeilingMode::Auto,
            network: true,
        });
        assert_eq!(bounded.open_network_note(Path::new("/h")), None);
    }

    #[test]
    fn generated_posture_keeps_what_it_did() {
        let generated = |sandbox| TestConfig {
            generated_posture: true,
            ..config(sandbox, None)
        };
        let posture = TestPosture::resolve(&generated(None), None, true);
        assert_eq!(posture.mode, TestSandboxMode::Auto);
        assert!(posture.confines() && posture.network);
        // From the flag, or from the repository.
        for (sandbox, flag) in [(None, AUTO), (None, REQUIRE), (AUTO, None)] {
            let posture = TestPosture::resolve(&generated(sandbox), flag, true);
            assert!(posture.confines() && !posture.network);
        }
    }

    #[test]
    fn flag_outranks_every_config() {
        let mut config = config(REQUIRE, None);
        config.repo.sandbox = true;
        let posture = TestPosture::resolve(&config, None, true);
        assert_eq!(posture.mode_from, PostureSource::Repo);
        for flag in [TestSandboxMode::Off, TestSandboxMode::Trace] {
            let posture = TestPosture::resolve(&config, Some(flag), true);
            assert_eq!(
                (posture.mode, posture.mode_from),
                (flag, PostureSource::Flag)
            );
        }
    }

    #[test]
    fn gate_refuses_flag_trace() {
        use SandboxMode::{Auto, Off, Require};
        for (gate, flag) in [
            (Auto, TestSandboxMode::Trace),
            (Require, TestSandboxMode::Trace),
            (Require, TestSandboxMode::Auto),
            (Require, TestSandboxMode::Off),
        ] {
            let err = TestPosture::of_gate(gate, false, Some(flag)).expect_err("weaker");
            assert_eq!(err.code, "gate.override_forbidden");
        }
        for (gate, flag) in [(Off, TRACE), (Auto, REQUIRE), (Require, None)] {
            let posture = TestPosture::of_gate(gate, true, flag).expect("not weaker");
            assert_eq!(posture.mode, TestSandboxMode::from(gate));
            assert!(posture.network);
        }
    }

    #[test]
    fn notes_in_a_native_task_name_the_task() {
        let ceiling = |network| NativeCeiling {
            mode: crate::argv::CeilingMode::Auto,
            network,
        };
        let (dir, policy) = dirs("note-task");
        let write = event(RawTraceKind::WriteMutation, dir.0.join("other/x"));
        let socket = event(RawTraceKind::NetAttempt, "socket:af_inet");
        let bounded = sandboxed().within(ceiling(false));
        let events = Some(vec![write, socket.clone()]);
        let named = notes(&policy, enforced(true), events, &bounded, true);
        assert_eq!(named.len(), 2, "{named:?}");
        assert!(named[0].ends_with("run xqua test --sandbox trace once outside the task."));
        assert!(named[1].contains("which the task denies. Set network = true on the task"));
        let plain = notes(&policy, enforced(true), None, &bounded, false);
        assert!(plain[0].contains("with xqua test --sandbox trace outside the task"));
        assert!(named[1].contains("a [[grants]] entry in /h/config.toml"));
        assert!(!named[1].contains("[test]"), "{named:?}");
        let advice = [&named[0], &plain[0]];
        assert!(!advice.iter().any(|note| note.contains("config.toml")));

        // A setting denies it too, so the task alone does not help.
        let closed =
            TestPosture::resolve(&config(AUTO, Some(false)), None, true).within(ceiling(false));
        let used = || Some(vec![socket.clone()]);
        let named = notes(&policy, enforced(true), used(), &closed, false);
        assert_eq!(named.len(), 1, "{named:?}");
        for part in [
            "Set [test] network = true in /h/config.toml.",
            "The task denies it too. Set network = true on the task",
            "[[grants]]",
        ] {
            assert!(named[0].contains(part), "{part}: {named:?}");
        }
        let mut repo = config(None, Some(false));
        repo.repo.network = true;
        let repo = TestPosture::resolve(&repo, None, true).within(ceiling(false));
        let named = notes(&policy, enforced(true), used(), &repo, false);
        assert!(named[0].contains("in xqua.toml denies. The task denies it too."));
        // Where the task allows it, only the setting is named.
        let closed =
            TestPosture::resolve(&config(AUTO, Some(false)), None, true).within(ceiling(true));
        let named = notes(&policy, enforced(true), used(), &closed, false);
        assert!(!named[0].contains("the task"), "{named:?}");
    }

    #[test]
    fn refusals_name_the_setting_and_what_applies() {
        let repo = RepoPosture {
            refused_sandbox: TRACE,
            refused_network: true,
            refused_writable_workspace: true,
            ..RepoPosture::default()
        };
        let auto = TestPosture::resolve(&config(AUTO, Some(false)), None, true);
        let notes = auto.refusals(&repo);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes[0].contains("asks for [test] sandbox = \"trace\""));
        assert!(notes[0].ends_with("Using auto."), "{notes:?}");
        assert!(notes[1].contains("network = true"), "{notes:?}");
        assert!(
            notes[2].contains("strict_ro_workspace = false"),
            "{notes:?}"
        );
        // Without a sandbox, nothing is closed.
        let trace = TestPosture::resolve(&config(None, None), TRACE, true);
        assert_eq!(trace.refusals(&repo).len(), 1);
        // The user's `trace` leaves the network to the task, which opens it.
        let open = TestPosture::resolve(&config(TRACE, None), None, true).within(NativeCeiling {
            mode: crate::argv::CeilingMode::Auto,
            network: true,
        });
        let notes = open.refusals(&repo);
        assert!(
            !notes.iter().any(|note| note.contains("network")),
            "{notes:?}"
        );
    }

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `ws` is writable, `lib` readable, and `other` neither.
    fn dirs(tag: &str) -> (Dir, SandboxPolicy) {
        let raw = xqua_test_support::scratch(tag);
        for name in ["ws", "lib", "other"] {
            std::fs::create_dir_all(raw.join(name)).expect("dir");
            std::fs::write(raw.join(name).join("there"), "x").expect("file");
        }
        let root = std::fs::canonicalize(&raw).expect("canonical");
        let root = xqua_os::simplify_windows_verbatim(root);
        let policy = SandboxPolicy {
            rw_paths: vec![root.join("ws")],
            ro_paths: vec![root.join("lib")],
            ..SandboxPolicy::default()
        };
        (Dir(root), policy)
    }

    fn event(kind: RawTraceKind, path: impl AsRef<Path>) -> RawTraceEvent {
        RawTraceEvent {
            kind,
            abs_path: path.as_ref().to_str().expect("utf8").as_bytes().to_vec(),
        }
    }

    fn enforced(net_enforced: bool) -> SandboxStatus {
        SandboxStatus::Enforced {
            backend: SandboxBackend::Landlock { abi: 6 },
            net: xqua_os::NetState::without_loopback(net_enforced),
        }
    }

    fn notes(
        policy: &SandboxPolicy,
        status: SandboxStatus,
        events: Option<Vec<RawTraceEvent>>,
        posture: &TestPosture,
        generated: bool,
    ) -> Vec<String> {
        notes_with(policy, status, events, posture, generated, None)
    }

    fn notes_with(
        policy: &SandboxPolicy,
        status: SandboxStatus,
        events: Option<Vec<RawTraceEvent>>,
        posture: &TestPosture,
        generated: bool,
        real_home: Option<&Path>,
    ) -> Vec<String> {
        let trace = match events {
            Some(events) => TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            None => TraceOutcome::Off,
        };
        let (fs, clock) = (RealFs, RealClock);
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &xqua_os::NoFailpoints,
        };
        FailedSuite {
            policy,
            status: &status,
            trace: &trace,
            real_home,
        }
        .notes(&host, posture, generated, Path::new("/h/config.toml"))
    }

    fn sandboxed() -> TestPosture {
        TestPosture::resolve(&config(AUTO, None), None, true)
    }

    #[test]
    fn workspace_write_is_not_named() {
        use RawTraceKind::WriteMutation;
        let (dir, policy) = dirs("note-write");
        let mut events: Vec<_> = (0..4)
            .map(|n| event(WriteMutation, dir.0.join(format!("ws/a{n}"))))
            .collect();
        events.push(event(WriteMutation, "fd:3"));
        let inside = notes(
            &policy,
            enforced(false),
            Some(events.clone()),
            &sandboxed(),
            false,
        );
        assert!(
            inside[0].contains("If they pass with --sandbox trace"),
            "{inside:?}"
        );

        let denied = dir.0.join("other").join("new").join("x");
        events.push(event(WriteMutation, &denied));
        let named = notes(&policy, enforced(false), Some(events), &sandboxed(), false);
        assert_eq!(named.len(), 1, "{named:?}");
        let want = format!("tried to write {},", denied.display());
        assert!(named[0].contains(&want), "{named:?}");
        assert!(named[0].contains("in /h/config.toml."), "{named:?}");
        assert!(!named[0].contains("network = false"), "{named:?}");
    }

    fn reads(policy: &SandboxPolicy, paths: &[PathBuf]) -> String {
        let events = paths.iter().map(|path| event(RawTraceKind::Path, path));
        let events = Some(events.collect());
        let mut notes = notes(policy, enforced(false), events, &sandboxed(), false);
        assert_eq!(notes.len(), 1, "{notes:?}");
        notes.remove(0)
    }

    #[test]
    fn outside_read_is_named_only_if_it_exists() {
        let (dir, policy) = dirs("note-read");
        let file = |parent: &str, name: &str| dir.0.join(parent).join(name);
        let mut paths = vec![
            file("ws", "there"),
            file("lib", "there"),
            file("other", "missing"),
            // On the way to the workspace.
            dir.0.clone(),
        ];
        let quiet = reads(&policy, &paths);
        assert!(!quiet.contains("looked up"), "{quiet}");
        paths.push(file("other", "there"));
        let named = reads(&policy, &paths);
        // The trace does not say that the read failed, so the note does not either.
        let want = format!(
            "looked up or read paths outside what they may read: {}. ",
            file("other", "there").display()
        );
        assert!(named.contains(&want), "{named}");
        assert!(!named.contains("tried to"), "{named}");
    }

    #[test]
    fn up_to_three_distinct_reads_are_named() {
        let (dir, policy) = dirs("note-reads");
        let paths: Vec<PathBuf> = (0..5)
            .map(|n| dir.0.join("other").join(format!("f{n}")))
            .collect();
        for path in &paths {
            std::fs::write(path, "x").expect("file");
        }
        let list = |paths: &[PathBuf]| {
            let names: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
            names.join(", ")
        };
        let repeated = [&paths[..1], &paths[..2]].concat();
        let two = reads(&policy, &repeated);
        assert!(two.contains(&format!(": {}. ", list(&paths[..2]))), "{two}");
        let all = reads(&policy, &paths);
        let want = format!(": {} and 2 more. ", list(&paths[..3]));
        assert!(all.contains(&want), "{all}");
    }

    #[test]
    fn git_config_comes_first_and_gets_its_own_advice() {
        let (dir, policy) = dirs("note-git");
        let other = dir.0.join("other");
        let xdg = other.join(".config").join("git");
        std::fs::create_dir_all(&xdg).expect("dir");
        for path in [other.join(".gitconfig"), xdg.join("config")] {
            std::fs::write(&path, "").expect("file");
            let named = reads(&policy, &[other.join("there"), path.clone()]);
            assert!(
                named.contains(&format!(": {}, ", path.display())),
                "{named}"
            );
            assert!(named.contains("set GIT_CONFIG_GLOBAL=/dev/null"), "{named}");
            assert!(named.contains("git2::opts::set_search_path"), "{named}");
        }
        std::fs::write(xdg.join("ignore"), "").expect("file");
        let plain = reads(&policy, &[other.join("there"), xdg.join("ignore")]);
        assert!(plain.contains("Use the temp directory"), "{plain}");
    }

    #[test]
    fn paths_in_the_real_home_get_their_own_advice() {
        let (dir, policy) = dirs("note-home");
        let home = dir.0.join("other");
        for (kind, real_home, own) in [
            (RawTraceKind::Path, Some(home.as_path()), true),
            (RawTraceKind::WriteMutation, Some(home.as_path()), true),
            (RawTraceKind::Path, None, false),
            (RawTraceKind::Path, Some(Path::new("/elsewhere")), false),
        ] {
            let events = Some(vec![event(kind, home.join("there"))]);
            let status = enforced(false);
            let named = notes_with(&policy, status, events, &sandboxed(), false, real_home);
            let has = named[0].contains("HOME is a new, empty directory in the tests.");
            assert_eq!(has, own, "{kind:?} {real_home:?}: {named:?}");
        }
    }

    #[test]
    fn lock_of_cargo_does_not_hide_the_cause() {
        let (dir, policy) = dirs("note-cargo");
        let other = dir.0.join("other");
        std::fs::create_dir_all(other.join(".cargo")).expect("dir");
        let config = other.join(".cargo/config.toml");
        std::fs::write(&config, "").expect("file");
        let write = |name: &str| event(RawTraceKind::WriteMutation, other.join(name));
        let lock = write(".cargo/.package-cache");
        let read = |path: &Path| event(RawTraceKind::Path, path);
        for (events, want) in [
            (vec![read(&other.join("there"))], "Run cargo fetch first"),
            (vec![read(&config)], "In the tests, set CARGO_HOME"),
            (vec![read(&config), write("x")], "Use the temp directory"),
        ] {
            let events = [vec![lock.clone()], events].concat();
            let named = notes(&policy, enforced(false), Some(events), &sandboxed(), false);
            assert!(named[0].contains(want), "{want}: {named:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_gets_its_own_advice() {
        let (_dir, mut policy) = dirs("note-terminal");
        let events = vec![event(RawTraceKind::WriteMutation, "/dev/ptmx")];
        let named = notes(
            &policy,
            enforced(false),
            Some(events.clone()),
            &sandboxed(),
            false,
        );
        assert!(named[0].contains("no terminal. Skip those that need one, or run once"));
        assert!(!named[0].contains("temp directory"), "{named:?}");

        // With own_pty active, /dev/ptmx is allowed and does not emit the stale no-terminal note.
        policy.own_pty = true;
        let with_pty = notes(&policy, enforced(false), Some(events), &sandboxed(), false);
        assert!(
            with_pty.iter().all(|n| !n.contains("no terminal")),
            "{with_pty:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_through_a_link_is_named_by_its_target() {
        let (dir, policy) = dirs("note-link");
        std::os::unix::fs::symlink(dir.0.join("other"), dir.0.join("ws/link")).expect("link");
        let events = vec![event(RawTraceKind::WriteMutation, dir.0.join("ws/link/x"))];
        let named = notes(&policy, enforced(false), Some(events), &sandboxed(), false);
        let want = format!("tried to write {},", dir.0.join("other/x").display());
        assert!(named[0].contains(&want), "{named:?}");
    }

    #[test]
    fn network_note_needs_an_enforced_denial() {
        let socket = || Some(vec![event(RawTraceKind::NetAttempt, "socket:af_inet")]);
        let policy = SandboxPolicy::default();
        let closed = TestPosture::resolve(&config(AUTO, Some(false)), None, true);
        let named = notes(&policy, enforced(true), socket(), &closed, false);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(named[0].contains("used the network (socket:af_inet)"));
        assert!(named[0].contains("Set [test] network = true in /h/config.toml."));
        let open = notes(&policy, enforced(false), socket(), &closed, false);
        assert!(open[0].contains("If they pass"), "{open:?}");
        let mut repo = config(None, Some(false));
        repo.repo.network = true;
        let repo = TestPosture::resolve(&repo, None, true);
        let named = notes(&policy, enforced(true), socket(), &repo, false);
        assert!(named[0].contains("in xqua.toml denies"), "{named:?}");
    }

    #[test]
    fn network_note_tells_what_works_inside_the_run() {
        use xqua_os::{ClosedNet, LoopbackError, LoopbackStep, NetState};
        let policy = SandboxPolicy::default();
        let closed = TestPosture::resolve(&config(AUTO, Some(false)), None, true);
        let note = |net| {
            let status = SandboxStatus::Enforced {
                backend: SandboxBackend::Landlock { abi: 6 },
                net: NetState::Closed(net),
            };
            let socket = Some(vec![event(RawTraceKind::NetAttempt, "socket:af_inet")]);
            notes(&policy, status, socket, &closed, false).remove(0)
        };
        let refused = "Connections inside the run are refused too";
        let own = note(ClosedNet::OwnLoopback);
        assert!(own.contains("limits to connections inside"), "{own}");
        assert!(!own.contains(refused), "{own}");
        let error = LoopbackError {
            step: LoopbackStep::SetGroups,
            errno: 13,
        };
        let none = note(ClosedNet::NoLocalTcp(Some(error)));
        assert!(none.contains("your config.toml denies."), "{none}");
        assert!(none.contains(refused), "{none}");
        assert!(none.contains("no private network (setgroups: "), "{none}");
    }

    #[test]
    fn advice_fits_the_file_it_names() {
        let (dir, policy) = dirs("note-advice");
        let events = || {
            Some(vec![event(
                RawTraceKind::WriteMutation,
                dir.0.join("other/x"),
            )])
        };
        let named = notes(&policy, enforced(false), events(), &sandboxed(), true);
        assert!(named[0].contains("also delete the line network = false"));
        let mut repo = config(AUTO, None);
        repo.repo.sandbox = true;
        let repo = TestPosture::resolve(&repo, None, true);
        let flag = TestPosture::resolve(&config(None, None), AUTO, true);
        for posture in [repo, flag] {
            let named = notes(&policy, enforced(false), events(), &posture, true);
            assert!(!named[0].contains("config.toml"), "{named:?}");
        }
    }

    #[test]
    fn no_trace_names_the_label_and_no_sandbox_says_nothing() {
        let policy = SandboxPolicy::default();
        let fallback = SandboxStatus::Fallback {
            kind: "windows-restricted-v2",
        };
        let named = notes(&policy, fallback, None, &sandboxed(), false);
        assert!(named[0].contains("(windows-restricted-v2)"), "{named:?}");
        for status in [SandboxStatus::Unsupported, SandboxStatus::Off] {
            assert!(notes(&policy, status, None, &sandboxed(), false).is_empty());
        }
    }

    #[test]
    fn within_capability_profile_tightens_gate_and_trace_postures() {
        let profile = RuntimeCapabilityProfile {
            name: "pure".to_string(),
            allow_fs: false,
            allow_net: false,
            allow_clock: false,
            allow_env: false,
            allow_process: false,
            virtual_clock_ms: None,
            env_overrides: std::collections::BTreeMap::new(),
        };
        let mut posture = TestPosture::resolve(
            &config(Some(TestSandboxMode::Trace), Some(true)),
            None,
            true,
        );
        posture.within_capability_profile(&profile);
        assert_eq!(posture.mode, TestSandboxMode::Auto);
        assert!(!posture.network);

        let mut gate_require = TestPosture::of_gate(SandboxMode::Require, true, None).unwrap();
        gate_require.within_capability_profile(&profile);
        assert_eq!(gate_require.mode, TestSandboxMode::Require);
        assert!(!gate_require.network);
    }
}
