//! The sandbox and network of the test binaries: who decided them, and what to tell
//! the user when a sandboxed suite fails.

use std::path::{Path, PathBuf};

use xqua_home::{RepoPosture, TestConfig, TestSandboxMode};
use xqua_os::{
    Error, Host, RawTraceEvent, RawTraceKind, Result, SandboxMode, SandboxPolicy, SandboxStatus,
    TraceOutcome,
};

/// Whether tests may use the network when nobody set the sandbox or the network.
pub const DEFAULT_TEST_NETWORK: bool = true;

/// Who decided a part of a [`TestPosture`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostureSource {
    /// The gate declaration.
    Gate,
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
}

impl TestPosture {
    /// The posture outside a gate. `open_by_default` is [`DEFAULT_TEST_NETWORK`]; it
    /// counts only if the mode is the default too, so that an explicit mode denies
    /// the network unless `network` says otherwise.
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
                open_by_default && mode_from == PostureSource::Default,
                PostureSource::Default,
            ),
        };
        Self {
            mode,
            network,
            mode_from,
            network_from,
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
        })
    }

    /// True for `auto` and `require`.
    pub(crate) fn confines(&self) -> bool {
        matches!(self.mode, TestSandboxMode::Auto | TestSandboxMode::Require)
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
        if repo.refused_network && self.confines() {
            notes.push(format!(
                "note: xqua.toml asks for [test] network = true; {rule}. The network stays closed."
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
        let events = match self.trace {
            TraceOutcome::Captured { events, .. } if self.status.is_enforced() => &events[..],
            _ => &[],
        };
        let mut notes = Vec::new();
        if let Some((verb, path)) = denied_path(host, self.policy, events) {
            let mut note = format!(
                "note: tests ran in a sandbox and tried to {verb} {}, which it does not allow. \
                 This may be why they failed. Use the temp directory, or run once with \
                 --sandbox trace.",
                path.display()
            );
            // The user's file cannot loosen what the repository asks for.
            if posture.mode_from != PostureSource::Repo {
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
        let net_enforced = matches!(
            self.status,
            SandboxStatus::Enforced {
                net_enforced: true,
                ..
            }
        );
        if net_enforced && let Some(socket) = events.iter().find_map(internet_socket) {
            notes.push(if posture.network_from == PostureSource::Repo {
                format!(
                    "note: tests used the network ({socket}), which [test] network = false in \
                     xqua.toml denies."
                )
            } else {
                let old_default = if generated {
                    " Your config.toml has the old default; also replace sandbox = \"trace\" \
                     with \"auto\" there."
                } else {
                    ""
                };
                format!(
                    "note: tests used the network ({socket}), which [test] network = false or an \
                     explicit sandbox setting denies. Set [test] network = true in {config}.\
                     {old_default}"
                )
            });
        }
        if notes.is_empty() {
            notes.push(format!(
                "note: tests ran in a sandbox ({}). If they pass with --sandbox trace, the \
                 sandbox is the cause.",
                self.status.label()
            ));
        }
        notes
    }
}

fn internet_socket(event: &RawTraceEvent) -> Option<&str> {
    let label = std::str::from_utf8(&event.abs_path).ok()?;
    (event.kind == RawTraceKind::NetAttempt
        && matches!(label, "socket:af_inet" | "socket:af_inet6"))
    .then_some(label)
}

/// The first write that `policy` does not allow, else the first such read, with
/// links resolved. The trace has attempts, not results.
fn denied_path(
    host: &Host<'_>,
    policy: &SandboxPolicy,
    events: &[RawTraceEvent],
) -> Option<(&'static str, PathBuf)> {
    let resolve_all = |paths: &[PathBuf]| -> Vec<PathBuf> {
        paths.iter().map(|path| resolve(host, path).0).collect()
    };
    let mut writable = resolve_all(&policy.rw_paths);
    writable.extend(resolve_all(&policy.rw_files));
    let mut readable = resolve_all(&policy.ro_paths);
    readable.extend(resolve_all(&policy.optional_ro_paths));
    readable.extend(writable.iter().cloned());
    let inside = |path: &Path, roots: &[PathBuf]| roots.iter().any(|root| path.starts_with(root));
    // Only absolute paths: the others are labels such as `fd:3`.
    let absolute = |event: &RawTraceEvent| {
        let path = PathBuf::from(std::str::from_utf8(&event.abs_path).ok()?);
        path.is_absolute().then(|| resolve(host, &path))
    };

    let write = events
        .iter()
        .filter(|event| event.kind == RawTraceKind::WriteMutation)
        .filter_map(absolute)
        .find(|(path, _)| !inside(path, &writable));
    if let Some((path, _)) = write {
        return Some(("write", path));
    }
    events
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                RawTraceKind::Path | RawTraceKind::Content | RawTraceKind::Dir
            )
        })
        .filter_map(absolute)
        .find(|(path, exists)| {
            // A missing file is missing without a sandbox too. The directories above
            // an allowed path are looked at on the way to it, and the runtime of any
            // program probes the kernel's own trees.
            *exists
                && !inside(path, &readable)
                && !readable.iter().any(|root| root.starts_with(path))
                && !is_probed_by_any_program(path)
        })
        .map(|(path, _)| ("read", path))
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
            assert_eq!(posture.network, open);
            assert_eq!(posture.mode_from, PostureSource::Default);
            assert_eq!(posture.network_from, PostureSource::Default);
        }
    }

    #[test]
    fn explicit_auto_keeps_network_denied() {
        for (config, flag) in [
            (config(AUTO, None), None),
            (config(REQUIRE, None), None),
            (config(None, None), AUTO),
            (config(None, None), REQUIRE),
            (config(None, Some(false)), None),
        ] {
            assert!(!TestPosture::resolve(&config, flag, true).network);
        }
        for open in [true, false] {
            let posture = TestPosture::resolve(&config(AUTO, Some(true)), None, open);
            assert!(posture.network);
            assert_eq!(posture.network_from, PostureSource::Home);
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
    fn refusals_name_the_setting_and_what_applies() {
        let repo = RepoPosture {
            refused_sandbox: TRACE,
            refused_network: true,
            ..RepoPosture::default()
        };
        let auto = TestPosture::resolve(&config(AUTO, None), None, true);
        let notes = auto.refusals(&repo);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("asks for [test] sandbox = \"trace\""));
        assert!(notes[0].ends_with("Using auto."), "{notes:?}");
        assert!(notes[1].contains("network = true"), "{notes:?}");
        // Nothing closes the network of a run without a sandbox.
        let trace = TestPosture::resolve(&config(None, None), TRACE, true);
        assert_eq!(trace.refusals(&repo).len(), 1);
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
            net_enforced,
        }
    }

    fn notes(
        policy: &SandboxPolicy,
        status: SandboxStatus,
        events: Option<Vec<RawTraceEvent>>,
        posture: &TestPosture,
        generated: bool,
    ) -> Vec<String> {
        let trace = match events {
            Some(events) => TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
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
        }
        .notes(&host, posture, generated, Path::new("/h/config.toml"))
    }

    fn by_default() -> TestPosture {
        TestPosture::resolve(&config(None, None), None, true)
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
            &by_default(),
            false,
        );
        assert!(
            inside[0].contains("If they pass with --sandbox trace"),
            "{inside:?}"
        );

        let denied = dir.0.join("other/new/x");
        events.push(event(WriteMutation, &denied));
        let named = notes(&policy, enforced(false), Some(events), &by_default(), false);
        assert_eq!(named.len(), 1, "{named:?}");
        let want = format!("tried to write {},", denied.display());
        assert!(named[0].contains(&want), "{named:?}");
        assert!(named[0].contains("in /h/config.toml."), "{named:?}");
        assert!(!named[0].contains("network = false"), "{named:?}");
    }

    #[test]
    fn denied_read_is_named_only_if_it_exists() {
        let (dir, policy) = dirs("note-read");
        let mut events = vec![
            event(RawTraceKind::Path, dir.0.join("ws/there")),
            event(RawTraceKind::Content, dir.0.join("lib/there")),
            event(RawTraceKind::Path, dir.0.join("other/missing")),
            // On the way to the workspace.
            event(RawTraceKind::Path, &dir.0),
        ];
        let quiet = notes(
            &policy,
            enforced(false),
            Some(events.clone()),
            &by_default(),
            false,
        );
        assert!(!quiet[0].contains("tried to"), "{quiet:?}");
        let denied = dir.0.join("other/there");
        events.push(event(RawTraceKind::Path, &denied));
        let named = notes(&policy, enforced(false), Some(events), &by_default(), false);
        let want = format!("tried to read {},", denied.display());
        assert!(named[0].contains(&want), "{named:?}");
    }

    #[cfg(unix)]
    #[test]
    fn write_through_a_link_is_named_by_its_target() {
        let (dir, policy) = dirs("note-link");
        std::os::unix::fs::symlink(dir.0.join("other"), dir.0.join("ws/link")).expect("link");
        let events = vec![event(RawTraceKind::WriteMutation, dir.0.join("ws/link/x"))];
        let named = notes(&policy, enforced(false), Some(events), &by_default(), false);
        let want = format!("tried to write {},", dir.0.join("other/x").display());
        assert!(named[0].contains(&want), "{named:?}");
    }

    #[test]
    fn network_note_needs_an_enforced_denial() {
        let socket = || Some(vec![event(RawTraceKind::NetAttempt, "socket:af_inet")]);
        let policy = SandboxPolicy::default();
        let closed = TestPosture::resolve(&config(AUTO, None), None, true);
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
    fn advice_fits_the_file_it_names() {
        let (dir, policy) = dirs("note-advice");
        let events = || {
            Some(vec![event(
                RawTraceKind::WriteMutation,
                dir.0.join("other/x"),
            )])
        };
        let named = notes(&policy, enforced(false), events(), &by_default(), true);
        assert!(named[0].contains("also delete the line network = false"));
        let mut repo = config(AUTO, None);
        repo.repo.sandbox = true;
        let repo = TestPosture::resolve(&repo, None, true);
        let named = notes(&policy, enforced(false), events(), &repo, true);
        assert!(!named[0].contains("config.toml"), "{named:?}");
    }

    #[test]
    fn no_trace_names_the_label_and_no_sandbox_says_nothing() {
        let policy = SandboxPolicy::default();
        let fallback = SandboxStatus::Fallback {
            kind: "windows-restricted-v2",
        };
        let named = notes(&policy, fallback, None, &by_default(), false);
        assert!(named[0].contains("(windows-restricted-v2)"), "{named:?}");
        for status in [SandboxStatus::Unsupported, SandboxStatus::Off] {
            assert!(notes(&policy, status, None, &by_default(), false).is_empty());
        }
    }
}
