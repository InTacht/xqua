//! A dev-run cache of toolchain probe answers.
//!
//! Resolving a rustup toolchain runs seven processes (`rustup toolchain
//! list`, `rustup which` twice, `rustc -vV`, `cargo -V`, and the component
//! and target lists). A dev run replays the answers of the last successful
//! resolution instead, through the same [`resolve`] code, when nothing that
//! could change them has changed:
//!
//! - the key: host triple, the bytes of `rust-toolchain.toml` and
//!   `rust-toolchain` (or their absence), and `RUSTUP_TOOLCHAIN`,
//!   `RUSTUP_HOME`, `HOME`, and `PATH`;
//! - the stat tuple `(dev, ino, size, mtime_ns, ctime_ns, mode)` of every
//!   binary a probe resolved or ran and of the toolchain's
//!   `lib/rustlib/components` list (installed components and targets).
//!
//! An entry is written only when every recorded time is at least 1 s older
//! than the mtime of a clock file rewritten in the cache directory before the
//! probe (the stat cache's racy rule, with a same-filesystem clock), so a
//! binary replaced during or just after the probe is never trusted. Only
//! rustup toolchains are cached; a path toolchain is probed every run. Gates
//! never call this: they probe once per run.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hex_trunc};
use xqua_os::{Error, Host, Result};

use crate::toolchain::{
    CargoVersion, ResolvedToolchain, RustcVersion, ToolchainProbe, ToolchainSource, resolve,
};

const MARGIN_NS: i128 = 1_000_000_000;
const ENTRY_VERSION: u32 = 2;
const MISS: &str = "toolchain.cache_miss";

/// The process environment that can change what a probe answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProbeEnv {
    /// `RUSTUP_TOOLCHAIN`.
    pub rustup_toolchain: Option<String>,
    /// `RUSTUP_HOME`.
    pub rustup_home: Option<String>,
    /// `HOME` (rustup's default home).
    pub home: Option<String>,
    /// `PATH` (where `rustup` is found).
    pub path: Option<String>,
}

impl ProbeEnv {
    /// The values of this process.
    pub fn from_process() -> Self {
        let var = |name: &str| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
        ProbeEnv {
            rustup_toolchain: var("RUSTUP_TOOLCHAIN"),
            rustup_home: var("RUSTUP_HOME"),
            home: var("HOME"),
            path: var("PATH"),
        }
    }
}

/// Whether a resolution ran the probes or replayed a cache entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeSource {
    /// The probes ran.
    Probed,
    /// A cache entry was replayed.
    Cached,
}

impl ProbeSource {
    /// `probed` or `cached`.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeSource::Probed => "probed",
            ProbeSource::Cached => "cached",
        }
    }
}

/// `(dev, ino, size, mtime_ns, ctime_ns, mode)`.
type StatTuple = (u64, u64, u64, i128, i128, u32);

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Answers {
    /// `"<channel>\0<tool>"` to the resolved path.
    which: BTreeMap<String, PathBuf>,
    /// channel to the resolved `cargo` path, or `None` when Cargo-less.
    which_cargo: BTreeMap<String, Option<PathBuf>>,
    /// rustc path to `(release, commit_hash, host, full)`.
    rustc_version: BTreeMap<PathBuf, (String, String, String, String)>,
    /// cargo path to `(stdout, stderr)`.
    cargo_version: BTreeMap<PathBuf, (String, String)>,
    components: BTreeMap<String, BTreeSet<String>>,
    targets: BTreeMap<String, BTreeSet<String>>,
    installed: Option<BTreeSet<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    v: u32,
    key: String,
    /// Every keyed path and its stat tuple, `None` when absent.
    stats: BTreeMap<PathBuf, Option<StatTuple>>,
    answers: Answers,
}

/// Forwards to the real probe and records every answer.
struct Recording<'p> {
    inner: &'p dyn ToolchainProbe,
    answers: RefCell<Answers>,
}

impl ToolchainProbe for Recording<'_> {
    fn which(&self, channel: &str, tool: &str) -> Result<PathBuf> {
        let path = self.inner.which(channel, tool)?;
        self.answers
            .borrow_mut()
            .which
            .insert(format!("{channel}\0{tool}"), path.clone());
        Ok(path)
    }

    fn which_cargo(&self, channel: &str) -> Result<Option<PathBuf>> {
        let path = self.inner.which_cargo(channel)?;
        self.answers
            .borrow_mut()
            .which_cargo
            .insert(channel.to_string(), path.clone());
        Ok(path)
    }

    fn rustc_version(&self, rustc: &Path) -> Result<RustcVersion> {
        let version = self.inner.rustc_version(rustc)?;
        self.answers.borrow_mut().rustc_version.insert(
            rustc.to_path_buf(),
            (
                version.release.clone(),
                version.commit_hash.clone(),
                version.host.clone(),
                version.full.clone(),
            ),
        );
        Ok(version)
    }

    fn cargo_version(&self, cargo: &Path) -> Result<CargoVersion> {
        let version = self.inner.cargo_version(cargo)?;
        self.answers.borrow_mut().cargo_version.insert(
            cargo.to_path_buf(),
            (version.stdout.clone(), version.stderr.clone()),
        );
        Ok(version)
    }

    fn components(&self, channel: &str) -> Result<BTreeSet<String>> {
        let set = self.inner.components(channel)?;
        self.answers
            .borrow_mut()
            .components
            .insert(channel.to_string(), set.clone());
        Ok(set)
    }

    fn targets(&self, channel: &str) -> Result<BTreeSet<String>> {
        let set = self.inner.targets(channel)?;
        self.answers
            .borrow_mut()
            .targets
            .insert(channel.to_string(), set.clone());
        Ok(set)
    }

    fn installed(&self) -> Result<BTreeSet<String>> {
        let set = self.inner.installed()?;
        self.answers.borrow_mut().installed = Some(set.clone());
        Ok(set)
    }
}

/// Answers only what was recorded; anything else is a miss.
struct Replay<'a>(&'a Answers);

fn miss() -> Error {
    Error::operational(MISS, "not in the toolchain probe cache")
}

impl ToolchainProbe for Replay<'_> {
    fn which(&self, channel: &str, tool: &str) -> Result<PathBuf> {
        self.0
            .which
            .get(&format!("{channel}\0{tool}"))
            .cloned()
            .ok_or_else(miss)
    }

    fn which_cargo(&self, channel: &str) -> Result<Option<PathBuf>> {
        self.0.which_cargo.get(channel).cloned().ok_or_else(miss)
    }

    fn rustc_version(&self, rustc: &Path) -> Result<RustcVersion> {
        let (release, commit_hash, host, full) =
            self.0.rustc_version.get(rustc).cloned().ok_or_else(miss)?;
        Ok(RustcVersion {
            release,
            commit_hash,
            host,
            full,
        })
    }

    fn cargo_version(&self, cargo: &Path) -> Result<CargoVersion> {
        let (stdout, stderr) = self.0.cargo_version.get(cargo).cloned().ok_or_else(miss)?;
        Ok(CargoVersion { stdout, stderr })
    }

    fn components(&self, channel: &str) -> Result<BTreeSet<String>> {
        self.0.components.get(channel).cloned().ok_or_else(miss)
    }

    fn targets(&self, channel: &str) -> Result<BTreeSet<String>> {
        self.0.targets.get(channel).cloned().ok_or_else(miss)
    }

    fn installed(&self) -> Result<BTreeSet<String>> {
        self.0.installed.clone().ok_or_else(miss)
    }
}

#[cfg(unix)]
fn stat(path: &Path) -> Option<StatTuple> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    let ns = |secs: i64, nanos: i64| i128::from(secs) * 1_000_000_000 + i128::from(nanos);
    Some((
        meta.dev(),
        meta.ino(),
        meta.size(),
        ns(meta.mtime(), meta.mtime_nsec()),
        ns(meta.ctime(), meta.ctime_nsec()),
        meta.mode(),
    ))
}

#[cfg(not(unix))]
fn stat(_path: &Path) -> Option<StatTuple> {
    None
}

/// The cache key: host triple, toolchain files, and environment.
fn cache_key(
    host: &Host<'_>,
    root: &Path,
    channel: Option<&str>,
    host_triple: &str,
    env: &ProbeEnv,
) -> String {
    let file = |name: &str| -> Vec<u8> {
        match host.fs.read(&root.join(name)) {
            Ok(bytes) => [b"present\0".as_slice(), &bytes].concat(),
            Err(_) => b"absent".to_vec(),
        }
    };
    let var = |value: &Option<String>| -> Vec<u8> {
        match value {
            Some(text) => [b"set\0".as_slice(), text.as_bytes()].concat(),
            None => b"unset".to_vec(),
        }
    };
    let fields = [
        host_triple.as_bytes().to_vec(),
        file("rust-toolchain.toml"),
        file("rust-toolchain"),
        var(&env.rustup_toolchain),
        var(&env.rustup_home),
        var(&env.home),
        var(&env.path),
        var(&channel.map(str::to_string)),
    ];
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    hex_trunc(&hash("xqua/toolchain-probe/v1", &refs), 16)
}

/// Every path whose stat keys an entry: each resolved or probed binary, the
/// expected sibling `cargo` path when Cargo-less, and the
/// `lib/rustlib/components` list beside each resolved rustc.
fn keyed_paths(answers: &Answers) -> BTreeSet<PathBuf> {
    let mut paths: BTreeSet<PathBuf> = answers.which.values().cloned().collect();
    paths.extend(answers.which_cargo.values().flatten().cloned());
    paths.extend(answers.rustc_version.keys().cloned());
    paths.extend(answers.cargo_version.keys().cloned());
    for (key, path) in &answers.which {
        if let Some(channel) = key.strip_suffix("\0rustc") {
            if let Some(toolchain) = path.parent().and_then(Path::parent) {
                paths.insert(toolchain.join("lib/rustlib/components"));
            }
            if matches!(answers.which_cargo.get(channel), Some(None))
                && let Some(bin_dir) = path.parent()
            {
                let cargo_name = if path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    "cargo.exe"
                } else {
                    "cargo"
                };
                paths.insert(bin_dir.join(cargo_name));
            }
        }
    }
    paths
}

/// Rewrite the clock file and return its `(dev, mtime_ns)`.
fn touch_clock(dir: &Path) -> Option<(u64, i128)> {
    std::fs::create_dir_all(dir).ok()?;
    let clock = dir.join("clock");
    std::fs::write(&clock, b"").ok()?;
    let (dev, _, _, mtime, _, _) = stat(&clock)?;
    Some((dev, mtime))
}

fn load(path: &Path, key: &str) -> Option<Entry> {
    let bytes = std::fs::read(path).ok()?;
    let entry: Entry = serde_json::from_slice(&bytes).ok()?;
    (entry.v == ENTRY_VERSION && entry.key == key).then_some(entry)
}

fn stats_match(entry: &Entry) -> bool {
    entry
        .stats
        .iter()
        .all(|(path, recorded)| stat(path) == *recorded)
}

/// Resolve like [`resolve`] with `channel` as the explicit channel (the one
/// recorded in `xqua.lock`, if any), replaying a cache entry
/// under `cache_dir` when its key and every keyed stat still match, and
/// otherwise probing and, for a rustup toolchain whose files are older than
/// the clock margin, writing a new entry.
pub fn resolve_cached(
    host: &Host<'_>,
    probe: &dyn ToolchainProbe,
    root: &Path,
    channel: Option<&str>,
    host_triple: &str,
    env: &ProbeEnv,
    cache_dir: &Path,
) -> Result<(ResolvedToolchain, ProbeSource)> {
    let key = cache_key(host, root, channel, host_triple, env);
    let path = cache_dir.join(format!("{key}.json"));
    if let Some(entry) = load(&path, &key)
        && stats_match(&entry)
    {
        match resolve(host, &Replay(&entry.answers), root, channel, host_triple) {
            Ok(resolved) => return Ok((resolved, ProbeSource::Cached)),
            Err(error) if error.code == MISS => {}
            Err(error) => return Err(error),
        }
    }
    let clock = touch_clock(cache_dir);
    let recording = Recording {
        inner: probe,
        answers: RefCell::new(Answers::default()),
    };
    let resolved = resolve(host, &recording, root, channel, host_triple)?;
    let answers = recording.answers.into_inner();
    if resolved.source == ToolchainSource::Rustup
        && let Some((clock_dev, hashed_at)) = clock
    {
        let stats: BTreeMap<PathBuf, Option<StatTuple>> = keyed_paths(&answers)
            .into_iter()
            .map(|path| {
                let tuple = stat(&path);
                (path, tuple)
            })
            .collect();
        let trusted = stats
            .values()
            .flatten()
            .all(|(dev, _, _, mtime, ctime, _)| {
                *dev == clock_dev
                    && *mtime < hashed_at - MARGIN_NS
                    && *ctime < hashed_at - MARGIN_NS
            });
        if trusted && stats.values().any(Option::is_some) {
            let entry = Entry {
                v: ENTRY_VERSION,
                key,
                stats,
                answers,
            };
            // A cache: a torn or lost file only costs a probe, so no fsync.
            if let Ok(bytes) = serde_json::to_vec(&entry) {
                let temp = cache_dir.join(format!(
                    "{}.tmp",
                    xqua_os::random_16_hex().unwrap_or_default()
                ));
                if std::fs::write(&temp, bytes).is_ok() && std::fs::rename(&temp, &path).is_err() {
                    let _ = std::fs::remove_file(&temp);
                }
            }
        }
    }
    Ok((resolved, ProbeSource::Probed))
}

#[cfg(all(test, unix))]
mod tests {
    use std::{cell::Cell, time::Duration};

    use super::*;

    /// A rustup-like probe over files in a scratch toolchain dir, counting
    /// every call.
    struct Fake {
        toolchain: PathBuf,
        calls: Cell<u32>,
    }

    impl Fake {
        fn tick(&self) {
            self.calls.set(self.calls.get() + 1);
        }
    }

    impl ToolchainProbe for Fake {
        fn which(&self, _channel: &str, tool: &str) -> Result<PathBuf> {
            self.tick();
            Ok(self.toolchain.join("bin").join(tool))
        }
        fn which_cargo(&self, _channel: &str) -> Result<Option<PathBuf>> {
            self.tick();
            let cargo = self.toolchain.join("bin/cargo");
            Ok(cargo.is_file().then_some(cargo))
        }
        fn rustc_version(&self, rustc: &Path) -> Result<RustcVersion> {
            self.tick();
            let release = String::from_utf8_lossy(&std::fs::read(rustc).unwrap()).into_owned();
            Ok(RustcVersion {
                release: release.clone(),
                commit_hash: "c0ffee".into(),
                host: "x86_64-unknown-linux-gnu".into(),
                full: format!("release: {release}"),
            })
        }
        fn cargo_version(&self, _cargo: &Path) -> Result<CargoVersion> {
            self.tick();
            Ok(CargoVersion {
                stdout: "cargo 1.97.1".into(),
                stderr: String::new(),
            })
        }
        fn components(&self, _channel: &str) -> Result<BTreeSet<String>> {
            self.tick();
            let list = std::fs::read_to_string(self.toolchain.join("lib/rustlib/components"))
                .unwrap_or_default();
            Ok(list.lines().map(str::to_string).collect())
        }
        fn targets(&self, _channel: &str) -> Result<BTreeSet<String>> {
            self.tick();
            Ok(BTreeSet::new())
        }
        fn installed(&self) -> Result<BTreeSet<String>> {
            self.tick();
            Ok(["1.97.1".to_string(), "1.98.0".to_string()].into())
        }
    }

    /// Write a file; its mtime and ctime are now, so a probe right after it
    /// is racy and writes no entry until the margin has passed.
    fn write(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn test_toolchain_probe_cache() {
        let dir = xqua_test_support::scratch("toolchain-probe-cache");
        let root = dir.join("ws");
        let toolchain = dir.join("tc");
        let cache = dir.join("cache");
        write(
            &root.join("rust-toolchain.toml"),
            b"[toolchain]\nchannel = \"1.97.1\"\ncomponents = [\"clippy\"]\n",
        );
        write(&toolchain.join("bin/rustc"), b"1.97.1");
        write(&toolchain.join("bin/cargo"), b"cargo");
        write(
            &toolchain.join("lib/rustlib/components"),
            b"rustc\nclippy\n",
        );
        let host = Host::real();
        let env = ProbeEnv {
            rustup_toolchain: Some("1.97.1".into()),
            ..ProbeEnv::default()
        };
        let fake = Fake {
            toolchain: toolchain.clone(),
            calls: Cell::new(0),
        };
        let run = |env: &ProbeEnv| {
            let before = fake.calls.get();
            let (resolved, source) = resolve_cached(
                &host,
                &fake,
                &root,
                None,
                "x86_64-unknown-linux-gnu",
                env,
                &cache,
            )
            .unwrap();
            (resolved, source, fake.calls.get() - before)
        };
        let settle = || std::thread::sleep(Duration::from_millis(1100));
        settle();

        let (first, source, calls) = run(&env);
        assert_eq!((source, calls > 0), (ProbeSource::Probed, true));
        let (again, source, calls) = run(&env);
        assert_eq!(
            (source, calls),
            (ProbeSource::Cached, 0),
            "nothing changed: no probe"
        );
        assert_eq!(again.identity, first.identity);
        assert_eq!(again.rustc, first.rustc);

        // A new rustc binary (same size, new bytes) changes its stat.
        write(&toolchain.join("bin/rustc"), b"1.97.2");
        let (_, source, calls) = run(&env);
        assert_eq!(source, ProbeSource::Probed, "rustc stat changed");
        assert!(calls > 0);
        let (changed, source, _) = run(&env);
        assert_eq!(source, ProbeSource::Probed, "racy: newer than the clock");
        assert_eq!(changed.identity.release, "1.97.2");
        settle();
        run(&env);
        assert_eq!(run(&env).1, ProbeSource::Cached);

        // An edited pin file is a new key.
        write(
            &root.join("rust-toolchain.toml"),
            b"[toolchain]\nchannel = \"1.98.0\"\n",
        );
        assert_eq!(run(&env).1, ProbeSource::Probed, "pin changed");
        settle();
        run(&env);
        assert_eq!(run(&env).1, ProbeSource::Cached);

        // RUSTUP_TOOLCHAIN is keyed.
        let other = ProbeEnv {
            rustup_toolchain: Some("nightly".into()),
            ..env.clone()
        };
        assert_eq!(
            run(&other).1,
            ProbeSource::Probed,
            "RUSTUP_TOOLCHAIN changed"
        );

        // Removing an installed component changes the components list.
        write(
            &root.join("rust-toolchain.toml"),
            b"[toolchain]\nchannel = \"1.97.1\"\ncomponents = [\"clippy\"]\n",
        );
        settle();
        run(&env);
        assert_eq!(run(&env).1, ProbeSource::Cached);
        write(&toolchain.join("lib/rustlib/components"), b"rustc\n");
        let error = resolve_cached(
            &host,
            &fake,
            &root,
            None,
            "x86_64-unknown-linux-gnu",
            &env,
            &cache,
        )
        .unwrap_err();
        assert_eq!(error.code, "toolchain.component_missing");

        // Cargo-less rustup toolchain caches cleanly, and installing bin/cargo
        // later invalidates the cached Cargo-less entry immediately.
        write(
            &root.join("rust-toolchain.toml"),
            b"[toolchain]\nchannel = \"1.97.1\"\n",
        );
        std::fs::remove_file(toolchain.join("bin/cargo")).unwrap();
        settle();
        let (nocargo_first, source, calls) = run(&env);
        assert_eq!((source, calls > 0), (ProbeSource::Probed, true));
        assert_eq!(nocargo_first.cargo, None);
        let (nocargo_cached, source, calls) = run(&env);
        assert_eq!(
            (source, calls),
            (ProbeSource::Cached, 0),
            "cargoless resolution replays from cache"
        );
        assert_eq!(nocargo_cached.identity, nocargo_first.identity);

        // Creating bin/cargo flips stat(bin/cargo) from None to Some and misses.
        write(&toolchain.join("bin/cargo"), b"cargo");
        let (reappeared, source, calls) = run(&env);
        assert_eq!(source, ProbeSource::Probed, "bin/cargo appeared");
        assert!(calls > 0);
        assert!(reappeared.cargo.is_some());
        assert_ne!(reappeared.identity.id, nocargo_first.identity.id);
    }
}
