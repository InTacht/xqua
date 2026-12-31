#![forbid(unsafe_code)]
//! The xqua home: resolution, layout creation, forward-only migration, and
//! configuration. Every file operation goes through the injected `Host`.

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use xqua_os::{Error, FileMode, Fs, FsKind, Host, LockMode, Result, atomic_write, lock_with};

mod config;
pub mod env;
mod path_grants;

pub use config::{
    Config, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, DEFAULT_GO_PROXY_URL, DEFAULT_NPM_METADATA_TTL_SECS,
    DEFAULT_NPM_REGISTRY_URL, DEFAULT_PROVE_FUZZ_MAX_RUNS, DEFAULT_PROVE_FUZZ_TIMEOUT_MS,
    DEFAULT_PYPI_SIMPLE_URL, DEFAULT_QUARANTINE_THRESHOLD, DEFAULT_QUARANTINE_TTL_SECS,
    DEFAULT_WATCH_ENABLED, DEFAULT_WATCH_HASH_CACHE_BYTES, DEFAULT_WATCH_HASH_CACHE_MAX_ENTRIES,
    DEFAULT_WATCH_MAX_DIRS_PER_ROOT, DEFAULT_WATCH_MAX_ROOTS, DevCodegen, FlakeDetectMode,
    GcBudgetSource, GoConfig, GoRegistryConfig, IncrementalMode, JobMemorySource, JsConfig,
    LinkSplice, MAX_FLAKE_RETRIES, MAX_PROVE_FUZZ_MAX_RUNS, MAX_PROVE_FUZZ_TIMEOUT_MS,
    MAX_QUARANTINE_THRESHOLD, MAX_QUARANTINE_TTL_SECS, MAX_WATCH_HASH_CACHE_BYTES,
    MAX_WATCH_HASH_CACHE_MAX_ENTRIES, MAX_WATCH_MAX_DIRS_PER_ROOT, MAX_WATCH_MAX_ROOTS,
    MIN_PROVE_FUZZ_MAX_RUNS, MIN_PROVE_FUZZ_TIMEOUT_MS, MIN_QUARANTINE_THRESHOLD,
    MIN_WATCH_MAX_DIRS_PER_ROOT, MIN_WATCH_MAX_ROOTS, NpmRegistryConfig, ProveConfig,
    PypiRegistryConfig, PythonConfig, QuarantineMode, RemoteMode, RepoPosture, TestCacheMode,
    TestConfig, TestConfinementMode, TestEnvIsolation, TestSandboxMode, WatchConfig,
    default_gc_budget, default_job_memory, invalid_test_env_allowlist_reason, machine_job_memory,
};
pub use env::{Env, MapEnv, RealEnv};
pub use path_grants::{Consent, RemoteConsent, home_locations};

/// The layout version this binary writes and understands.
pub const HOME_VERSION: u32 = 2;

/// Directories `Home::ensure` creates, relative to the root.
pub const HOME_DIRS: &[&str] = &[
    "cas/blobs",
    "cas/trees",
    "cas/packs",
    "cas/packs/index",
    "cas/tmp",
    "cas/locks",
    "git",
    "workspaces",
    "checkouts",
    "sessions",
    "evidence",
    "events",
    "keys",
    "journal",
    "journal/index",
    "build/actions",
    "build/scratch",
    "build/vendor/dirs",
    "build/vendor/staging",
    "build/vendor/locks",
    "build/vendor/used",
    "build/cargo/dirs",
    "build/cargo/locks",
    "build/cargo/owners",
    "build/cargo-homes",
    "build/engine/dirs",
    "build/engine/locks",
    "build/engine/owners",
    "build/engine/cfg",
    "build/shared/u",
    "build/shared/r",
    "build/shared/claims",
    "build/shared/scratch",
    "build/shared/clock",
    "build/shared/tmp",
    "build/shared/trash",
    "build/receipts",
    "registry",
    "registry/config",
    "registry/index",
    "registry/tmp",
    "registry/locks/index",
    "registry/locks/crate",
    "registry/locks/root",
    "registry/npm",
    "registry/pypi",
    "registry/go",
    "pkgs",
    "toolchains",
    "toolchains/js",
    "toolchains/python",
    "toolchains/go",
    "build/js/store",
    "build/js/store/locks",
    "build/js/nm",
    "build/js/nm/locks",
    "build/js/dirs",
    "build/js/locks",
    "build/js/owners",
    "build/js/tmp",
    "build/js/trash",
    "build/py/store",
    "build/py/store/locks",
    "build/py/envs",
    "build/py/envs/locks",
    "build/py/dirs",
    "build/py/locks",
    "build/py/owners",
    "build/py/tmp",
    "build/py/trash",
    "build/go/store",
    "build/go/store/locks",
    "build/go/modcache",
    "build/go/modcache/locks",
    "build/go/dirs",
    "build/go/locks",
    "build/go/owners",
    "build/go/tmp",
    "build/go/trash",
    "state/roots",
    "state/trash",
    "state/quarantine",
    "state/test-quarantine",
    "intel/commits",
    "intel/locks",
    "intel/used",
    "loops/packs",
    "loops/staging",
    "loops/locks",
    "prove/corpus",
    "prove/formal",
    "prove/model",
    "prove/locks",
    "bridge-workspaces",
    "bridge-workspaces/locks",
    "run",
];

/// JS/TS home directories ensured lazily on first JS use for pre-existing v2
/// homes (also included in [`HOME_DIRS`] for fresh homes).
pub const JS_HOME_DIRS: &[&str] = &[
    "toolchains/js",
    "build/js/store",
    "build/js/store/locks",
    "build/js/nm",
    "build/js/nm/locks",
    "build/js/dirs",
    "build/js/locks",
    "build/js/owners",
    "build/js/tmp",
    "build/js/trash",
    "registry/npm",
];

/// Python home directories ensured lazily on first Python use for pre-existing
/// v2 homes (also included in [`HOME_DIRS`] for fresh homes).
pub const PY_HOME_DIRS: &[&str] = &[
    "toolchains/python",
    "build/py/store",
    "build/py/store/locks",
    "build/py/envs",
    "build/py/envs/locks",
    "build/py/dirs",
    "build/py/locks",
    "build/py/owners",
    "build/py/tmp",
    "build/py/trash",
    "registry/pypi",
];

/// Bridge workspace directories ensured lazily on first `xqua server --bridge`
/// use for pre-existing v2 homes (also included in [`HOME_DIRS`] for fresh homes).
pub const BRIDGE_HOME_DIRS: &[&str] = &["bridge-workspaces", "bridge-workspaces/locks"];

/// Go home directories ensured lazily on first Go use for pre-existing v2
/// homes (also included in [`HOME_DIRS`] for fresh homes).
pub const GO_HOME_DIRS: &[&str] = &[
    "toolchains/go",
    "build/go/store",
    "build/go/store/locks",
    "build/go/modcache",
    "build/go/modcache/locks",
    "build/go/dirs",
    "build/go/locks",
    "build/go/owners",
    "build/go/tmp",
    "build/go/trash",
    "registry/go",
];

/// The result of one forward migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    /// Version found before migration.
    pub from: u32,
    /// Version after migration.
    pub to: u32,
}

/// The one step `xqua-home` cannot perform itself: it has no edge to the
/// crates that write journal frames, so the caller hands the step in.
pub trait Upgrade {
    /// Move a version-1 home's logs behind a durable journal base
    /// (migration steps M1 to M4). Idempotent; called with
    /// rank 10 held exclusive. The caller writes the version afterwards.
    fn v1_to_v2(&self, home: &Home, host: &Host<'_>) -> Result<()>;
}

/// A resolved xqua home root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    root: PathBuf,
    default_root: Option<PathBuf>,
    lock_deadline_ns: Option<u64>,
    lock_timeout_ns: Option<u64>,
    checkout_wait_ns: Option<u64>,
}

impl Home {
    /// Resolve the home from `XQUA_HOME`, then `$HOME/.xqua`, then
    /// `%USERPROFILE%\.xqua`. Refuses relative, empty, temporary, and network
    /// paths. A path that does not exist is resolved from its deepest existing
    /// ancestor.
    pub fn resolve(env: &dyn Env, host: &Host<'_>) -> Result<Self> {
        let default = env
            .var("HOME")
            .or_else(|| env.var("USERPROFILE"))
            .map(|home| format!("{}/.xqua", home.trim_end_matches(['/', '\\'])));
        let raw = env
            .var("XQUA_HOME")
            .or_else(|| default.clone())
            .ok_or_else(|| {
                Error::home(
                    "home.unresolved",
                    "set XQUA_HOME or HOME (or USERPROFILE on Windows)",
                )
            })?;
        if raw.trim().is_empty() {
            return Err(Error::home("home.empty", "the home path is empty"));
        }
        let path = PathBuf::from(&raw);
        if !path.is_absolute() {
            return Err(Error::home(
                "home.relative",
                format!("{raw} is not an absolute path"),
            ));
        }
        let normalized = normalize_absolute(&path);
        let temp = normalize_absolute(&env.temp_dir());
        if normalized == temp || normalized.starts_with(&temp) {
            return Err(Error::home(
                "home.in_tmp",
                format!("{} is inside the temporary directory", normalized.display()),
            ));
        }
        let resolved = canonicalize_lenient(host.fs, &normalized);
        let kind = host
            .fs
            .fs_kind(&resolved)
            .map_err(|e| Error::from_io("home.fs_kind", e))?;
        if kind == FsKind::Network {
            return Err(Error::home(
                "home.network_fs",
                format!(
                    "{} is on a network filesystem; xqua locks require a local disk",
                    resolved.display()
                ),
            ));
        }
        xqua_os::protect_home(&resolved);
        // The daemons of the user's usual home can run at the same time.
        let default_root = default
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .map(|dir| normalize_absolute(&dir));
        if let Some(default) = &default_root {
            xqua_os::protect_home(&canonicalize_lenient(host.fs, default));
        }
        Ok(Self {
            root: resolved,
            default_root,
            lock_deadline_ns: None,
            lock_timeout_ns: None,
            checkout_wait_ns: None,
        })
    }

    /// The absolute home root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The user's usual home `~/.xqua`, also when `XQUA_HOME` names another
    /// one. Symbolic links in it are not resolved, and it need not exist.
    pub fn default_root(&self) -> Option<&Path> {
        self.default_root.as_deref()
    }

    /// Carry the monotonic deadline every blocking lock wait in this command
    /// shares. `None` uses each wait's 120 s default.
    pub fn with_lock_deadline(mut self, deadline_ns: Option<u64>) -> Self {
        self.lock_deadline_ns = deadline_ns;
        self
    }

    /// Carry the `--lock-timeout` duration, so a long command can bound each
    /// wait instead of its whole run. See [`Home::renew_lock_deadline`].
    pub fn with_lock_timeout(mut self, timeout_ns: Option<u64>) -> Self {
        self.lock_timeout_ns = timeout_ns;
        self
    }

    /// Carry a wait for the build lock of a checkout that differs from
    /// `--lock-timeout`. See [`Home::checkout_deadline_ns`].
    pub fn with_checkout_wait(mut self, wait_ns: Option<u64>) -> Self {
        self.checkout_wait_ns = wait_ns;
        self
    }

    /// The monotonic deadline for a wait for the build lock of a checkout that
    /// starts at `mono_now_ns`.
    pub fn checkout_deadline_ns(&self, mono_now_ns: u64) -> Option<u64> {
        match self.checkout_wait_ns {
            Some(wait) => Some(mono_now_ns.saturating_add(wait)),
            None => self.renew_lock_deadline(mono_now_ns).lock_deadline_ns(),
        }
    }

    /// This home with the deadline restarted at `mono_now_ns` plus the
    /// timeout. A command whose own work outlasts the timeout (a parallel
    /// fetch) renews before each wait; without a timeout the home is
    /// unchanged.
    pub fn renew_lock_deadline(&self, mono_now_ns: u64) -> Self {
        let mut home = self.clone();
        if let Some(timeout) = self.lock_timeout_ns {
            home.lock_deadline_ns = Some(mono_now_ns.saturating_add(timeout));
        }
        home
    }

    /// The monotonic deadline for blocking lock waits, from `--lock-timeout`.
    pub fn lock_deadline_ns(&self) -> Option<u64> {
        self.lock_deadline_ns
    }

    /// The `--lock-timeout` duration, when one was set.
    pub fn lock_timeout_ns(&self) -> Option<u64> {
        self.lock_timeout_ns
    }

    /// Join a relative path under the root.
    pub fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.root.join(rel)
    }

    /// `<home>/cas/tmp`, the only staging directory.
    pub fn cas_tmp(&self) -> PathBuf {
        self.root.join("cas/tmp")
    }

    /// `<home>/toolchains/python`.
    pub fn python_toolchains(&self) -> PathBuf {
        self.root.join("toolchains/python")
    }

    /// `<home>/build/py/store`.
    pub fn py_store(&self) -> PathBuf {
        self.root.join("build/py/store")
    }

    /// `<home>/build/py/envs`.
    pub fn py_envs(&self) -> PathBuf {
        self.root.join("build/py/envs")
    }

    /// `<home>/build/py/dirs`.
    pub fn py_build_dirs(&self) -> PathBuf {
        self.root.join("build/py/dirs")
    }

    /// `<home>/build/py/locks`.
    pub fn py_build_locks(&self) -> PathBuf {
        self.root.join("build/py/locks")
    }

    /// `<home>/registry/pypi`.
    pub fn registry_pypi(&self) -> PathBuf {
        self.root.join("registry/pypi")
    }

    /// `<home>/toolchains/go`.
    pub fn go_toolchains(&self) -> PathBuf {
        self.root.join("toolchains/go")
    }

    /// `<home>/build/go/store`.
    pub fn go_store(&self) -> PathBuf {
        self.root.join("build/go/store")
    }

    /// `<home>/build/go/modcache`.
    pub fn go_modcache(&self) -> PathBuf {
        self.root.join("build/go/modcache")
    }

    /// `<home>/build/go/dirs`.
    pub fn go_build_dirs(&self) -> PathBuf {
        self.root.join("build/go/dirs")
    }

    /// `<home>/build/go/locks`.
    pub fn go_build_locks(&self) -> PathBuf {
        self.root.join("build/go/locks")
    }

    /// `<home>/registry/go`.
    pub fn registry_go(&self) -> PathBuf {
        self.root.join("registry/go")
    }

    /// `<home>/run`, the other allowed temporary directory.
    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }

    /// Create the layout, version file, and default config. Never overwrites an
    /// existing config. Idempotent. Uses the spec's 120 s migration deadline.
    pub fn ensure(&self, host: &Host<'_>) -> Result<()> {
        self.ensure_with(host, None, None)
    }

    /// Like [`Home::ensure`], but the rank-10 migration lock waits until
    /// `lock_deadline_ns` (monotonic). `None` uses the 120 s default, so a CLI
    /// can pass `--lock-timeout` as `Some(clock.mono_ns() + timeout)`, or by
    /// calling [`Home::migrate`] directly. A version-1 home is migrated only
    /// when `upgrade` is given; without one it is `home.migrate_required`.
    pub fn ensure_with(
        &self,
        host: &Host<'_>,
        lock_deadline_ns: Option<u64>,
        upgrade: Option<&dyn Upgrade>,
    ) -> Result<()> {
        // A ready home (version matches and config exists) skips the
        // directory creates and the rank-10 migration lock. A newer layout
        // still refuses before any write. Anything else takes the full path.
        match self.version(host) {
            Ok(version) if version > HOME_VERSION => {
                return Err(Error::home(
                    "home.version_ahead",
                    format!(
                        "home layout is version {version}; this binary understands {HOME_VERSION}"
                    ),
                ));
            }
            Ok(version)
                if version == HOME_VERSION
                    && host.fs.metadata(&self.root.join("config.toml")).is_ok() =>
            {
                return Ok(());
            }
            Err(error) if error.code == "home.version_corrupt" => return Err(error),
            Ok(_) | Err(_) => {}
        }
        let fs = host.fs;
        fs.create_dir_all(&self.root)
            .map_err(|e| Error::from_io("home.create", e))?;
        for dir in HOME_DIRS {
            let path = self.root.join(dir);
            fs.create_dir_all(&path)
                .map_err(|e| Error::from_io("home.create_dir", e))?;
        }
        self.write_version(host)?;
        self.migrate(host, lock_deadline_ns, upgrade)?;
        self.write_default_config(host)?;
        Ok(())
    }

    /// Lazily create JS/TS directories for a pre-existing v2 home without
    /// migrating `version` or overwriting `config.toml`.
    pub fn ensure_js_dirs(&self, host: &Host<'_>) -> Result<()> {
        if JS_HOME_DIRS.iter().all(|dir| {
            host.fs
                .metadata(&self.root.join(dir))
                .is_ok_and(|m| m.is_dir)
        }) {
            return Ok(());
        }
        for dir in JS_HOME_DIRS {
            let path = self.root.join(dir);
            host.fs
                .create_dir_all(&path)
                .map_err(|e| Error::from_io("home.create_dir", e))?;
        }
        Ok(())
    }

    /// Lazily create Python directories for a pre-existing v2 home without
    /// migrating `version` or overwriting `config.toml`.
    pub fn ensure_py_dirs(&self, host: &Host<'_>) -> Result<()> {
        if PY_HOME_DIRS.iter().all(|dir| {
            host.fs
                .metadata(&self.root.join(dir))
                .is_ok_and(|m| m.is_dir)
        }) {
            return Ok(());
        }
        for dir in PY_HOME_DIRS {
            let path = self.root.join(dir);
            host.fs
                .create_dir_all(&path)
                .map_err(|e| Error::from_io("home.create_dir", e))?;
        }
        Ok(())
    }

    /// Lazily create Go directories for a pre-existing v2 home without
    /// migrating `version` or overwriting `config.toml`.
    pub fn ensure_go_dirs(&self, host: &Host<'_>) -> Result<()> {
        if GO_HOME_DIRS.iter().all(|dir| {
            host.fs
                .metadata(&self.root.join(dir))
                .is_ok_and(|m| m.is_dir)
        }) {
            return Ok(());
        }
        for dir in GO_HOME_DIRS {
            let path = self.root.join(dir);
            host.fs
                .create_dir_all(&path)
                .map_err(|e| Error::from_io("home.create_dir", e))?;
        }
        Ok(())
    }

    /// Lazily create bridge workspace directories for a pre-existing v2 home
    /// without migrating `version` or overwriting `config.toml`.
    pub fn ensure_bridge_dirs(&self, host: &Host<'_>) -> Result<()> {
        if BRIDGE_HOME_DIRS.iter().all(|dir| {
            host.fs
                .metadata(&self.root.join(dir))
                .is_ok_and(|m| m.is_dir)
        }) {
            return Ok(());
        }
        for dir in BRIDGE_HOME_DIRS {
            let path = self.root.join(dir);
            host.fs
                .create_dir_all(&path)
                .map_err(|e| Error::from_io("home.create_dir", e))?;
        }
        Ok(())
    }

    /// Read the layout version. A missing file is version 0.
    pub fn version(&self, host: &Host<'_>) -> Result<u32> {
        let path = self.root.join("version");
        match host.fs.read(&path) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                text.trim().parse::<u32>().map_err(|_| {
                    Error::invariant("home.version_corrupt", "version file is not an integer")
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(Error::from_io("home.version_read", e)),
        }
    }

    fn write_version(&self, host: &Host<'_>) -> Result<()> {
        if host.fs.metadata(&self.root.join("version")).is_ok() {
            return Ok(());
        }
        self.put_version(host)
    }

    fn put_version(&self, host: &Host<'_>) -> Result<()> {
        let path = self.root.join("version");
        atomic_write(
            host.fs,
            &self.cas_tmp(),
            &path,
            format!("{HOME_VERSION}\n").as_bytes(),
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("home.version_write", e))
    }

    /// Forward-only migration under the rank-10 lock. A version above this
    /// binary refuses instead of downgrading. `lock_deadline_ns` is the
    /// monotonic deadline for the lock; `None` uses the spec's 120 s default.
    pub fn migrate(
        &self,
        host: &Host<'_>,
        lock_deadline_ns: Option<u64>,
        upgrade: Option<&dyn Upgrade>,
    ) -> Result<Migration> {
        self.migrate_step(host, "1")?;
        let lock_path = self.root.join(".migrate.lock");
        let _lock = lock_with(
            host.fs,
            &lock_path,
            LockMode::Exclusive,
            lock_deadline_ns,
            host.clock,
        )?;
        self.migrate_step(host, "2")?;
        let from = self.version(host)?;
        self.migrate_step(host, "3")?;
        if from > HOME_VERSION {
            return Err(Error::home(
                "home.version_ahead",
                format!("home layout is version {from}; this binary understands {HOME_VERSION}"),
            ));
        }
        // Ordered migration table: version 1 to 2 moves the logs behind the
        // journal.
        if from == 1 {
            let Some(upgrade) = upgrade else {
                return Err(Error::home(
                    "home.migrate_required",
                    "home layout is version 1; run any xqua command of this release to migrate it",
                ));
            };
            // M0: a daemon of the old release still appends to the legacy
            // logs. Its liveness lock is unranked and only ever tried, and
            // the shared hold keeps one from starting until the version is
            // written.
            let mut liveness = host
                .fs
                .open_lock(&self.root.join("run/xquad.lock"))
                .map_err(|e| Error::from_io("home.migrate_lock", e))?;
            // Guard M0: without this check a migration runs under a live
            // daemon of the old release.
            if !liveness
                .try_acquire(LockMode::Shared)
                .map_err(|e| Error::from_io("home.migrate_lock", e))?
            {
                return Err(Error::operational(
                    "home.migrate_daemon_running",
                    "a daemon is running on this version-1 home; run `xqua daemon stop` and retry",
                ));
            }
            upgrade.v1_to_v2(self, host)?;
            self.migrate_step(host, "m5")?;
            // M5: the version is written only after the base is durable.
            self.put_version(host)?;
        }
        self.migrate_step(host, "4")?;
        Ok(Migration {
            from,
            to: from.max(HOME_VERSION),
        })
    }

    fn migrate_step(&self, host: &Host<'_>, step: &str) -> Result<()> {
        host.fp
            .check(&format!("home.migrate.{step}"))
            .map_err(Error::from_fault)
    }

    fn write_default_config(&self, host: &Host<'_>) -> Result<()> {
        let path = self.root.join("config.toml");
        if host.fs.metadata(&path).is_ok() {
            return Ok(());
        }
        let rendered = Config::default().render();
        atomic_write(
            host.fs,
            &self.cas_tmp(),
            &path,
            rendered.as_bytes(),
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("home.config_write", e))
    }

    /// Parse the home config, warning on unknown keys. An unset
    /// `[gc] budget_bytes` is sized from the disk that holds the home, and unset
    /// `[jobs]` memory from the memory of the machine.
    pub fn config(&self, host: &Host<'_>) -> Result<Config> {
        let path = self.root.join("config.toml");
        let mut config = match host.fs.read(&path) {
            Ok(bytes) => {
                let (config, warnings) = Config::parse(&bytes)?;
                for warning in warnings {
                    eprintln!("warning: {warning}");
                }
                config
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => return Err(Error::from_io("home.config_read", e)),
        };
        if config.gc_budget_source != GcBudgetSource::User {
            let disk = xqua_os::total_bytes(&self.root).ok();
            config.gc_budget_bytes = default_gc_budget(disk);
        }
        // Not looked up where the CPU count decides alone.
        if config.job_memory_source != JobMemorySource::User && config.jobs_cpu > 4 {
            config.mem_bytes = machine_job_memory();
        }
        Ok(config)
    }
}

fn normalize_absolute(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    out
}

fn canonicalize_lenient(fs: &dyn Fs, path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    while fs.metadata(&existing).is_err() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    // Resolve every symlink in the deepest existing ancestor, then re-append
    // the components that do not exist yet verbatim.
    let mut out = fs.canonicalize(&existing).unwrap_or(existing);
    for name in tail.iter().rev() {
        out.push(name);
    }
    out
}

#[cfg(test)]
mod tests {
    use xqua_os::{FileMode, Fs, Host};
    use xqua_os_sim::{SimClock, SimFaults, SimFs};

    use super::{
        BRIDGE_HOME_DIRS, GO_HOME_DIRS, GoConfig, GoRegistryConfig, HOME_DIRS, HOME_VERSION, Home,
        JS_HOME_DIRS, JsConfig, MapEnv, NpmRegistryConfig, PY_HOME_DIRS, ProveConfig,
        PypiRegistryConfig, PythonConfig,
    };

    #[test]
    fn test_home_prove_dirs_and_v2_adoption() {
        assert_eq!(HOME_VERSION, 2);
        for dir in ["prove/corpus", "prove/formal", "prove/model", "prove/locks"] {
            assert!(HOME_DIRS.contains(&dir), "{dir} missing from HOME_DIRS");
        }

        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_root = if cfg!(windows) {
            r"C:\xqua-home-prove"
        } else {
            "/xqua-home-prove"
        };
        let env = MapEnv::new().with_var("XQUA_HOME", home_root);
        let home = Home::resolve(&env, &host).expect("resolve");

        // Pre-existing v2 home without prove/ dirs or [prove] in config.toml adopts cleanly.
        fs.create_dir_all(home.root()).expect("mkdir");
        fs.write_new(&home.path("version"), b"2\n", FileMode::Private)
            .expect("version");
        fs.write_new(
            &home.path("config.toml"),
            b"[jobs]\ncpu = 2\n",
            FileMode::Private,
        )
        .expect("config");
        home.ensure(&host).expect("v2 fast path");
        assert!(!fs.exists(&home.path("prove")));
        let cfg = home.config(&host).expect("load v2 config");
        assert_eq!(cfg.prove, ProveConfig::default());

        // Fresh home ensures all prove/ directories and default [prove] config.
        let fresh_root = if cfg!(windows) {
            r"C:\xqua-home-fresh"
        } else {
            "/xqua-home-fresh"
        };
        let env2 = MapEnv::new().with_var("XQUA_HOME", fresh_root);
        let fresh = Home::resolve(&env2, &host).expect("resolve fresh");
        fresh.ensure(&host).expect("ensure fresh");
        for dir in ["prove/corpus", "prove/formal", "prove/model", "prove/locks"] {
            assert!(
                fs.metadata(&fresh.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist"
            );
        }
        let fresh_cfg = fresh.config(&host).expect("fresh config");
        assert_eq!(fresh_cfg.prove, ProveConfig::default());
        assert_eq!(fresh.version(&host).expect("version"), 2);
    }

    #[test]
    fn test_home_js_dirs_and_v2_adoption() {
        assert_eq!(HOME_VERSION, 2);
        for dir in JS_HOME_DIRS {
            assert!(HOME_DIRS.contains(dir), "{dir} missing from HOME_DIRS");
        }

        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_root = if cfg!(windows) {
            r"C:\xqua-home-js-v2"
        } else {
            "/xqua-home-js-v2"
        };
        let env = MapEnv::new().with_var("XQUA_HOME", home_root);
        let home = Home::resolve(&env, &host).expect("resolve");

        // Pre-existing v2 home adopts cleanly without creating JS dirs on ensure().
        fs.create_dir_all(home.root()).expect("mkdir");
        fs.write_new(&home.path("version"), b"2\n", FileMode::Private)
            .expect("version");
        fs.write_new(
            &home.path("config.toml"),
            b"[jobs]\ncpu = 2\n",
            FileMode::Private,
        )
        .expect("config");
        home.ensure(&host).expect("v2 fast path");
        assert!(!fs.exists(&home.path("toolchains/js")));
        assert!(!fs.exists(&home.path("build/js")));
        assert!(!fs.exists(&home.path("registry/npm")));
        let cfg = home.config(&host).expect("load v2 config");
        assert_eq!(cfg.registry_npm, NpmRegistryConfig::default());
        assert_eq!(cfg.js, JsConfig::default());

        // Lazy JS initialization creates JS directories without mutating version or config.toml.
        home.ensure_js_dirs(&host).expect("ensure_js_dirs");
        for dir in JS_HOME_DIRS {
            assert!(
                fs.metadata(&home.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist after ensure_js_dirs"
            );
        }
        assert_eq!(home.version(&host).expect("version"), 2);
        // Second call hits fast path cleanly.
        home.ensure_js_dirs(&host)
            .expect("ensure_js_dirs idempotent");

        // Fresh home ensures all JS_HOME_DIRS and default [registry.npm]/[js] config.
        let fresh_root = if cfg!(windows) {
            r"C:\xqua-home-js-fresh"
        } else {
            "/xqua-home-js-fresh"
        };
        let env2 = MapEnv::new().with_var("XQUA_HOME", fresh_root);
        let fresh = Home::resolve(&env2, &host).expect("resolve fresh");
        fresh.ensure(&host).expect("ensure fresh");
        for dir in JS_HOME_DIRS {
            assert!(
                fs.metadata(&fresh.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist in fresh home"
            );
        }
        let fresh_cfg = fresh.config(&host).expect("fresh config");
        assert_eq!(fresh_cfg.registry_npm, NpmRegistryConfig::default());
        assert_eq!(fresh_cfg.js, JsConfig::default());
        assert_eq!(fresh.version(&host).expect("version"), 2);
    }

    #[test]
    fn test_home_py_dirs_and_v2_adoption() {
        assert_eq!(HOME_VERSION, 2);
        for dir in PY_HOME_DIRS {
            assert!(HOME_DIRS.contains(dir), "{dir} missing from HOME_DIRS");
        }

        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_root = if cfg!(windows) {
            r"C:\xqua-home-py-v2"
        } else {
            "/xqua-home-py-v2"
        };
        let env = MapEnv::new().with_var("XQUA_HOME", home_root);
        let home = Home::resolve(&env, &host).expect("resolve");

        fs.create_dir_all(home.root()).expect("mkdir");
        fs.write_new(&home.path("version"), b"2\n", FileMode::Private)
            .expect("version");
        fs.write_new(
            &home.path("config.toml"),
            b"[jobs]\ncpu = 2\n",
            FileMode::Private,
        )
        .expect("config");
        home.ensure(&host).expect("v2 fast path");
        assert!(!fs.exists(&home.path("toolchains/python")));
        assert!(!fs.exists(&home.path("build/py")));
        assert!(!fs.exists(&home.path("registry/pypi")));
        let cfg = home.config(&host).expect("load v2 config");
        assert_eq!(cfg.registry_pypi, PypiRegistryConfig::default());
        assert_eq!(cfg.python, PythonConfig::default());

        home.ensure_py_dirs(&host).expect("ensure_py_dirs");
        for dir in PY_HOME_DIRS {
            assert!(
                fs.metadata(&home.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist after ensure_py_dirs"
            );
        }
        assert_eq!(home.py_store(), home.path("build/py/store"));
        assert_eq!(home.py_envs(), home.path("build/py/envs"));
        assert_eq!(home.python_toolchains(), home.path("toolchains/python"));
        assert_eq!(home.registry_pypi(), home.path("registry/pypi"));
        assert_eq!(home.version(&host).expect("version"), 2);
        home.ensure_py_dirs(&host)
            .expect("ensure_py_dirs idempotent");
    }

    #[test]
    fn test_home_go_dirs_and_v2_adoption() {
        assert_eq!(HOME_VERSION, 2);
        for dir in GO_HOME_DIRS {
            assert!(HOME_DIRS.contains(dir), "{dir} missing from HOME_DIRS");
        }

        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_root = if cfg!(windows) {
            r"C:\xqua-home-go-v2"
        } else {
            "/xqua-home-go-v2"
        };
        let env = MapEnv::new().with_var("XQUA_HOME", home_root);
        let home = Home::resolve(&env, &host).expect("resolve");

        fs.create_dir_all(home.root()).expect("mkdir");
        fs.write_new(&home.path("version"), b"2\n", FileMode::Private)
            .expect("version");
        fs.write_new(
            &home.path("config.toml"),
            b"[jobs]\ncpu = 2\n",
            FileMode::Private,
        )
        .expect("config");
        home.ensure(&host).expect("v2 fast path");
        assert!(!fs.exists(&home.path("toolchains/go")));
        assert!(!fs.exists(&home.path("build/go")));
        assert!(!fs.exists(&home.path("registry/go")));
        let cfg = home.config(&host).expect("load v2 config");
        assert_eq!(cfg.registry_go, GoRegistryConfig::default());
        assert_eq!(cfg.go, GoConfig::default());

        home.ensure_go_dirs(&host).expect("ensure_go_dirs");
        for dir in GO_HOME_DIRS {
            assert!(
                fs.metadata(&home.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist after ensure_go_dirs"
            );
        }
        assert_eq!(home.go_store(), home.path("build/go/store"));
        assert_eq!(home.go_modcache(), home.path("build/go/modcache"));
        assert_eq!(home.go_toolchains(), home.path("toolchains/go"));
        assert_eq!(home.registry_go(), home.path("registry/go"));
        assert_eq!(home.version(&host).expect("version"), 2);
        home.ensure_go_dirs(&host)
            .expect("ensure_go_dirs idempotent");
    }

    #[test]
    fn test_home_bridge_dirs_stay_v2() {
        assert_eq!(HOME_VERSION, 2);
        for dir in BRIDGE_HOME_DIRS {
            assert!(HOME_DIRS.contains(dir), "{dir} missing from HOME_DIRS");
        }

        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_root = if cfg!(windows) {
            r"C:\xqua-home-bridge-v2"
        } else {
            "/xqua-home-bridge-v2"
        };
        let env = MapEnv::new().with_var("XQUA_HOME", home_root);
        let home = Home::resolve(&env, &host).expect("resolve");
        fs.create_dir_all(home.root()).expect("mkdir");
        fs.write_new(&home.path("version"), b"2\n", FileMode::Private)
            .expect("version");
        fs.write_new(
            &home.path("config.toml"),
            b"[jobs]\ncpu = 2\n",
            FileMode::Private,
        )
        .expect("config");
        home.ensure(&host).expect("v2 fast path");
        assert!(!fs.exists(&home.path("bridge-workspaces")));
        home.ensure_bridge_dirs(&host).expect("ensure_bridge_dirs");
        for dir in BRIDGE_HOME_DIRS {
            assert!(
                fs.metadata(&home.path(dir)).is_ok_and(|m| m.is_dir),
                "{dir} must exist after ensure_bridge_dirs"
            );
        }
        assert_eq!(home.version(&host).expect("version"), 2);
        home.ensure_bridge_dirs(&host)
            .expect("ensure_bridge_dirs idempotent");
    }
}
