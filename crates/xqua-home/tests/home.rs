//! Home resolution, layout, migration, write confinement, and permissions.

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use xqua_home::{
    Config, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, Env, GcBudgetSource, HOME_DIRS, HOME_VERSION, Home,
    JobMemorySource, MapEnv, Upgrade,
};
use xqua_os::{
    DirEntry, FileMode, Fs, FsKind, Host, LockHandle, LockMode, Meta, NoFailpoints, RealClock,
    RealFs, try_lock_with,
};
use xqua_os_sim::{SimClock, SimFaults, SimFs};

fn scratch(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let dir = base.join("xqua-home-tests").join(format!(
        "{}-{}-{}",
        tag,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    xqua_os::simplify_windows_verbatim(std::fs::canonicalize(&dir).expect("canonical scratch"))
}

fn abs(rel: &str) -> String {
    let rel = rel.trim_start_matches(['/', '\\']);
    #[cfg(windows)]
    {
        format!("C:\\{}", rel.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        format!("/{rel}")
    }
}

fn sim_host<'a>(fs: &'a SimFs, clock: &'a SimClock, faults: &'a SimFaults) -> Host<'a> {
    Host {
        fs,
        clock,
        fp: faults,
    }
}

#[test]
fn test_home_resolve_fresh() {
    let dir = scratch("resolve-fresh");
    let fresh = dir.join("nested/deep/.xqua");
    assert!(!fresh.exists(), "the fixture must be fresh");
    let env = MapEnv::new().with_var("XQUA_HOME", fresh.to_string_lossy().into_owned());
    let fs = RealFs;
    let clock = RealClock;
    let fp = NoFailpoints;
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let home = Home::resolve(&env, &host).expect("fresh home resolves");
    assert_eq!(home.root(), fresh.as_path());
}

#[test]
fn test_home_refuses_network() {
    let fs = SimFs::with_fs_kind(FsKind::Network);
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("home/x/.xqua"));
    let error = Home::resolve(&env, &host).expect_err("network home refused");
    assert_eq!(error.code, "home.network_fs");
    assert_eq!(error.exit, 3);
}

#[test]
fn test_home_resolve_refusals() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);

    let empty = MapEnv::new().with_var("XQUA_HOME", "   ");
    assert_eq!(
        Home::resolve(&empty, &host).expect_err("empty").code,
        "home.empty"
    );

    let relative = MapEnv::new().with_var("XQUA_HOME", "relative/home");
    assert_eq!(
        Home::resolve(&relative, &host).expect_err("relative").code,
        "home.relative"
    );

    let temp_dir = abs("tmp");
    let temp = MapEnv::new()
        .with_var("XQUA_HOME", abs("tmp/xqua-home"))
        .with_temp_dir(&temp_dir);
    assert_eq!(
        Home::resolve(&temp, &host).expect_err("temp").code,
        "home.in_tmp"
    );

    let unresolved = MapEnv::new();
    assert_eq!(
        Home::resolve(&unresolved, &host)
            .expect_err("unresolved")
            .code,
        "home.unresolved"
    );
}

#[test]
fn test_home_resolve_uses_home_fallback() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("HOME", abs("home/alice"));
    let home = Home::resolve(&env, &host).expect("fallback to HOME/.xqua");
    assert_eq!(
        home.root(),
        PathBuf::from(abs("home/alice/.xqua")).as_path()
    );
}

struct Tracer<'a> {
    inner: &'a dyn Fs,
    writes: Mutex<Vec<PathBuf>>,
}

impl<'a> Tracer<'a> {
    fn new(inner: &'a dyn Fs) -> Self {
        Self {
            inner,
            writes: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, path: &Path) {
        self.writes.lock().expect("writes").push(path.to_path_buf());
    }
}

impl Fs for Tracer<'_> {
    fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
        self.inner.read(p)
    }
    fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
        self.inner.open_read(p)
    }
    fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir(p)
    }
    fn metadata(&self, p: &Path) -> io::Result<Meta> {
        self.inner.metadata(p)
    }
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_new(&self, p: &Path, bytes: &[u8], mode: FileMode) -> io::Result<()> {
        self.record(p);
        self.inner.write_new(p, bytes, mode)
    }
    fn create_writer(&self, p: &Path, mode: FileMode) -> io::Result<Box<dyn Write>> {
        self.record(p);
        self.inner.create_writer(p, mode)
    }
    fn append(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        self.record(p);
        self.inner.append(p, bytes)
    }
    fn sync_file(&self, p: &Path) -> io::Result<()> {
        self.inner.sync_file(p)
    }
    fn sync_dir(&self, p: &Path) -> io::Result<()> {
        self.inner.sync_dir(p)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.record(to);
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.inner.remove_file(p)
    }
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.record(to);
        self.inner.hard_link(from, to)
    }
    fn set_readonly(&self, p: &Path, on: bool) -> io::Result<()> {
        self.inner.set_readonly(p, on)
    }
    fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
        self.inner.fs_kind(p)
    }
    fn open_lock(&self, p: &Path) -> io::Result<Box<dyn LockHandle>> {
        self.inner.open_lock(p)
    }
}

#[test]
fn test_home_no_writes_outside() {
    let fs = SimFs::new();
    let tracer = Tracer::new(&fs);
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = Host {
        fs: &tracer,
        clock: &clock,
        fp: &faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");

    let writes = tracer.writes.lock().expect("writes");
    assert!(!writes.is_empty(), "ensure must write something");
    for path in writes.iter() {
        assert!(
            path.starts_with(home.root()),
            "write outside the home: {}",
            path.display()
        );
    }
}

#[test]
fn test_home_temp_location() {
    let fs = SimFs::new();
    let tracer = Tracer::new(&fs);
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = Host {
        fs: &tracer,
        clock: &clock,
        fp: &faults,
    };
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    assert!(home.cas_tmp().ends_with("cas/tmp"));
    assert!(home.run_dir().ends_with("run"));
    let writes = tracer.writes.lock().expect("writes");
    for path in writes.iter() {
        let text = path.to_string_lossy();
        if text.contains(".part") {
            assert!(
                path.starts_with(home.cas_tmp()),
                "staging outside cas/tmp: {}",
                path.display()
            );
        }
    }
}

#[test]
fn test_home_version_ahead() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    assert_eq!(HOME_VERSION, 2);
    fs.write_new(
        &PathBuf::from(abs("xqua/version")),
        format!("{}\n", HOME_VERSION + 1).as_bytes(),
        FileMode::Private,
    )
    .expect("seed version");
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    let error = home.ensure(&host).expect_err("version ahead refuses");
    assert_eq!(error.code, "home.version_ahead");
    assert_eq!(error.exit, 3);
}

#[test]
fn test_home_migration_idempotent() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("first ensure");
    assert_eq!(home.version(&host).expect("version"), HOME_VERSION);
    home.ensure(&host).expect("second ensure");
    home.ensure(&host).expect("third ensure");
    assert_eq!(home.version(&host).expect("version"), HOME_VERSION);
    let config_bytes = fs.read(&home.path("config.toml")).expect("config");
    let (parsed, _) = Config::parse(&config_bytes).expect("parse config");
    assert_eq!(parsed, Config::default());
}

#[test]
fn test_home_config_never_overwritten() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    fs.write_new(
        &PathBuf::from(abs("xqua/config.toml")),
        b"[gc]\nbudget_bytes = 12345\ngrace_secs = 7\n",
        FileMode::Private,
    )
    .expect("seed config");
    home.ensure(&host).expect("ensure");
    let config = home.config(&host).expect("read config");
    assert_eq!(config.gc_budget_bytes, 12345);
    assert_eq!(config.gc_grace_secs, 7);
}

/// A home written by an older release without the key, a fresh home, and a
/// home on an unreadable disk all get the sized default; a written value wins.
#[test]
fn test_home_config_sizes_unset_gc_budget_from_disk() {
    let dir = scratch("gc-budget-default");
    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf-8"));
    let home = Home::resolve(&env, &host).expect("resolve");
    let want = xqua_home::default_gc_budget(xqua_os::total_bytes(&dir).ok());
    let budget = |text: &str| {
        std::fs::write(home.path("config.toml"), text).expect("write config");
        home.config(&host).expect("config").gc_budget_bytes
    };
    assert_eq!(budget("[gc]\ngrace_secs = 7\n"), want);
    assert_eq!(budget("[jobs]\ncpu = 2\n"), want);
    assert_eq!(budget("[gc]\nbudget_bytes = 10737418240\n"), want);
    assert_eq!(budget("[gc]\nbudget_bytes = 10000000000\n"), 10_000_000_000);
    std::fs::remove_file(home.path("config.toml")).expect("remove config");
    home.ensure(&host).expect("ensure");
    let fresh = home.config(&host).expect("fresh config");
    assert_eq!(fresh.gc_budget_bytes, want);
    assert_eq!(fresh.gc_budget_source, GcBudgetSource::Default);

    let (fs, clock, faults) = (SimFs::new(), SimClock::new(), SimFaults::new());
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua-absent-disk"));
    let home = Home::resolve(&env, &host).expect("resolve");
    assert_eq!(
        home.config(&host).expect("config").gc_budget_bytes,
        xqua_home::default_gc_budget(None)
    );
}

/// The file 0.10.1 wrote gets the new default and is not rewritten.
#[test]
fn test_home_config_0_10_1_generated_file_gets_new_gc_budget() {
    let dir = scratch("gc-budget-0-10-1");
    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf-8"));
    let home = Home::resolve(&env, &host).expect("resolve");
    let text = "[jobs]\ncpu = 16\nmem_bytes = 8589934592\nmem_per_job = 2147483648\n\
                output_bytes = 67108864\n\n[gc]\nbudget_bytes = 10737418240\n\
                grace_secs = 3600\n\n[daemon]\nenabled = true\nidle_timeout_secs = 1800\n";
    std::fs::write(home.path("config.toml"), text).expect("write config");
    home.ensure(&host).expect("ensure");
    let config = home.config(&host).expect("config");
    let disk = xqua_os::total_bytes(&dir).ok();
    assert_eq!(config.gc_budget_bytes, xqua_home::default_gc_budget(disk));
    assert_eq!(config.gc_budget_source, GcBudgetSource::GeneratedDefault);
    assert_eq!((config.jobs_cpu, config.gc_grace_secs), (16, 3600));
    assert_eq!(config.job_memory_source, JobMemorySource::GeneratedDefault);
    let memory = xqua_os::usable_memory();
    assert_eq!(config.mem_bytes, xqua_home::default_job_memory(memory));
    let after = std::fs::read_to_string(home.path("config.toml")).expect("read config");
    assert_eq!(after, text);
}

/// A home without the keys follows the memory of the machine, and any value of
/// the user stays as written.
#[test]
fn test_home_config_sizes_unset_job_memory_from_machine() {
    let dir = scratch("job-memory-default");
    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", dir.to_str().expect("utf-8"));
    let home = Home::resolve(&env, &host).expect("resolve");
    let want = xqua_home::default_job_memory(xqua_os::usable_memory());
    let memory = |jobs: &str| {
        let text = format!("[jobs]\ncpu = 64\n{jobs}");
        std::fs::write(home.path("config.toml"), text).expect("write config");
        home.config(&host).expect("config").mem_bytes
    };
    assert_eq!(memory(""), want);
    assert_eq!(memory("mem_bytes = 8589934592\n"), 8 << 30);
    assert_eq!(memory("mem_bytes = 1073741824\n"), 1 << 30);
    assert_eq!(memory("mem_per_job = 1073741824\n"), 8 << 30);
}

#[test]
fn test_home_config_bad_type_refuses() {
    let bytes = b"[jobs]\ncpu = \"lots\"\n";
    let error = Config::parse(bytes).expect_err("wrong type");
    assert_eq!(error.code, "config.type");
    assert_eq!(error.exit, 2);
}

#[test]
fn test_home_config_unknown_key_warns() {
    let bytes = b"[jobs]\ncpu = 3\nsurprise = true\n[other]\nx = 1\n";
    let (config, warnings) = Config::parse(bytes).expect("parse");
    assert_eq!(config.jobs_cpu, 3);
    assert!(
        warnings.iter().any(|w| w.contains("surprise")),
        "unknown nested key must warn: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.contains("other")),
        "unknown table must warn: {warnings:?}"
    );
}

#[cfg(unix)]
#[test]
fn test_home_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("permissions");
    let root = dir.join(".xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let fs = RealFs;
    let clock = RealClock;
    let fp = NoFailpoints;
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    let dir_mode = std::fs::metadata(home.path("cas"))
        .expect("cas")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "home directories must be 0700");
    let file_mode = std::fs::metadata(home.path("config.toml"))
        .expect("config")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600, "home files must be 0600");
}

#[test]
fn test_home_env_trait_is_object_safe() {
    let env: Box<dyn Env> = Box::new(MapEnv::new().with_var("X", "y"));
    assert_eq!(env.var("X").as_deref(), Some("y"));
}

#[cfg(unix)]
#[test]
fn test_home_resolve_symlinked_parent() {
    let dir = scratch("resolve-symlink");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).expect("real parent");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let fresh = link.join("nested/.xqua");
    let env = MapEnv::new().with_var("XQUA_HOME", fresh.to_string_lossy().into_owned());
    let fs = RealFs;
    let clock = RealClock;
    let fp = NoFailpoints;
    let host = Host {
        fs: &fs,
        clock: &clock,
        fp: &fp,
    };
    let home = Home::resolve(&env, &host).expect("fresh home under a symlink resolves");
    let canonical = std::fs::canonicalize(&real).expect("canonical real");
    assert_eq!(
        home.root(),
        canonical.join("nested").join(".xqua"),
        "the nearest existing ancestor's symlink must be resolved"
    );
}

#[test]
fn test_home_migration_crash_each_step() {
    for step in ["1", "2", "3", "4"] {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let faults = SimFaults::new();
        let host = sim_host(&fs, &clock, &faults);
        let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
        let home = Home::resolve(&env, &host).expect("resolve");
        home.ensure(&host).expect("initial ensure");
        let point = format!("home.migrate.{step}");
        faults.crash_on(&point, faults.count(&point) + 1);
        let error = home
            .migrate(&host, None, None)
            .expect_err("a crash at the step must abort migration");
        assert_eq!(error.code, "os.failpoint_crash");
        // A crash must release the rank-10 lock, just as a dead process does.
        let free = try_lock_with(&fs, &home.path(".migrate.lock"), LockMode::Exclusive)
            .expect("try migrate lock");
        assert!(
            free.is_some(),
            "step {step} leaked the migration lock after a crash"
        );
        drop(free);
        // The home stays usable and idempotent after every crash point.
        home.ensure(&host).expect("ensure after the crash");
        assert_eq!(home.version(&host).expect("version"), HOME_VERSION);
    }
}

#[test]
fn test_home_config_engine_budgets() {
    let defaults = Config::default();
    assert_eq!(
        defaults.build_engine_dir_budget_bytes,
        50 * 1024 * 1024 * 1024
    );
    assert_eq!(
        defaults.build_joint_dir_budget_bytes,
        120 * 1024 * 1024 * 1024
    );
    let (config, warnings) = Config::parse(
        b"[build]\nengine_dir_budget_bytes = 11\njoint_dir_budget_bytes = 22\ndir_budget_bytes = 33\n",
    )
    .expect("parse");
    assert!(warnings.is_empty(), "known keys: {warnings:?}");
    assert_eq!(config.build_engine_dir_budget_bytes, 11);
    assert_eq!(config.build_joint_dir_budget_bytes, 22);
    assert_eq!(config.build_dir_budget_bytes, 33);
    // The rendered default round-trips both keys.
    let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(rendered, defaults);
}

#[test]
fn test_home_ensure_engine_dirs() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    home.ensure(&host).expect("ensure");
    for dir in [
        "build/engine/dirs",
        "build/engine/locks",
        "build/engine/owners",
        "build/engine/cfg",
        "keys",
        "journal",
        "journal/index",
    ] {
        assert!(HOME_DIRS.contains(&dir), "{dir} in HOME_DIRS");
        assert!(
            fs.metadata(&home.path(dir)).expect(dir).is_dir,
            "{dir} exists"
        );
    }

    // Option A fast-path: pre-existing v2 home without `keys/` opens without error.
    fs.remove_dir_all(&home.path("keys")).expect("rm keys");
    home.ensure(&host).expect("fast-path skips missing keys/");
    assert!(!fs.exists(&home.path("keys")));
}

struct NoopUpgrade;

impl Upgrade for NoopUpgrade {
    fn v1_to_v2(&self, _home: &Home, _host: &Host<'_>) -> xqua_os::Result<()> {
        Ok(())
    }
}

#[test]
fn test_home_migrate_requires_upgrader() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    fs.write_new(
        &PathBuf::from(abs("xqua/version")),
        b"1\n",
        FileMode::Private,
    )
    .expect("seed v1");
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    let error = home.ensure(&host).expect_err("v1 requires upgrader");
    assert_eq!(error.code, "home.migrate_required");
    assert_eq!(error.exit, 3);
    assert_eq!(home.version(&host).expect("still v1"), 1);
}

#[test]
fn test_home_migrate_daemon_running() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");
    fs.write_new(&home.path("version"), b"1\n", FileMode::Private)
        .expect("seed v1");

    // Held exclusive: migration refuses so a live old daemon cannot race it.
    let mut exclusive = fs.open_lock(&home.path("run/xquad.lock")).expect("open");
    assert!(
        exclusive
            .try_acquire(LockMode::Exclusive)
            .expect("exclusive")
    );
    let error = home
        .ensure_with(&host, None, Some(&NoopUpgrade))
        .expect_err("running daemon blocks migration");
    assert_eq!(error.code, "home.migrate_daemon_running");
    assert_eq!(error.exit, 2);
    assert_eq!(home.version(&host).expect("still v1"), 1);
    drop(exclusive);

    // Held shared (another probe or shared holder): M0 takes shared, so it proceeds.
    let mut shared = fs.open_lock(&home.path("run/xquad.lock")).expect("open");
    assert!(shared.try_acquire(LockMode::Shared).expect("shared"));
    home.ensure_with(&host, None, Some(&NoopUpgrade))
        .expect("shared holder does not block migration");
    assert_eq!(home.version(&host).expect("upgraded to v2"), HOME_VERSION);
}

#[test]
fn test_home_daemon_config_defaults_and_adoption() {
    let fs = SimFs::new();
    let clock = SimClock::new();
    let faults = SimFaults::new();
    let host = sim_host(&fs, &clock, &faults);
    let env = MapEnv::new().with_var("XQUA_HOME", abs("xqua"));
    let home = Home::resolve(&env, &host).expect("resolve");

    // Missing config.toml falls back to defaults without writing.
    let cfg = home.config(&host).expect("missing config uses defaults");
    assert!(cfg.daemon_enabled);
    assert_eq!(
        cfg.daemon_idle_timeout_secs,
        DEFAULT_DAEMON_IDLE_TIMEOUT_SECS
    );
    assert!(!fs.exists(&home.path("config.toml")));

    // Existing legacy config without `idle_timeout_secs` adopts 900.
    fs.create_dir_all(home.root()).expect("create root");
    fs.write_new(
        &home.path("config.toml"),
        b"[daemon]\nenabled = false\n",
        FileMode::Private,
    )
    .expect("seed legacy config");
    let legacy = home.config(&host).expect("legacy config");
    assert!(!legacy.daemon_enabled);
    assert_eq!(legacy.daemon_idle_timeout_secs, 900);

    // Fresh ensure writes default config with enabled = true and idle_timeout_secs = 900.
    let fs2 = SimFs::new();
    let host2 = sim_host(&fs2, &clock, &faults);
    home.ensure(&host2).expect("ensure");
    let ensured = home.config(&host2).expect("ensured config");
    assert!(ensured.daemon_enabled);
    assert_eq!(ensured.daemon_idle_timeout_secs, 900);
}
