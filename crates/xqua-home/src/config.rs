//! `config.toml` under the home: typed keys, unknown keys warn, wrong types
//! refuse.

use std::str::FromStr;

use toml_edit::{DocumentMut, Table};
use xqua_os::{Error, ReadPatchMode, Result, SandboxMode};

const GIB: u64 = 1024 * 1024 * 1024;

/// Default daemon idle exit timeout in seconds (`0` disables idle exit).
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 900;

/// Home configuration, one struct for `config.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Total job slots.
    pub jobs_cpu: u32,
    /// Total memory budget in bytes.
    pub mem_bytes: u64,
    /// Memory reserved per running job in bytes.
    pub mem_per_job: u64,
    /// Per-stream captured output ceiling in bytes.
    pub output_bytes: u64,
    /// GC disk budget in bytes.
    pub gc_budget_bytes: u64,
    /// Minimum age before an unreachable key may be swept.
    pub gc_grace_secs: u64,
    /// Whether the optional daemon may auto-start.
    pub daemon_enabled: bool,
    /// Seconds of daemon inactivity before idle exit (`0` disables idle exit).
    pub daemon_idle_timeout_secs: u64,
    /// Registry offline mode.
    pub registry_offline: bool,
    /// Index cache TTL in seconds.
    pub registry_index_ttl_secs: u64,
    /// `config.json` cache TTL in seconds.
    pub registry_config_ttl_secs: u64,
    /// Registry connect timeout.
    pub registry_connect_timeout_secs: u64,
    /// Registry read timeout.
    pub registry_read_timeout_secs: u64,
    /// Total registry request watchdog.
    pub registry_request_timeout_secs: u64,
    /// Total request attempts.
    pub registry_retries: u32,
    /// Maximum crate size.
    pub registry_max_crate_bytes: u64,
    /// Maximum index or config body size.
    pub registry_max_index_bytes: u64,
    /// Summed bridge build dir budget (bridge dirs only).
    pub build_dir_budget_bytes: u64,
    /// Summed native engine dir budget.
    pub build_engine_dir_budget_bytes: u64,
    /// Ceiling on engine dirs plus bridge build dirs together.
    pub build_joint_dir_budget_bytes: u64,
    /// Summed bridge vendor dir budget.
    pub build_vendor_budget_bytes: u64,
    /// Per-worktree target dir size that triggers a warning event.
    pub build_target_budget_bytes: u64,
    /// Free space under which the bridge evicts, then refuses.
    pub build_low_disk_bytes: u64,
    /// Budget of the shared build store (`build/shared`).
    pub build_shared_budget_bytes: u64,
    /// Seconds a shared unit waits on a busy claim before a compile bypasses
    /// it and a script run falls back to its checkout.
    pub build_shared_claim_wait_secs: u64,
    /// Seconds a forced shared GC waits for the turnstile and the store lock.
    pub build_shared_gc_wait_secs: u64,
    /// Busy skips after which shared GC enters forced mode.
    pub build_shared_gc_busy_skips: u64,
    /// Seconds after which a run does a full shared GC pass even with the
    /// ledger under budget and nothing pending.
    pub build_shared_gc_interval_secs: u64,
    /// Sandbox mode for `xqua build`, `check`, and `test`.
    pub build_sandbox: SandboxMode,
    /// Read-patch input verification mode for cached actions and native builds.
    pub build_read_patch: ReadPatchMode,
    /// Intel commit-index disk budget in bytes (0 disables caching).
    pub intel_budget_bytes: u64,
    /// Maximum cached commit indexes (0 disables caching).
    pub intel_max_commits: u32,
    /// Maximum single `.rs` file size parsed by `xqua-intel`.
    pub intel_max_file_bytes: u64,
    /// Maximum `.rs` files indexed in one workspace.
    pub intel_max_files: u32,
}

impl Default for Config {
    fn default() -> Self {
        let cpu = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        Self {
            jobs_cpu: cpu,
            mem_bytes: 8 * GIB,
            mem_per_job: 2 * GIB,
            output_bytes: 64 * 1024 * 1024,
            gc_budget_bytes: 10 * GIB,
            gc_grace_secs: 3600,
            daemon_enabled: true,
            daemon_idle_timeout_secs: DEFAULT_DAEMON_IDLE_TIMEOUT_SECS,
            registry_offline: false,
            registry_index_ttl_secs: 600,
            registry_config_ttl_secs: 3600,
            registry_connect_timeout_secs: 10,
            registry_read_timeout_secs: 30,
            registry_request_timeout_secs: 120,
            registry_retries: 3,
            registry_max_crate_bytes: 100 * 1024 * 1024,
            registry_max_index_bytes: 64 * 1024 * 1024,
            build_dir_budget_bytes: 100 * GIB,
            build_engine_dir_budget_bytes: 50 * GIB,
            build_joint_dir_budget_bytes: 120 * GIB,
            build_vendor_budget_bytes: 20 * GIB,
            build_target_budget_bytes: 20 * GIB,
            build_low_disk_bytes: 2 * GIB,
            build_shared_budget_bytes: 30 * GIB,
            build_shared_claim_wait_secs: 120,
            build_shared_gc_wait_secs: 30,
            build_shared_gc_busy_skips: 3,
            build_shared_gc_interval_secs: 3600,
            build_sandbox: SandboxMode::Auto,
            build_read_patch: ReadPatchMode::Auto,
            intel_budget_bytes: 512 * 1024 * 1024,
            intel_max_commits: 64,
            intel_max_file_bytes: 4 * 1024 * 1024,
            intel_max_files: 50_000,
        }
    }
}

impl Config {
    /// Effective native engine dir budget, capped by `[gc] budget_bytes`.
    pub fn effective_engine_dir_budget_bytes(&self) -> u64 {
        self.build_engine_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective shared build store budget, capped by `[gc] budget_bytes`.
    pub fn effective_shared_budget_bytes(&self) -> u64 {
        self.build_shared_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective bridge build dir budget, capped by `[gc] budget_bytes`.
    pub fn effective_build_dir_budget_bytes(&self) -> u64 {
        self.build_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective joint engine + bridge + shared budget, capped by `[gc] budget_bytes`.
    pub fn effective_joint_dir_budget_bytes(&self) -> u64 {
        self.build_joint_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Parse `config.toml`. Returns the config plus warnings for unknown keys.
    pub fn parse(bytes: &[u8]) -> Result<(Self, Vec<String>)> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::operational("config.utf8", "config.toml is not UTF-8"))?;
        let doc = DocumentMut::from_str(text)
            .map_err(|e| Error::operational("config.parse", e.to_string()))?;
        let mut warnings = Vec::new();
        for (key, _) in doc.iter() {
            if !matches!(
                key,
                "jobs" | "gc" | "daemon" | "registry" | "build" | "intel"
            ) {
                warnings.push(format!("unknown config key [{key}]"));
            }
        }
        let defaults = Self::default();
        let jobs = table(&doc, "jobs", &mut warnings)?;
        let gc = table(&doc, "gc", &mut warnings)?;
        let daemon = table(&doc, "daemon", &mut warnings)?;
        let registry = table(&doc, "registry", &mut warnings)?;
        let build = table(&doc, "build", &mut warnings)?;
        let intel = table(&doc, "intel", &mut warnings)?;

        let mut config = defaults;
        if let Some(jobs) = jobs {
            config.jobs_cpu = u32_field(jobs, "cpu", defaults.jobs_cpu, &mut warnings)?;
            config.mem_bytes = u64_field(jobs, "mem_bytes", defaults.mem_bytes, &mut warnings)?;
            config.mem_per_job =
                u64_field(jobs, "mem_per_job", defaults.mem_per_job, &mut warnings)?;
            config.output_bytes =
                u64_field(jobs, "output_bytes", defaults.output_bytes, &mut warnings)?;
            unknown_keys(
                jobs,
                &["cpu", "mem_bytes", "mem_per_job", "output_bytes"],
                "jobs",
                &mut warnings,
            );
        }
        if let Some(gc) = gc {
            config.gc_budget_bytes =
                u64_field(gc, "budget_bytes", defaults.gc_budget_bytes, &mut warnings)?;
            config.gc_grace_secs =
                u64_field(gc, "grace_secs", defaults.gc_grace_secs, &mut warnings)?;
            unknown_keys(gc, &["budget_bytes", "grace_secs"], "gc", &mut warnings);
        }
        if let Some(daemon) = daemon {
            config.daemon_enabled =
                bool_field(daemon, "enabled", defaults.daemon_enabled, &mut warnings)?;
            config.daemon_idle_timeout_secs = u64_field(
                daemon,
                "idle_timeout_secs",
                defaults.daemon_idle_timeout_secs,
                &mut warnings,
            )?;
            unknown_keys(
                daemon,
                &["enabled", "idle_timeout_secs"],
                "daemon",
                &mut warnings,
            );
        }
        if let Some(registry) = registry {
            config.registry_offline = bool_field(
                registry,
                "offline",
                defaults.registry_offline,
                &mut warnings,
            )?;
            config.registry_index_ttl_secs = u64_field(
                registry,
                "index_ttl_secs",
                defaults.registry_index_ttl_secs,
                &mut warnings,
            )?;
            config.registry_config_ttl_secs = u64_field(
                registry,
                "config_ttl_secs",
                defaults.registry_config_ttl_secs,
                &mut warnings,
            )?;
            config.registry_connect_timeout_secs = u64_field(
                registry,
                "connect_timeout_secs",
                defaults.registry_connect_timeout_secs,
                &mut warnings,
            )?;
            config.registry_read_timeout_secs = u64_field(
                registry,
                "read_timeout_secs",
                defaults.registry_read_timeout_secs,
                &mut warnings,
            )?;
            config.registry_request_timeout_secs = u64_field(
                registry,
                "request_timeout_secs",
                defaults.registry_request_timeout_secs,
                &mut warnings,
            )?;
            config.registry_retries = u32_field(
                registry,
                "retries",
                defaults.registry_retries,
                &mut warnings,
            )?;
            config.registry_max_crate_bytes = u64_field(
                registry,
                "max_crate_bytes",
                defaults.registry_max_crate_bytes,
                &mut warnings,
            )?;
            config.registry_max_index_bytes = u64_field(
                registry,
                "max_index_bytes",
                defaults.registry_max_index_bytes,
                &mut warnings,
            )?;
            unknown_keys(
                registry,
                &[
                    "offline",
                    "index_ttl_secs",
                    "config_ttl_secs",
                    "connect_timeout_secs",
                    "read_timeout_secs",
                    "request_timeout_secs",
                    "retries",
                    "max_crate_bytes",
                    "max_index_bytes",
                ],
                "registry",
                &mut warnings,
            );
        }
        if let Some(build) = build {
            config.build_dir_budget_bytes = u64_field(
                build,
                "dir_budget_bytes",
                defaults.build_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_engine_dir_budget_bytes = u64_field(
                build,
                "engine_dir_budget_bytes",
                defaults.build_engine_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_joint_dir_budget_bytes = u64_field(
                build,
                "joint_dir_budget_bytes",
                defaults.build_joint_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_vendor_budget_bytes = u64_field(
                build,
                "vendor_budget_bytes",
                defaults.build_vendor_budget_bytes,
                &mut warnings,
            )?;
            config.build_target_budget_bytes = u64_field(
                build,
                "target_budget_bytes",
                defaults.build_target_budget_bytes,
                &mut warnings,
            )?;
            config.build_low_disk_bytes = u64_field(
                build,
                "low_disk_bytes",
                defaults.build_low_disk_bytes,
                &mut warnings,
            )?;
            config.build_shared_budget_bytes = u64_field(
                build,
                "shared_budget_bytes",
                defaults.build_shared_budget_bytes,
                &mut warnings,
            )?;
            config.build_shared_claim_wait_secs = u64_field(
                build,
                "shared_claim_wait_secs",
                defaults.build_shared_claim_wait_secs,
                &mut warnings,
            )?;
            config.build_shared_gc_wait_secs = u64_field(
                build,
                "shared_gc_wait_secs",
                defaults.build_shared_gc_wait_secs,
                &mut warnings,
            )?;
            config.build_shared_gc_busy_skips = u64_field(
                build,
                "shared_gc_busy_skips",
                defaults.build_shared_gc_busy_skips,
                &mut warnings,
            )?;
            config.build_shared_gc_interval_secs = u64_field(
                build,
                "shared_gc_interval_secs",
                defaults.build_shared_gc_interval_secs,
                &mut warnings,
            )?;
            config.build_sandbox =
                mode_field(build, "sandbox", SandboxMode::Auto, SandboxMode::parse)?;
            config.build_read_patch = mode_field(
                build,
                "read_patch",
                ReadPatchMode::Auto,
                ReadPatchMode::parse,
            )?;
            unknown_keys(
                build,
                &[
                    "dir_budget_bytes",
                    "engine_dir_budget_bytes",
                    "joint_dir_budget_bytes",
                    "vendor_budget_bytes",
                    "target_budget_bytes",
                    "low_disk_bytes",
                    "shared_budget_bytes",
                    "shared_claim_wait_secs",
                    "shared_gc_wait_secs",
                    "shared_gc_busy_skips",
                    "shared_gc_interval_secs",
                    "sandbox",
                    "read_patch",
                ],
                "build",
                &mut warnings,
            );
        }
        if let Some(intel) = intel {
            config.intel_budget_bytes = u64_field(
                intel,
                "budget_bytes",
                defaults.intel_budget_bytes,
                &mut warnings,
            )?;
            config.intel_max_commits = u32_field(
                intel,
                "max_commits",
                defaults.intel_max_commits,
                &mut warnings,
            )?;
            config.intel_max_file_bytes = u64_field(
                intel,
                "max_file_bytes",
                defaults.intel_max_file_bytes,
                &mut warnings,
            )?;
            config.intel_max_files =
                u32_field(intel, "max_files", defaults.intel_max_files, &mut warnings)?;
            unknown_keys(
                intel,
                &["budget_bytes", "max_commits", "max_file_bytes", "max_files"],
                "intel",
                &mut warnings,
            );
        }
        Ok((config, warnings))
    }

    /// Render the canonical default file.
    pub fn render(&self) -> String {
        format!(
            "[jobs]\ncpu = {}\nmem_bytes = {}\nmem_per_job = {}\noutput_bytes = {}\n\n\
             [gc]\nbudget_bytes = {}\ngrace_secs = {}\n\n\
             [daemon]\nenabled = {}\nidle_timeout_secs = {}\n\n\
             [registry]\noffline = {}\nindex_ttl_secs = {}\nconfig_ttl_secs = {}\n\
             connect_timeout_secs = {}\nread_timeout_secs = {}\nrequest_timeout_secs = {}\n\
             retries = {}\nmax_crate_bytes = {}\nmax_index_bytes = {}\n\n\
             [build]\ndir_budget_bytes = {}\nengine_dir_budget_bytes = {}\n\
             joint_dir_budget_bytes = {}\nvendor_budget_bytes = {}\n\
             target_budget_bytes = {}\nlow_disk_bytes = {}\n\
             shared_budget_bytes = {}\nshared_claim_wait_secs = {}\n\
             shared_gc_wait_secs = {}\nshared_gc_busy_skips = {}\n\
             shared_gc_interval_secs = {}\n\
             sandbox = \"{}\"\n\
             read_patch = \"{}\"\n\n\
             [intel]\nbudget_bytes = {}\nmax_commits = {}\n\
             max_file_bytes = {}\nmax_files = {}\n",
            self.jobs_cpu,
            self.mem_bytes,
            self.mem_per_job,
            self.output_bytes,
            self.gc_budget_bytes,
            self.gc_grace_secs,
            self.daemon_enabled,
            self.daemon_idle_timeout_secs,
            self.registry_offline,
            self.registry_index_ttl_secs,
            self.registry_config_ttl_secs,
            self.registry_connect_timeout_secs,
            self.registry_read_timeout_secs,
            self.registry_request_timeout_secs,
            self.registry_retries,
            self.registry_max_crate_bytes,
            self.registry_max_index_bytes,
            self.build_dir_budget_bytes,
            self.build_engine_dir_budget_bytes,
            self.build_joint_dir_budget_bytes,
            self.build_vendor_budget_bytes,
            self.build_target_budget_bytes,
            self.build_low_disk_bytes,
            self.build_shared_budget_bytes,
            self.build_shared_claim_wait_secs,
            self.build_shared_gc_wait_secs,
            self.build_shared_gc_busy_skips,
            self.build_shared_gc_interval_secs,
            self.build_sandbox.as_str(),
            self.build_read_patch.as_str(),
            self.intel_budget_bytes,
            self.intel_max_commits,
            self.intel_max_file_bytes,
            self.intel_max_files,
        )
    }
}

fn table<'a>(
    doc: &'a DocumentMut,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<&'a Table>> {
    match doc.get(name) {
        None => Ok(None),
        Some(item) => match item.as_table() {
            Some(table) => Ok(Some(table)),
            None => {
                warnings.push(format!("[{name}] is not a table"));
                Err(Error::operational(
                    "config.type",
                    format!("[{name}] must be a table"),
                ))
            }
        },
    }
}

fn u64_field(table: &Table, name: &str, default: u64, _warnings: &mut [String]) -> Result<u64> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{name} must be a non-negative integer"),
                )
            }),
    }
}

fn u32_field(table: &Table, name: &str, default: u32, _warnings: &mut [String]) -> Result<u32> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_integer()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{name} must be a non-negative 32-bit integer"),
                )
            }),
    }
}

fn bool_field(table: &Table, name: &str, default: bool, _warnings: &mut [String]) -> Result<bool> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| Error::operational("config.type", format!("{name} must be a boolean"))),
    }
}

fn mode_field<T>(table: &Table, key: &str, default: T, parse: fn(&str) -> Option<T>) -> Result<T> {
    match table.get(key) {
        None => Ok(default),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be auto, require, or off"),
                )
            })?;
            parse(text).ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be auto, require, or off"),
                )
            })
        }
    }
}

fn unknown_keys(table: &Table, known: &[&str], section: &str, warnings: &mut Vec<String>) {
    for (key, _) in table.iter() {
        if !known.contains(&key) {
            warnings.push(format!("unknown config key [{section}] {key}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_home_config_shared_keys() {
        let defaults = Config::default();
        assert_eq!(defaults.build_shared_budget_bytes, 30 * GIB);
        assert_eq!(defaults.build_shared_claim_wait_secs, 120);
        assert_eq!(defaults.build_shared_gc_wait_secs, 30);
        assert_eq!(defaults.build_shared_gc_busy_skips, 3);
        assert_eq!(defaults.build_shared_gc_interval_secs, 3600);
        let (config, warnings) = Config::parse(
            b"[build]\nshared_budget_bytes = 0\nshared_claim_wait_secs = 2\nshared_gc_wait_secs = 5\nshared_gc_busy_skips = 1\n",
        )
        .expect("parse");
        assert!(warnings.is_empty(), "known keys: {warnings:?}");
        assert_eq!(config.build_shared_budget_bytes, 0);
        assert_eq!(config.build_shared_claim_wait_secs, 2);
        assert_eq!(config.build_shared_gc_wait_secs, 5);
        assert_eq!(config.build_shared_gc_busy_skips, 1);
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);
        assert!(Config::parse(b"[build]\nshared_budget_bytes = -1\n").is_err());
    }

    #[test]
    fn test_home_config_intel_keys() {
        let defaults = Config::default();
        assert_eq!(defaults.intel_budget_bytes, 512 * 1024 * 1024);
        assert_eq!(defaults.intel_max_commits, 64);
        assert_eq!(defaults.intel_max_file_bytes, 4 * 1024 * 1024);
        assert_eq!(defaults.intel_max_files, 50_000);
        let (config, warnings) = Config::parse(
            b"[intel]\nbudget_bytes = 0\nmax_commits = 2\nmax_file_bytes = 1024\nmax_files = 100\n",
        )
        .expect("parse");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.intel_budget_bytes, 0);
        assert_eq!(config.intel_max_commits, 2);
        assert_eq!(config.intel_max_file_bytes, 1024);
        assert_eq!(config.intel_max_files, 100);
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);
        assert!(Config::parse(b"[intel]\nbudget_bytes = -1\n").is_err());
        assert!(Config::parse(b"[intel]\nmax_commits = \"two\"\n").is_err());
    }

    #[test]
    fn test_effective_budgets_capped_by_gc_budget() {
        let mut cfg = Config::default();
        assert_eq!(cfg.effective_engine_dir_budget_bytes(), 10 * GIB);
        assert_eq!(cfg.effective_shared_budget_bytes(), 10 * GIB);
        assert_eq!(cfg.effective_build_dir_budget_bytes(), 10 * GIB);
        assert_eq!(cfg.effective_joint_dir_budget_bytes(), 10 * GIB);

        let (small_gc, _) = Config::parse(b"[gc]\nbudget_bytes = 512\n").expect("parse");
        assert_eq!(small_gc.effective_engine_dir_budget_bytes(), 512);
        assert_eq!(small_gc.effective_shared_budget_bytes(), 512);
        assert_eq!(small_gc.effective_build_dir_budget_bytes(), 512);
        assert_eq!(small_gc.effective_joint_dir_budget_bytes(), 512);

        cfg.build_engine_dir_budget_bytes = 128;
        assert_eq!(cfg.effective_engine_dir_budget_bytes(), 128);
    }

    #[test]
    fn test_home_config_read_patch() {
        let defaults = Config::default();
        assert_eq!(defaults.build_read_patch, ReadPatchMode::Auto);

        for (raw, expected) in [
            ("auto", ReadPatchMode::Auto),
            ("require", ReadPatchMode::Require),
            ("off", ReadPatchMode::Off),
        ] {
            let input = format!("[build]\nread_patch = \"{raw}\"\n");
            let (cfg, warnings) = Config::parse(input.as_bytes()).expect("valid read_patch");
            assert!(warnings.is_empty(), "known key warnings: {warnings:?}");
            assert_eq!(cfg.build_read_patch, expected);

            let (roundtrip, rt_warnings) =
                Config::parse(cfg.render().as_bytes()).expect("render roundtrip");
            assert!(
                rt_warnings.is_empty(),
                "roundtrip warnings: {rt_warnings:?}"
            );
            assert_eq!(roundtrip.build_read_patch, expected);
        }

        let (with_unknown, warnings) =
            Config::parse(b"[build]\nread_patch = \"require\"\nunknown_build_opt = true\n")
                .expect("unknown keys warn rather than fail");
        assert_eq!(with_unknown.build_read_patch, ReadPatchMode::Require);
        assert_eq!(
            warnings,
            vec!["unknown config key [build] unknown_build_opt".to_string()]
        );

        for bad in [
            b"[build]\nread_patch = \"strict\"\n".as_slice(),
            b"[build]\nread_patch = 1\n".as_slice(),
            b"[build]\nread_patch = true\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid read_patch refused");
            assert_eq!(err.code, "config.type");
        }
    }

    #[test]
    fn test_home_config_daemon_defaults_and_adoption() {
        let defaults = Config::default();
        assert!(defaults.daemon_enabled);
        assert_eq!(
            defaults.daemon_idle_timeout_secs,
            DEFAULT_DAEMON_IDLE_TIMEOUT_SECS
        );
        assert_eq!(defaults.daemon_idle_timeout_secs, 900);

        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy config without `idle_timeout_secs` adopts 900 silently.
        let (legacy_daemon, warnings) =
            Config::parse(b"[daemon]\nenabled = false\n").expect("legacy daemon");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!legacy_daemon.daemon_enabled);
        assert_eq!(legacy_daemon.daemon_idle_timeout_secs, 900);

        // Legacy config without `[daemon]` adopts defaults silently.
        let (no_daemon, warnings) =
            Config::parse(b"[gc]\nbudget_bytes = 1024\n").expect("no daemon");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(no_daemon.daemon_enabled);
        assert_eq!(no_daemon.daemon_idle_timeout_secs, 900);

        // `idle_timeout_secs = 0` disables idle exit and round-trips cleanly.
        let (disabled_idle, warnings) =
            Config::parse(b"[daemon]\nenabled = true\nidle_timeout_secs = 0\n").expect("zero idle");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(disabled_idle.daemon_enabled);
        assert_eq!(disabled_idle.daemon_idle_timeout_secs, 0);
        let (roundtrip, rt_warnings) =
            Config::parse(disabled_idle.render().as_bytes()).expect("roundtrip zero");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(roundtrip, disabled_idle);

        for bad in [
            b"[daemon]\nidle_timeout_secs = -1\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = \"900\"\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = 1.5\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = true\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid idle_timeout_secs refused");
            assert_eq!(err.code, "config.type");
        }
    }
}
