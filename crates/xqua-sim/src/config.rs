//! `xqua.config.json` loader for `xqua sim`.
//!
//! The nearest file wins: the working directory, then each parent, stopping
//! at the filesystem root. A missing file is the built-in defaults (every
//! field unset). Invalid JSON or an invalid `sim` object is an error.

use std::path::Path;

pub(crate) const FILE_NAME: &str = "xqua.config.json";

#[derive(Debug)]
pub(crate) struct ConfigError {
    message: String,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ConfigSuite {
    Qa,
    Integration,
    Security,
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ConfigBackend {
    Instrumented,
    Blackbox,
}

/// Fields set by the `sim` object. `None` means the file did not set it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SimDefaults {
    pub suite: Option<ConfigSuite>,
    pub seeds: Option<usize>,
    pub ticks: Option<u64>,
    pub tick_ns: Option<u64>,
    pub nodes: Option<usize>,
    pub backend: Option<ConfigBackend>,
    pub seed: Option<String>,
    pub check_determinism: Option<bool>,
    pub time_limit_ns: Option<u64>,
}

#[derive(Debug, serde::Deserialize)]
struct ProjectFile {
    #[serde(default)]
    sim: Option<RawSim>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSim {
    #[serde(default)]
    suite: Option<ConfigSuite>,
    #[serde(default)]
    seeds: Option<usize>,
    #[serde(default)]
    ticks: Option<u64>,
    #[serde(default)]
    tick_ns: Option<u64>,
    #[serde(default)]
    nodes: Option<usize>,
    #[serde(default)]
    backend: Option<ConfigBackend>,
    #[serde(default)]
    seed: Option<ConfigSeed>,
    #[serde(default)]
    check_determinism: Option<bool>,
    #[serde(default)]
    time_limit_ns: Option<u64>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum ConfigSeed {
    Number(u64),
    Text(String),
}

/// Load `sim` defaults starting at `start`. Missing file yields [`SimDefaults::default`].
pub(crate) fn load_from(start: &Path) -> Result<SimDefaults, ConfigError> {
    load_from_until(start, None)
}

/// Like [`load_from`], but do not search `stop_before` or anything above it.
fn load_from_until(start: &Path, stop_before: Option<&Path>) -> Result<SimDefaults, ConfigError> {
    let mut dir = start.to_path_buf();
    if !dir.is_dir() && !dir.pop() {
        return Ok(SimDefaults::default());
    }
    loop {
        if stop_before.is_some_and(|stop| dir == stop) {
            return Ok(SimDefaults::default());
        }
        let candidate = dir.join(FILE_NAME);
        match std::fs::metadata(&candidate) {
            Ok(meta) if meta.is_file() => return read_sim(&candidate),
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(ConfigError::new(format!("{}: {err}", candidate.display())));
            }
        }
        if !dir.pop() {
            return Ok(SimDefaults::default());
        }
    }
}

fn read_sim(path: &Path) -> Result<SimDefaults, ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| ConfigError::new(format!("{}: {err}", path.display())))?;
    let project: ProjectFile = serde_json::from_str(&text).map_err(|err| {
        let kind = if err.is_syntax() || err.is_eof() {
            "invalid JSON"
        } else {
            "invalid sim config"
        };
        ConfigError::new(format!("{}: {kind}: {err}", path.display()))
    })?;
    let Some(raw) = project.sim else {
        return Ok(SimDefaults::default());
    };
    let seed = match raw.seed {
        None => None,
        Some(ConfigSeed::Number(number)) => Some(number.to_string()),
        Some(ConfigSeed::Text(text)) => {
            if text.trim().is_empty() {
                return Err(ConfigError::new(format!(
                    "{}: invalid sim config: sim.seed is empty",
                    path.display()
                )));
            }
            Some(text)
        }
    };
    Ok(SimDefaults {
        suite: raw.suite,
        seeds: raw.seeds,
        ticks: raw.ticks,
        tick_ns: raw.tick_ns,
        nodes: raw.nodes,
        backend: raw.backend,
        seed,
        check_determinism: raw.check_determinism,
        time_limit_ns: raw.time_limit_ns,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("xqua-cfg-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn child(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
    }

    fn confined(start: &Path, scratch: &Scratch) -> Result<SimDefaults, ConfigError> {
        load_from_until(start, scratch.path().parent())
    }

    #[test]
    fn missing_file_uses_unset_defaults() {
        let scratch = Scratch::new();
        let loaded = confined(scratch.path(), &scratch).unwrap();
        assert_eq!(loaded, SimDefaults::default());
    }

    #[test]
    fn walks_to_parent_config() {
        let scratch = Scratch::new();
        write(
            &scratch.path().join(FILE_NAME),
            r#"{"sim":{"suite":"qa","seeds":9}}"#,
        );
        let child = scratch.child("nested");
        let loaded = confined(&child, &scratch).unwrap();
        assert_eq!(loaded.suite, Some(ConfigSuite::Qa));
        assert_eq!(loaded.seeds, Some(9));
    }

    #[test]
    fn nearest_file_wins() {
        let scratch = Scratch::new();
        write(&scratch.path().join(FILE_NAME), r#"{"sim":{"suite":"qa"}}"#);
        let child = scratch.child("nested");
        write(&child.join(FILE_NAME), r#"{"sim":{"suite":"security"}}"#);
        let loaded = confined(&child, &scratch).unwrap();
        assert_eq!(loaded.suite, Some(ConfigSuite::Security));
    }

    #[test]
    fn ignores_other_top_level_keys_and_null_seed() {
        let scratch = Scratch::new();
        write(
            &scratch.path().join(FILE_NAME),
            r#"{"name":"demo","sim":{"seed":null,"ticks":8,"backend":"blackbox"}}"#,
        );
        let loaded = confined(scratch.path(), &scratch).unwrap();
        assert_eq!(loaded.seed, None);
        assert_eq!(loaded.ticks, Some(8));
        assert_eq!(loaded.backend, Some(ConfigBackend::Blackbox));
        assert_eq!(loaded.suite, None);
    }

    #[test]
    fn seed_accepts_number_or_hex_string() {
        let scratch = Scratch::new();
        write(&scratch.path().join(FILE_NAME), r#"{"sim":{"seed":42}}"#);
        assert_eq!(
            confined(scratch.path(), &scratch).unwrap().seed.as_deref(),
            Some("42")
        );
        write(
            &scratch.path().join(FILE_NAME),
            r#"{"sim":{"seed":"0x2a"}}"#,
        );
        assert_eq!(
            confined(scratch.path(), &scratch).unwrap().seed.as_deref(),
            Some("0x2a")
        );
    }

    #[test]
    fn invalid_json_and_sim_fields_fail() {
        let scratch = Scratch::new();
        let path = scratch.path().join(FILE_NAME);
        write(&path, "{");
        let err = confined(scratch.path(), &scratch).unwrap_err();
        assert!(err.to_string().contains("invalid JSON"), "{err}");

        write(&path, r#"{"sim":{"suite":"nope"}}"#);
        let err = confined(scratch.path(), &scratch).unwrap_err();
        assert!(err.to_string().contains("invalid sim config"), "{err}");

        write(&path, r#"{"sim":{"suite":"qa","json":true}}"#);
        let err = confined(scratch.path(), &scratch).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");

        write(&path, r#"{"sim":{"time_limit_ns":50}}"#);
        assert_eq!(
            confined(scratch.path(), &scratch).unwrap().time_limit_ns,
            Some(50)
        );

        write(&path, r#"{"sim":{"seed":""}}"#);
        let err = confined(scratch.path(), &scratch).unwrap_err();
        assert!(err.to_string().contains("sim.seed is empty"), "{err}");
    }
}
