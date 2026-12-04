//! Environment source for home resolution, injectable in tests.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Read environment variables and the platform temporary directory.
pub trait Env {
    /// Return a variable when set.
    fn var(&self, key: &str) -> Option<String>;
    /// The platform temporary directory, used only to refuse a home inside it.
    fn temp_dir(&self) -> PathBuf;
}

/// The process environment.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealEnv;

impl Env for RealEnv {
    fn var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn temp_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }
}

/// A fixed environment for tests.
#[derive(Clone, Debug, Default)]
pub struct MapEnv {
    vars: BTreeMap<String, String>,
    temp: PathBuf,
}

impl MapEnv {
    /// An empty environment with `/tmp` as the temporary directory.
    pub fn new() -> Self {
        Self {
            vars: BTreeMap::new(),
            temp: PathBuf::from("/tmp"),
        }
    }

    /// Set one variable.
    pub fn with_var(mut self, key: &str, value: impl Into<String>) -> Self {
        self.vars.insert(key.to_string(), value.into());
        self
    }

    /// Override the temporary directory.
    pub fn with_temp_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.temp = dir.as_ref().to_path_buf();
        self
    }
}

impl Env for MapEnv {
    fn var(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }

    fn temp_dir(&self) -> PathBuf {
        self.temp.clone()
    }
}
