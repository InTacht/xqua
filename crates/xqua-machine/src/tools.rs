//! The tools of a machine: which labels they give a runner, and how a job finds them.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_os::{Error, Fs, Result};

use crate::{MachineConfig, Trust, WaitingJob};

#[cfg(test)]
mod tests;

const RUST: &str = "rust";
/// Start of the labels of all Xcode versions, followed by the major version.
pub(crate) const XCODE: &str = "xcode-";

/// An installed Xcode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xcode {
    /// For example `27.1.2`.
    pub version: String,
    /// The app, for example `/Applications/Xcode-27.1.2.app`.
    pub app: PathBuf,
}

impl Xcode {
    /// The parts of the version, which compare as numbers.
    fn parts(&self) -> Vec<u32> {
        let parts = self.version.split('.');
        parts.map(|part| part.parse().unwrap_or(0)).collect()
    }

    fn label(&self) -> String {
        format!("{XCODE}{}", self.parts()[0])
    }
}

/// What an administrator installed on this machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tools {
    /// Whether the prepared home has rustup and its toolchains.
    pub rust: bool,
    pub xcodes: Vec<Xcode>,
}

impl Tools {
    /// The labels for `tools` in `machine.toml`. Versions of Xcode with the same first
    /// number share one.
    pub fn labels(&self) -> Vec<String> {
        let xcodes: BTreeSet<_> = self.xcodes.iter().map(Xcode::label).collect();
        let rust = self.rust.then(|| RUST.to_string());
        rust.into_iter().chain(xcodes).collect()
    }

    /// The variables with which a runner starts in the home `home`. `xcode` is its one
    /// Xcode label and stands for the newest installed version of that number.
    ///
    /// `RUSTUP_HOME` and `CARGO_HOME` are not set, because both follow `HOME`.
    pub fn environment(
        &self,
        home: &Path,
        xcode: Option<&str>,
    ) -> Result<BTreeMap<String, String>> {
        let system = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from);
        let path = std::env::join_paths([home.join(".cargo/bin")].into_iter().chain(system))
            .map_err(|error| Error::operational("machine.bad_home", error.to_string()))?;
        let mut variables = vec![("HOME", home.to_path_buf()), ("PATH", path.into())];
        if let Some(label) = xcode {
            let named = |xcode: &&Xcode| xcode.label().eq_ignore_ascii_case(label);
            let newest = self.xcodes.iter().filter(named).max_by_key(|x| x.parts());
            let Some(newest) = newest else {
                return Err(Error::operational(
                    "machine.no_tool",
                    format!("{label} is not installed on this machine"),
                ));
            };
            variables.push(("DEVELOPER_DIR", newest.app.join("Contents/Developer")));
        }
        variables
            .into_iter()
            .map(|(name, path)| match path.into_os_string().into_string() {
                Ok(value) => Ok((name.to_string(), value)),
                Err(_) => Err(Error::operational(
                    "machine.bad_home",
                    format!("{name} is not UTF-8"),
                )),
            })
            .collect()
    }
}

/// The labels that waiting jobs ask for and this machine does not have, mostly tools,
/// each with the repositories that ask for it. Such jobs are not taken.
pub fn missing_labels(
    config: &MachineConfig,
    waiting: &[WaitingJob],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut missing: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for job in waiting.iter().filter(|job| job.trust != Trust::Untrusted) {
        for label in config.missing_labels(job) {
            let repos = missing.entry(label.to_ascii_lowercase()).or_default();
            repos.insert(job.repo.clone());
        }
    }
    missing
}

/// Fail if a job user could change the installed tool at `path`, or put another one in
/// its place. Job users own nothing outside their home and are in no group that owns
/// anything, so only the permissions for others count.
///
/// `ceiling: files inside the tool are not looked at, revisit: a tool whose installer
/// leaves writable files`.
pub fn check_read_only(fs: &dyn Fs, path: &Path) -> Result<()> {
    if !cfg!(unix) {
        return Err(Error::operational(
            "machine.unsupported_os",
            "permissions of tools can be checked on macOS and Linux only",
        ));
    }
    for part in path.ancestors() {
        let meta = fs
            .file_stat(part)
            .map_err(|error| Error::from_io("machine.tool_check", error))?;
        let why = match meta {
            None => "does not exist",
            Some(meta) if meta.is_symlink => "is a link",
            Some(meta) if meta.mode & 0o002 != 0 => "can be changed by every user",
            Some(_) => continue,
        };
        return Err(Error::operational(
            "machine.tool_writable",
            format!("{} {why}", part.display()),
        ));
    }
    Ok(())
}
