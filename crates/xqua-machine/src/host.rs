//! What a machine does for its jobs: the boundary between the supervisor, which
//! decides, and the part of xqua that runs as root and touches users.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use xqua_os::{Error, Result};

use crate::{Secret, UserIdentity};

#[cfg(test)]
pub(crate) mod fake;

/// The seven things that the supervisor can ask for. Users are named by
/// [`UserIdentity::system_name`]. They are made at setup, and an implementation acts
/// on no other: it refuses names that are not in its own record.
///
/// `prepare`, `promote` and `clean` begin their work and return. The status shows when
/// it is done.
pub trait JobHost {
    /// Give a user a new home, with the tools of the machine, the runner program, and
    /// the caches of its organization and class. Only while it is [`Phase::Empty`] or
    /// [`Phase::Ready`]. The user is [`Phase::Preparing`], then `Ready`, or `Empty`
    /// again with a [`JobUser::problem`].
    fn prepare(&self, user: &UserIdentity) -> Result<()>;

    /// Start the runner of a user that is [`Phase::Ready`], once per home. The runner
    /// gets `registration` in its environment, because every user can read arguments,
    /// and it must not reach a log. `xcode` is the one Xcode label of the runner, whose
    /// version the job uses. When this returns, the user is [`Phase::Alive`] or
    /// [`Phase::Ended`].
    fn start(&self, name: &str, registration: &Secret, xcode: Option<&str>) -> Result<()>;

    /// Let the job of a user begin its first step. Can be repeated.
    fn allow(&self, name: &str) -> Result<()>;

    /// Show `reason` in the log of the job of a user that runs no step. Can be repeated.
    fn refuse(&self, name: &str, reason: &str) -> Result<()>;

    /// Stop all processes of an ended job, and make its caches those of its organization
    /// and class. The user is [`Phase::Promoting`], then [`Phase::Ended`] again, after a
    /// failure with a [`JobUser::problem`].
    fn promote(&self, name: &str) -> Result<()>;

    /// Stop all processes of a user and remove all its files. Can be repeated. The user
    /// is [`Phase::Cleaning`], then [`Phase::Empty`]. After a failed step it is
    /// [`Phase::Blocked`], and the host tries again on its own.
    fn clean(&self, name: &str) -> Result<()>;

    fn status(&self) -> Result<HostStatus>;
}

/// The answer to [`JobHost::status`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStatus {
    /// Must be the version of the supervisor.
    pub version: String,
    /// All users that setup made, by name.
    pub users: BTreeMap<String, JobUser>,
    pub facts: HostFacts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobUser {
    pub phase: Phase,
    /// Whether [`JobHost::allow`] took effect for the present home.
    pub allowed: bool,
    /// Why the last work on this user failed.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// No home and no process.
    Empty,
    Preparing,
    /// The home is new and no runner was started in it. With the Unix seconds when it
    /// was made.
    Ready(u64),
    /// The runner is running.
    Alive,
    /// The runner has ended. Other processes of the user can still run.
    Ended,
    Promoting,
    Cleaning,
    /// This step of the clean-up failed.
    Blocked(String),
}

/// What only the host can measure. `None` means that it could not, and then
/// nothing new starts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    /// Free bytes on the disk that holds the homes.
    pub free_bytes: Option<u64>,
    /// Unix seconds when a job user was last seen to be kept out of the local network
    /// and to reach the internet. `None` also after a check that failed.
    pub network_checked_at: Option<u64>,
    /// Whether no job user can change the tools of the machine, see
    /// [`crate::check_read_only`].
    pub tools_read_only: Option<bool>,
    /// The labels of the installed tools. `None`: they could not be read, which changes
    /// nothing.
    pub tools: Option<Vec<String>>,
}

/// Fail on a system that cannot be a machine.
pub fn check_system() -> Result<()> {
    if cfg!(target_os = "macos") {
        return Ok(());
    }
    Err(Error::operational(
        "machine.unsupported_os",
        "a machine for jobs needs macOS",
    ))
}
