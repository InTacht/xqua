//! Safety checks: what must be true before anything starts, and before a job runs its
//! first step.

use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::{HostStatus, Program, TakenJob, Trust, UserIdentity};

#[cfg(test)]
mod tests;

const GIB: u64 = 1 << 30;
const DAY: u64 = 24 * 60 * 60;
/// Free bytes below which nothing new starts.
const MIN_FREE: u64 = 20 * GIB;
/// Seconds for which a check of the network counts. The host makes one every hour.
const NETWORK_AGE: u64 = 2 * 60 * 60;
/// Seconds after which the runner program is too old. GitHub refuses it after 63 days.
const PROGRAM_AGE: u64 = 45 * DAY;
/// Seconds that a job waits for its verdict.
pub(crate) const VERDICT_SECS: u64 = 120;

/// Why this machine refuses jobs of [`Trust::Untrusted`].
pub(crate) const UNTRUSTED: &str = "it comes from a fork, or from an event that this machine \
     does not accept; run it on GitHub's own runners, for example with \
     `runs-on: macos-latest`";

/// A reason why nothing new starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: Cow<'static, str>,
    pub message: String,
}

/// Everything that keeps this machine from starting new jobs. What the host could not
/// measure counts as bad.
pub fn findings(status: &HostStatus, program: Option<&Program>, now: u64) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut add = |code: &'static str, message: String| {
        found.push(Finding {
            code: code.into(),
            message,
        });
    };
    let own = env!("CARGO_PKG_VERSION");
    if status.version != own {
        add(
            "machine.helper_version",
            format!(
                "the helper has version {} and this program {own}; run `sudo xqua machine setup` again",
                status.version
            ),
        );
    }
    let facts = &status.facts;
    match facts.free_bytes {
        Some(free) if free >= MIN_FREE => {}
        Some(free) => add(
            "machine.low_disk",
            format!(
                "only {} GiB are free on the disk, and {} are needed",
                free / GIB,
                MIN_FREE / GIB
            ),
        ),
        None => add(
            "machine.low_disk",
            "the free space on the disk is not known".to_string(),
        ),
    }
    let closed = |at| now.saturating_sub(at) <= NETWORK_AGE;
    if !facts.network_checked_at.is_some_and(closed) {
        add(
            "machine.network_open",
            "no recent check shows that jobs reach the internet but not the local network"
                .to_string(),
        );
    }
    if facts.tools_read_only != Some(true) {
        add(
            "machine.tool_writable",
            "jobs may be able to change the installed tools".to_string(),
        );
    }
    match program {
        None => add(
            "machine.no_program",
            "GitHub's runner program is not downloaded yet".to_string(),
        ),
        Some(program) if now.saturating_sub(program.checked_at) > PROGRAM_AGE => add(
            "machine.old_program",
            format!(
                "for {} days no new version of GitHub's runner program could be looked for",
                now.saturating_sub(program.checked_at) / DAY
            ),
        ),
        Some(_) => {}
    }
    found
}

/// Whether the runner of `user` may run `job`, else the reason. A runner can get
/// another job than the one that it was started for.
pub fn verdict(user: &UserIdentity, job: &TakenJob) -> std::result::Result<(), String> {
    if job.trust == Trust::Untrusted || user.trust == Trust::Untrusted {
        return Err(UNTRUSTED.to_string());
    }
    if job.trust != user.trust {
        return Err(format!(
            "its repository is {}, and this runner is for {} ones",
            job.trust.name(),
            user.trust.name()
        ));
    }
    match job.repo.split_once('/') {
        Some((owner, _)) if owner.eq_ignore_ascii_case(&user.org) => Ok(()),
        _ => Err(format!("its repository is not one of {}", user.org)),
    }
}

/// Where the private key of the GitHub App `app_id` of `org` is. Two Apps of one
/// organization have two files, so a new connection never overwrites the key in use.
pub(crate) fn key_path(home: &Home, org: &str, app_id: u64) -> PathBuf {
    let name = format!("{}-{app_id}.pem", org.to_ascii_lowercase());
    home.path("machine/keys").join(name)
}

/// The private key of the GitHub App `app_id` of `org`. A key that others can read is
/// refused.
pub fn read_key(home: &Home, host: &Host<'_>, org: &str, app_id: u64) -> Result<Vec<u8>> {
    let path = key_path(home, org, app_id);
    let failed = |error: io::Error| match error.kind() {
        io::ErrorKind::NotFound => Error::operational(
            "machine.no_key",
            format!("there is no key for {org}; run `sudo xqua connect github {org}`"),
        ),
        _ => Error::from_io("machine.key_read", error),
    };
    let mode = host.fs.file_mode(&path).map_err(failed)?;
    if mode.is_some_and(|mode| mode & 0o077 != 0) {
        return Err(Error::operational(
            "machine.key_exposed",
            format!("other users can read {}", path.display()),
        ));
    }
    host.fs.read(&path).map_err(failed)
}

/// The script that GitHub's runner starts before the first step of a job. It ends when
/// the file `verdict` exists. Without one it never ends, because GitHub would run steps
/// with `if: always()` after a script that fails. If the file `refusal` exists, it shows
/// what is in it.
///
/// `sleep` is the path of that program. `PATH` is not used, because a job could name
/// another program there.
pub fn hook_script(verdict: &Path, refusal: &Path, sleep: &str) -> String {
    let quoted = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
    let [verdict, refusal] = [verdict, refusal].map(|path| quoted(&path.display().to_string()));
    let sleep = quoted(sleep);
    format!(
        "#!/bin/sh
echo 'xqua: this machine checks whether it may run this job'
i=0
while [ \"$i\" -lt {VERDICT_SECS} ] && ! [ -e {refusal} ]; do
  if [ -e {verdict} ]; then
    exit 0
  fi
  {sleep} 1 || :
  i=$((i + 1))
done
if [ -e {refusal} ]; then
  /bin/cat {refusal}
else
  echo '::error::xqua: this machine did not accept the job in time, so no step runs. `xqua machine ls` on the machine names the reason.'
fi
while :; do
  {sleep} 3600 || :
done
"
    )
}
