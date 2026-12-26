//! Installing Rust for all jobs. rustup is a program from the internet that changes a
//! home folder, so a job user runs it in a new home, and the helper then publishes the
//! result. Neither root nor the supervisor runs it.

use std::{ffi::OsStr, path::Path, time::Duration};

use xqua_os::{Error, HeldDir, Result};

use super::{Helper, Stage, Work, lock};
use crate::{
    cache::publish_tools,
    macos::{Call, SH},
};

/// Longest time for the download and the installation.
const LIMIT: Duration = Duration::from_secs(30 * 60);
const PREPARED: &str = "prepared";

impl Helper {
    /// Install the present stable Rust, with rustup, into the home that every job starts
    /// from. No other helper is running, so users without a job are free. After an error
    /// the old tools are still there.
    pub(crate) fn install_rust(&self) -> Result<()> {
        let name = self.free_user()?;
        self.begin(
            &mut lock(&self.state),
            Work::Prepare(name.clone()),
            Stage::Preparing,
        )?;
        let installed = self.install_rust_as(&name);
        self.finish(&name, &Stage::Preparing, Stage::Cleaning, None);
        self.run(Work::Clean(name));
        installed?;
        // These homes have the old tools. The supervisor asks for new ones.
        let state = lock(&self.state);
        let users = state.record.users.iter();
        let old = users.filter(|(_, entry)| matches!(entry.stage, Stage::Ready(_)));
        let old: Vec<_> = old.map(|(name, _)| name.clone()).collect();
        drop(state);
        for name in old {
            if let Some(work) = self.clean(&name)? {
                self.run(work);
            }
        }
        Ok(())
    }

    /// A user without a job, best one without a home.
    fn free_user(&self) -> Result<String> {
        let state = lock(&self.state);
        let users = || state.record.users.iter();
        let empty = users().find(|(_, entry)| entry.stage == Stage::Empty);
        let ready = || users().find(|(_, entry)| matches!(entry.stage, Stage::Ready(_)));
        if let Some((name, _)) = empty.or_else(ready) {
            return Ok(name.clone());
        }
        let message = if state.record.users.is_empty() {
            "a job user installs Rust, and there is none; connect an organization and run \
             `sudo xqua machine setup` first"
        } else {
            "a job user installs Rust, and all of them have a job; try again later"
        };
        Err(Error::operational("machine.no_free_user", message))
    }

    fn install_rust_as(&self, name: &str) -> Result<()> {
        let failed = |error| Error::from_io("machine.home", error);
        let (id, _) = self.id(name)?;
        let mac = self.mac();
        mac.check_user(name, id)?;
        mac.stop(name, id)?;
        mac.wipe(name, id).map_err(|(_, error)| error)?;
        self.remove_job_files(name)?;
        let users = HeldDir::open(&self.places.users).map_err(failed)?;
        let dir = users.create_dir(OsStr::new(name)).map_err(failed)?;
        dir.create_dir(OsStr::new("tmp")).map_err(failed)?;
        let (user, group) = self.system.owner(id);
        users
            .set_owner(OsStr::new(name), user, group)
            .map_err(failed)?;
        let home = self.places.home(name);
        let output = mac.run(Call {
            program: SH,
            args: &["-s"],
            user: Some(id),
            input: &script(&home),
            limit: LIMIT,
        })?;
        if output.code != Some(0) {
            let lines: Vec<_> = output.stderr.trim().lines().collect();
            let last = lines[lines.len().saturating_sub(5)..].join("\n");
            let message = format!("Rust could not be installed: {last}");
            return Err(Error::operational("machine.tool_install", message));
        }
        // From here on nobody changes the home while root reads it.
        mac.stop(name, id)?;
        self.publish(&home, user)
    }

    /// Make the tools in `home` those of all jobs.
    fn publish(&self, home: &Path, owner: u32) -> Result<()> {
        let failed = |error| Error::from_io("machine.tool_install", error);
        let _one = lock(&self.copying);
        let state = HeldDir::open(&self.places.state).map_err(failed)?;
        let [present, new, old] = ["", ".new", ".old"].map(|end| format!("{PREPARED}{end}"));
        let [present, new, old] = [&present, &new, &old].map(OsStr::new);
        let result = state
            .remove_tree(new)
            .and_then(|()| state.create_dir(new))
            .and_then(|to| publish_tools(home, &to, owner))
            .and_then(|()| state.remove_tree(old))
            .and_then(|()| state.replace(present, old))
            .and_then(|()| state.replace(new, present));
        for name in [new, old] {
            let _ = state.remove_tree(name);
        }
        result.map_err(failed)
    }
}

/// Downloads rustup from the address in its documentation and lets it install. The
/// documentation of Rust stays out, because every job copies all of this.
fn script(home: &Path) -> String {
    let chip = std::env::consts::ARCH;
    // It is made of the folder of all homes and a system name, so it has no quote.
    let home = home.display();
    format!(
        "set -eu
umask 022
export HOME='{home}' TMPDIR='{home}/tmp'
cd \"$HOME\"
/usr/bin/curl --proto '=https' --tlsv1.2 -fsSL -o tmp/rustup-init \
https://static.rust-lang.org/rustup/dist/{chip}-apple-darwin/rustup-init
/bin/chmod 700 tmp/rustup-init
./tmp/rustup-init -y --no-modify-path --default-toolchain stable --profile minimal \
--component clippy --component rustfmt
"
    )
}
