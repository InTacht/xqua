//! Installing Rust for all jobs. rustup is a program from the internet that changes a
//! home folder, so a job user runs it in a new home, and the helper then publishes the
//! result. Neither root nor the supervisor runs it.

use std::{ffi::OsStr, io, path::Path, time::Duration};

use xqua_os::{Error, HeldDir, Result};

use super::{Helper, Stage, Work, lock};
use crate::{
    cache::publish_tools,
    macos::{Call, SH},
};

/// Longest time for the download and the installation.
const LIMIT: Duration = Duration::from_secs(30 * 60);
const PREPARED: &str = "prepared";
const NEW: &str = "prepared.new";
const OLD: &str = "prepared.old";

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
            user: Some((name, id)),
            input: &script(&home),
            limit: LIMIT,
            interrupt: true,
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
        let new = OsStr::new(NEW);
        let result = restore(&state)
            .and_then(|()| state.remove_tree(new))
            .and_then(|()| state.create_dir(new))
            .and_then(|to| publish_tools(home, &to, owner))
            .and_then(|()| swap(&state));
        let _ = state.remove_tree(new);
        result.map_err(failed)
    }
}

/// Put the new tools in the place of the present ones. After an error the present ones
/// are still there.
fn swap(state: &HeldDir) -> io::Result<()> {
    let [present, new, old] = [PREPARED, NEW, OLD].map(OsStr::new);
    state.remove_tree(old)?;
    state.replace(present, old)?;
    if let Err(error) = state.replace(new, present) {
        state.replace(old, present)?;
        return Err(error);
    }
    state.remove_tree(old)
}

/// Go back to the old tools if this program ended in the middle of [`swap`].
pub(super) fn restore(state: &HeldDir) -> io::Result<()> {
    let entries = state.entries()?;
    let has = |name| entries.iter().any(|entry| entry.name == name);
    if has(OLD) && !has(PREPARED) {
        return state.replace(OsStr::new(OLD), OsStr::new(PREPARED));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_tools_come_back_when_the_new_ones_cannot_take_their_place() {
        let dir = std::fs::canonicalize(xqua_test_support::scratch("rust-swap")).expect("dir");
        let state = HeldDir::open(&dir).expect("open");
        let tool = |name: &str| std::fs::read_to_string(dir.join(name).join("tool")).ok();
        let put = |name: &str, text: &str| {
            std::fs::create_dir(dir.join(name)).expect("dir");
            std::fs::write(dir.join(name).join("tool"), text).expect("tool");
        };
        put(PREPARED, "present");
        swap(&state).expect_err("there are no new ones");
        assert_eq!(tool(PREPARED).as_deref(), Some("present"));
        put(NEW, "new");
        swap(&state).expect("swap");
        assert_eq!(tool(PREPARED).as_deref(), Some("new"));
        assert_eq!(tool(OLD), None);
        // The program ended between the two steps.
        std::fs::rename(dir.join(PREPARED), dir.join(OLD)).expect("rename");
        restore(&state).expect("restore");
        assert_eq!(tool(PREPARED).as_deref(), Some("new"));
        restore(&state).expect("nothing to do");
    }
}
