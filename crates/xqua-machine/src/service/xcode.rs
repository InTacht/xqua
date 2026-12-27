//! Adding a version of Xcode from the file that Apple offers for download.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Serialize;
use xqua_os::{EntryKind, Error, HeldDir, Result, ToolOutput};

use super::Service;
use crate::macos::{CHMOD, CHOWN, CODESIGN, Call, ENV, Mac, PKGUTIL, PLUTIL, SH, SPCTL, done};

/// Longest time for one step. Unpacking takes the longest.
const LIMIT: Duration = Duration::from_secs(60 * 60);
/// Where a new version stays until it is checked. No runner looks at this name.
const NEW: &str = ".xqua-new-xcode";
/// What the signature of Apple's own Xcode says.
const RULE: &str = "-R=anchor apple and identifier \"com.apple.dt.Xcode\"";

/// A version of Xcode that jobs can use now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AddedXcode {
    pub version: String,
    pub app: PathBuf,
    /// Installed versions that do not work any more. All versions share a part of their
    /// files, which a new one can replace.
    pub broken: Vec<String>,
}

impl Service {
    /// Install the Xcode in `file`, a `.xip` archive. The administrator has accepted
    /// Apple's license. Nothing changes if the archive or the app in it is not signed by
    /// Apple.
    pub fn add_xcode(&self, file: &Path) -> Result<AddedXcode> {
        self.check_set_up()?;
        let name = file.to_str().filter(|name| {
            file.is_absolute() && name.ends_with(".xip") && std::fs::metadata(file).is_ok()
        });
        let name = name.ok_or_else(|| {
            bad_xcode("the file must be the .xip archive with Xcode from developer.apple.com")
        })?;
        let mac = self.mac();
        let signature = mac.slow(PKGUTIL, &["--check-signature", name])?;
        // Archives of other developers have a longer text here.
        let signed = |line: &str| line.trim() == "Status: signed Apple Software";
        if signature.code != Some(0) || !signature.stdout.lines().any(signed) {
            return Err(not_from_apple(&file.display().to_string()));
        }
        let apps = HeldDir::open(&self.places.applications).map_err(failed)?;
        apps.remove_tree(OsStr::new(NEW)).map_err(failed)?;
        let dir = apps.create_dir(OsStr::new(NEW)).map_err(failed)?;
        let added = self.check_xcode(&mac, name, &apps, &dir);
        // Also what is left after an error.
        let removed = apps.remove_tree(OsStr::new(NEW)).map_err(failed);
        let (version, app) = added?;
        removed?;
        let mut broken = Vec::new();
        for xcode in self.places.xcodes().map_err(failed)? {
            let args = ["-checkFirstLaunchStatus"];
            if xcodebuild(&mac, &xcode.app, &args)?.code != Some(0) {
                broken.push(xcode.version);
            }
        }
        Ok(AddedXcode {
            version,
            app,
            broken,
        })
    }

    /// Unpack `file` in `dir`, check the app, and move it to its place.
    fn check_xcode(
        &self,
        mac: &Mac<'_>,
        file: &str,
        apps: &HeldDir,
        dir: &HeldDir,
    ) -> Result<(String, PathBuf)> {
        let place = dir.path().display().to_string();
        // `xip` unpacks into the folder that it runs in.
        let script = "cd \"$0\" && exec /usr/bin/xip --expand \"$1\"";
        done("xip", mac.slow(SH, &["-c", script, &place, file])?)?;
        let entries = dir.entries().map_err(failed)?;
        let is_app = |name: &str| name.ends_with(".app");
        let mut found = entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Dir && is_app(&entry.name));
        let (Some(app), None) = (found.next(), found.next()) else {
            return Err(bad_xcode("the archive does not have exactly one app"));
        };
        let path = dir.path().join(&app.name);
        let text = path.display().to_string();
        // The archive could have changed since its check. This is what jobs will run.
        for (program, args) in [
            (CODESIGN, &["--verify", "--strict", RULE, &text][..]),
            (SPCTL, &["--assess", "--type", "execute", &text]),
        ] {
            if mac.slow(program, args)?.code != Some(0) {
                return Err(not_from_apple(&text));
            }
        }
        let version = self.version_of(mac, &path)?;
        let name = format!("Xcode-{version}.app");
        let there = apps.entries().map_err(failed)?;
        if there.iter().any(|entry| entry.name == name) {
            let message = format!("{} exists already", apps.path().join(name).display());
            return Err(Error::operational("machine.tool_exists", message));
        }
        // Jobs of all organizations use it.
        done(CHOWN, mac.slow(CHOWN, &["-R", "root:wheel", &text])?)?;
        done(CHMOD, mac.slow(CHMOD, &["-R", "go-w", &text])?)?;
        for args in [&["-license", "accept"][..], &["-runFirstLaunch"]] {
            done("xcodebuild", xcodebuild(mac, &path, args)?)?;
        }
        let moved = std::fs::rename(&path, apps.path().join(&name));
        moved.map_err(failed)?;
        Ok((version, apps.path().join(name)))
    }

    fn version_of(&self, mac: &Mac<'_>, app: &Path) -> Result<String> {
        let list = app.join("Contents/version.plist").display().to_string();
        let key = "CFBundleShortVersionString";
        let args = ["-extract", key, "raw", "-o", "-", &list];
        let version = done(PLUTIL, mac.slow(PLUTIL, &args)?)?.stdout;
        let version = version.trim();
        // It becomes a part of a path.
        let number = |part: &str| part.parse::<u32>().is_ok();
        if !version.split('.').all(number) {
            return Err(bad_xcode("the version of the app is not a number"));
        }
        Ok(version.to_string())
    }
}

impl Mac<'_> {
    /// Run a program as root that can take long.
    fn slow(&self, program: &'static str, args: &[&str]) -> Result<ToolOutput> {
        self.run(Call {
            program,
            args,
            user: None,
            input: "",
            limit: LIMIT,
            interrupt: false,
        })
    }
}

/// Run `xcodebuild` of the version `app`.
fn xcodebuild(mac: &Mac<'_>, app: &Path, args: &[&str]) -> Result<ToolOutput> {
    let variable = format!("DEVELOPER_DIR={}/Contents/Developer", app.display());
    let args = [&[variable.as_str(), "/usr/bin/xcodebuild"], args].concat();
    mac.slow(ENV, &args)
}

fn failed(error: std::io::Error) -> Error {
    Error::from_io("machine.tool_install", error)
}

fn bad_xcode(message: &str) -> Error {
    Error::usage("machine.bad_xcode", message)
}

fn not_from_apple(what: &str) -> Error {
    let message = format!("{what} is not signed by Apple, or was changed");
    Error::operational("machine.not_from_apple", message)
}
