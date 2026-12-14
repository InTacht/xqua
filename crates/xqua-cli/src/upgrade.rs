//! `xqua upgrade`: replace this CLI with the latest published build.

use std::{fs, io::Read, path::Path};

use anyhow::{Context, bail};
use flate2::read::GzDecoder;
use semver::Version;

use crate::releases::{self, Client};

/// Run `xqua upgrade`. A failure is operational (exit 2) and carries a code:
/// `upgrade.no_release` when nothing is published yet, else `upgrade.failed`.
pub fn run(allow_major: bool) -> xqua_os::Result<()> {
    upgrade(allow_major).map_err(|error| {
        let code = match error.downcast_ref::<releases::NoRelease>() {
            Some(_) => "upgrade.no_release",
            None => "upgrade.failed",
        };
        xqua_os::Error::operational(code, format!("{error:#}"))
    })
}

fn upgrade(allow_major: bool) -> anyhow::Result<()> {
    let client = Client::new();
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let latest = client.latest_version()?;
    let plan = plan(&current, &latest, allow_major, &client)?;
    if let Some(newer) = &plan.newer {
        println!(
            "xqua {newer} is available but not compatible with {current}; install it with `xqua upgrade --major`."
        );
    }
    match plan.install {
        Some(target) => upgrade_cli(&client, &target)?,
        None if current > latest => println!(
            "this CLI is {current}, which is newer than the latest release ({latest}). Not downgrading the CLI."
        ),
        None => println!("CLI is already {current}"),
    }
    Ok(())
}

/// What `xqua upgrade` does: the version to install, if any, and a newer
/// release it leaves alone because it is not compatible.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    install: Option<Version>,
    newer: Option<Version>,
}

/// Upgrades follow the Cargo caret rule: the newest compatible production
/// release replaces this CLI, and anything incompatible waits for `--major`,
/// which installs the newest production release whatever it breaks.
/// Prereleases are never chosen; `versions` and `/releases/latest` both skip
/// them.
fn plan(
    current: &Version,
    latest: &Version,
    allow_major: bool,
    client: &Client,
) -> anyhow::Result<Plan> {
    let mut published = client.versions()?;
    published.push(latest.clone());
    let newer_than = |best: Option<Version>| best.filter(|version| version > current);
    let newest = newer_than(published.iter().max().cloned());
    if allow_major {
        return Ok(Plan {
            install: newest,
            newer: None,
        });
    }
    let install = newer_than(
        published
            .iter()
            .filter(|version| compatible(current, version))
            .max()
            .cloned(),
    );
    let newer = newest.filter(|version| !compatible(current, version));
    Ok(Plan { install, newer })
}

/// Whether `candidate` is a compatible upgrade target for `current` under
/// the Cargo caret rule: the same major from 1.0.0, the same 0.y for 0.y.z
/// with y >= 1, and only the same version for 0.0.z. A prerelease is never
/// compatible.
fn compatible(current: &Version, candidate: &Version) -> bool {
    candidate.pre.is_empty()
        && candidate.major == current.major
        && match (current.major, current.minor) {
            (0, 0) => candidate.minor == 0 && candidate.patch == current.patch,
            (0, minor) => candidate.minor == minor,
            _ => true,
        }
}

fn upgrade_cli(client: &Client, version: &Version) -> anyhow::Result<()> {
    let triple = releases::host_triple()?;
    let archive = releases::archive_name()?;
    let sha = client.sha256(version, &archive)?;
    let tar_path = std::env::temp_dir().join(format!("xqua-{version}-{triple}.tar.gz"));
    client.download(&client.asset_url(version, &archive), &tar_path, &sha)?;
    let exe = std::env::current_exe().context("locating this xqua binary")?;
    let dest_dir = exe.parent().context("xqua binary has no directory")?;
    let name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .context("xqua binary has no file name")?
        .to_owned();
    replace_cli_dir(&tar_path, dest_dir, &name, &exe)?;
    let _ = fs::remove_file(&tar_path);
    println!("CLI updated to {version}");
    Ok(())
}

/// Extract `xqua` from the release tarball into `dest_dir`, replacing
/// `current_exe` last so a failure leaves the old CLI.
fn replace_cli_dir(
    tar_gz: &Path,
    dest_dir: &Path,
    exe_name: &str,
    current_exe: &Path,
) -> anyhow::Result<()> {
    let file = fs::File::open(tar_gz)?;
    let mut archive = tar::Archive::new(GzDecoder::new(file));
    let staging = dest_dir.join(".xqua-upgrade");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let Some(name) = cli_entry_name(&path) else {
            continue;
        };
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        let out = staging.join(name);
        fs::write(&out, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&out)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&out, perms)?;
        }
    }

    let staged_exe = staging.join(exe_name);
    if !staged_exe.is_file() {
        bail!("the release tarball has no {exe_name} binary");
    }

    #[cfg(not(windows))]
    {
        let backup = current_exe.with_extension("old");
        let _ = fs::remove_file(&backup);
        fs::rename(current_exe, &backup)
            .with_context(|| format!("replacing {}", current_exe.display()))?;
        if let Err(err) = fs::rename(&staged_exe, current_exe) {
            let _ = fs::rename(&backup, current_exe);
            bail!("installing the new CLI failed ({err}); the previous binary was restored");
        }
        let _ = fs::remove_file(&backup);
    }
    #[cfg(windows)]
    {
        replace_windows_exe(&staged_exe, current_exe)?;
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

fn cli_entry_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    if !matches!(name, "xqua" | "xqua.exe") {
        return None;
    }
    let depth = path.components().count();
    if depth == 1 || (depth == 2 && path.starts_with("bin")) {
        Some(name)
    } else {
        None
    }
}

#[cfg(windows)]
fn replace_windows_exe(staged: &Path, current: &Path) -> anyhow::Result<()> {
    let primary = current.with_extension("old.exe");
    let _ = fs::remove_file(&primary);
    let backup = if !primary.exists() {
        primary
    } else {
        let pid_backup = current.with_extension(format!("{}.old.exe", std::process::id()));
        let _ = fs::remove_file(&pid_backup);
        pid_backup
    };
    fs::rename(current, &backup).with_context(|| format!("replacing {}", current.display()))?;
    if let Err(err) = fs::rename(staged, current) {
        let _ = fs::rename(&backup, current);
        bail!("installing the new CLI failed ({err}); the previous binary was restored");
    }
    let _ = fs::remove_file(&backup);
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::Digest as _;

    use super::*;
    use crate::releases::fixture::{Fixture, Reply};

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    /// A release channel whose feed lists `tags`; `latest` is what
    /// `/releases/latest` redirects to.
    fn channel(latest: &str, tags: &[&str]) -> Fixture {
        let entries: String = tags
            .iter()
            .map(|tag| {
                format!(
                    "<entry><link href=\"https://github.test/InTacht/xqua/releases/tag/{tag}\"/></entry>\n"
                )
            })
            .collect();
        Fixture::start([
            (
                "/releases/latest".to_string(),
                Reply::redirect(&format!(
                    "https://github.test/InTacht/xqua/releases/tag/{latest}"
                )),
            ),
            (
                "/releases.atom".to_string(),
                Reply::ok(format!(
                    "<feed><title>Release notes</title>\n{entries}</feed>"
                )),
            ),
        ])
    }

    fn plan_for(current: &str, latest: &str, tags: &[&str], allow_major: bool) -> Plan {
        let fixture = channel(latest, tags);
        let client = fixture.client();
        let latest = client.latest_version().unwrap();
        plan(&v(current), &latest, allow_major, &client).unwrap()
    }

    #[test]
    fn a_zero_minor_upgrades_inside_its_minor_and_notes_the_next() {
        assert_eq!(
            plan_for("0.1.0", "v0.2.0", &["v0.2.0", "v0.1.3", "v0.1.0"], false),
            Plan {
                install: Some(v("0.1.3")),
                newer: Some(v("0.2.0")),
            }
        );
    }

    #[test]
    fn a_major_upgrades_inside_its_major() {
        assert_eq!(
            plan_for("1.2.0", "v2.0.0", &["v2.0.0", "v1.9.0", "v1.2.0"], false),
            Plan {
                install: Some(v("1.9.0")),
                newer: Some(v("2.0.0")),
            }
        );
    }

    #[test]
    fn a_zero_zero_version_never_upgrades_on_its_own() {
        assert_eq!(
            plan_for("0.0.1", "v0.0.2", &["v0.0.2", "v0.0.1"], false),
            Plan {
                install: None,
                newer: Some(v("0.0.2")),
            }
        );
    }

    #[test]
    fn a_prerelease_is_ignored() {
        assert_eq!(
            plan_for(
                "0.1.0",
                "v0.1.1",
                &["v0.1.2-rc.1", "v0.1.1", "v0.1.0"],
                false
            ),
            Plan {
                install: Some(v("0.1.1")),
                newer: None,
            }
        );
        assert!(!compatible(&v("0.1.0"), &v("0.1.2-rc.1")));
    }

    #[test]
    fn major_crosses_a_breaking_boundary() {
        assert_eq!(
            plan_for("0.1.0", "v0.2.0", &["v0.2.0", "v0.1.3", "v0.1.0"], true),
            Plan {
                install: Some(v("0.2.0")),
                newer: None,
            }
        );
        assert_eq!(
            plan_for("1.2.0", "v2.0.0", &["v2.0.0", "v1.9.0"], true).install,
            Some(v("2.0.0"))
        );
    }

    #[test]
    fn an_up_to_date_cli_stays() {
        assert_eq!(
            plan_for("0.1.3", "v0.1.3", &["v0.1.3", "v0.1.0"], false),
            Plan {
                install: None,
                newer: None,
            }
        );
    }

    #[test]
    fn a_pinned_version_downloads_and_installs() {
        let archive = releases::archive_name().unwrap();
        let exe_name = if cfg!(windows) { "xqua.exe" } else { "xqua" };
        let version = Version::new(0, 3, 0);
        let bytes = tarball_bytes(&[
            (exe_name, b"new"),
            ("LICENSE", b"license"),
            ("THIRD_PARTY_NOTICES.md", b"notices"),
        ]);
        let sums = format!("{}  {archive}\n", hex::encode(sha2::Sha256::digest(&bytes)));
        let fixture = Fixture::start([
            (
                "/releases/download/v0.3.0/SHA256SUMS".to_string(),
                Reply::ok(sums),
            ),
            (
                format!("/releases/download/v0.3.0/{archive}"),
                Reply::ok(&bytes),
            ),
        ]);
        let client = fixture.client();
        let dir = std::env::temp_dir().join(format!("xqua-install-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(exe_name);
        fs::write(&exe, b"old").unwrap();
        let tar_path = dir.join("release.tar.gz");
        client
            .download(
                &client.asset_url(&version, &archive),
                &tar_path,
                &client.sha256(&version, &archive).unwrap(),
            )
            .unwrap();
        replace_cli_dir(&tar_path, &dir, exe_name, &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert!(!dir.join("LICENSE").exists());
        assert!(!dir.join("THIRD_PARTY_NOTICES.md").exists());
        assert!(!dir.join(".xqua-upgrade").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn tarball_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, *bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn an_archive_keeps_only_the_cli() {
        let dir = std::env::temp_dir().join(format!("xqua-extract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe_name = if cfg!(windows) { "xqua.exe" } else { "xqua" };
        let tar_path = dir.join("release.tar.gz");
        fs::write(
            &tar_path,
            tarball_bytes(&[
                (&format!("bin/{exe_name}"), b"new"),
                ("bin/doc", b"skip"),
                ("bin/agent", b"skip"),
                (&format!("nested/dir/{exe_name}"), b"skip"),
            ]),
        )
        .unwrap();
        let exe = dir.join(exe_name);
        fs::write(&exe, b"old").unwrap();
        replace_cli_dir(&tar_path, &dir, exe_name, &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert!(!dir.join("doc").exists());
        assert!(!dir.join("agent").exists());
        assert!(!dir.join(".xqua-upgrade").exists());
        assert!(!dir.join("xqua.old").exists());
        assert!(!dir.join("xqua.old.exe").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(windows)]
    fn windows_replace_works_over_open_exe_and_stale_old_exe() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!("xqua-win-replace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("xqua.exe");
        let stale_old = dir.join("xqua.old.exe");
        let staged = dir.join("xqua.staged.exe");
        fs::write(&exe, b"old-running").unwrap();
        fs::write(&stale_old, b"still-locked").unwrap();
        fs::write(&staged, b"new-binary").unwrap();

        // Simulate Windows image mapping (FILE_SHARE_READ | FILE_SHARE_DELETE) on current exe
        // and non-deletable stale old.exe (FILE_SHARE_READ only).
        let _running_exe = fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 4)
            .open(&exe)
            .unwrap();
        let locked_old = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&stale_old)
            .unwrap();

        replace_windows_exe(&staged, &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new-binary");
        assert!(stale_old.exists());
        assert!(
            !dir.join(format!("xqua.{}.old.exe", std::process::id()))
                .exists()
                || fs::read(dir.join(format!("xqua.{}.old.exe", std::process::id()))).unwrap()
                    == b"old-running"
        );
        drop(locked_old);
        drop(_running_exe);
        let _ = fs::remove_dir_all(&dir);
    }
}
