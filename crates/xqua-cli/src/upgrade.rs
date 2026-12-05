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
    let target = match choose(&current, &latest, allow_major, &client)? {
        Choice::Upgrade(version) => version,
        Choice::MajorBlocked(blocked) => {
            println!(
                "xqua {blocked} is a new major. This CLI stays on {current} (major {major}).",
                major = current.major
            );
            println!("Breaking upgrades are opt-in: xqua upgrade --major");
            match same_major(&current, &client)? {
                Some(version) if version > current => version,
                _ => {
                    println!("CLI is already {current}");
                    return Ok(());
                }
            }
        }
    };

    if target > current {
        upgrade_cli(&client, &target)?;
    } else if target < current {
        println!(
            "this CLI is {current}, which is newer than the latest release ({latest}). Not downgrading the CLI."
        );
    } else {
        println!("CLI is already {current}");
    }
    Ok(())
}

/// Patch and minor move automatically inside the same major. A new major
/// (0.x to 1.0, or 1.x to 2.0) waits for `--major`. Major stays 0 until
/// then.
#[derive(Debug, PartialEq, Eq)]
enum Choice {
    Upgrade(Version),
    MajorBlocked(Version),
}

fn choose(
    current: &Version,
    latest: &Version,
    allow_major: bool,
    client: &Client,
) -> anyhow::Result<Choice> {
    if latest.major != current.major && !allow_major {
        return Ok(Choice::MajorBlocked(latest.clone()));
    }
    if latest.major == current.major {
        // A newer release in the same major may exist even when the latest
        // overall is a new major; take the newest of this major.
        if let Some(version) = same_major(current, client)?
            && version > *latest
        {
            return Ok(Choice::Upgrade(version));
        }
    }
    Ok(Choice::Upgrade(latest.clone()))
}

/// The newest published release in the same major as `current`, if any.
fn same_major(current: &Version, client: &Client) -> anyhow::Result<Option<Version>> {
    Ok(client
        .versions()?
        .into_iter()
        .filter(|version| version.major == current.major)
        .max())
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

/// Extract `xqua` (and `agent`, when present) from the release tarball into
/// `dest_dir`, replacing `current_exe` last so a failure leaves the old CLI.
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

    install_sibling(&staging, dest_dir, "agent");
    install_sibling(&staging, dest_dir, "agent.exe");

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
        schedule_windows_replace(&staged_exe, current_exe)?;
    }
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

fn install_sibling(staging: &Path, dest_dir: &Path, name: &str) {
    let from = staging.join(name);
    if from.is_file() {
        let dest = dest_dir.join(name);
        let _ = fs::remove_file(&dest);
        let _ = fs::rename(&from, dest);
    }
}

fn cli_entry_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    if !matches!(name, "xqua" | "xqua.exe" | "agent" | "agent.exe") {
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
fn schedule_windows_replace(staged: &Path, current: &Path) -> anyhow::Result<()> {
    use std::process::Command;
    let pending = current.with_extension("new.exe");
    fs::copy(staged, &pending)?;
    let script = format!(
        "ping 127.0.0.1 -n 3 >NUL & move /Y \"{}\" \"{}\"",
        pending.display(),
        current.display()
    );
    Command::new("cmd")
        .args(["/C", &script])
        .spawn()
        .context("scheduling the Windows CLI replace")?;
    println!(
        "the new CLI will replace {} in a few seconds",
        current.display()
    );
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

    fn feed() -> &'static str {
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <feed xmlns=\"http://www.w3.org/2005/Atom\">\n\
         <title>Release notes from xqua</title>\n\
         <entry><title>xqua v1.0.0</title>\
         <link href=\"https://github.test/InTacht/xqua/releases/tag/v1.0.0\"/></entry>\n\
         <entry><title>xqua v0.3.0</title>\
         <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.3.0\"/></entry>\n\
         <entry><title>xqua v0.2.0</title>\
         <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.2.0\"/></entry>\n\
         <entry><title>xqua v0.1.1</title>\
         <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.1.1\"/></entry>\n\
         </feed>\n"
    }

    fn channel() -> Fixture {
        Fixture::start([
            (
                "/releases/latest",
                Reply::redirect("https://github.test/InTacht/xqua/releases/tag/v1.0.0"),
            ),
            ("/releases.atom", Reply::ok(feed())),
        ])
    }

    #[test]
    fn the_same_major_choice_reads_the_feed() {
        let fixture = channel();
        let client = fixture.client();
        assert_eq!(client.latest_version().unwrap(), v("1.0.0"));
        assert_eq!(same_major(&v("0.2.0"), &client).unwrap(), Some(v("0.3.0")));
        assert_eq!(
            choose(&v("0.2.0"), &v("1.0.0"), false, &client).unwrap(),
            Choice::MajorBlocked(v("1.0.0"))
        );
        assert_eq!(
            choose(&v("0.2.0"), &v("0.3.0"), false, &client).unwrap(),
            Choice::Upgrade(v("0.3.0"))
        );
    }

    #[test]
    fn a_patch_release_upgrades_inside_the_major() {
        let feed = "<feed><title>Release notes</title>\
            <entry><link href=\"https://github.test/InTacht/xqua/releases/tag/v0.1.1\"/></entry>\
            <entry><link href=\"https://github.test/InTacht/xqua/releases/tag/v0.1.0\"/></entry></feed>";
        let fixture = Fixture::start([
            (
                "/releases/latest",
                Reply::redirect("https://github.test/InTacht/xqua/releases/tag/v0.1.1"),
            ),
            ("/releases.atom", Reply::ok(feed)),
        ]);
        let client = fixture.client();
        assert_eq!(same_major(&v("0.1.0"), &client).unwrap(), Some(v("0.1.1")));
        assert_eq!(
            choose(&v("0.1.0"), &v("0.1.1"), false, &client).unwrap(),
            Choice::Upgrade(v("0.1.1"))
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn a_pinned_version_downloads_and_installs() {
        let archive = releases::archive_name().unwrap();
        let version = Version::new(0, 3, 0);
        let bytes = tarball_bytes(&[("bin/xqua", b"new"), ("bin/agent", b"helper")]);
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
        let exe = dir.join("xqua");
        fs::write(&exe, b"old").unwrap();
        let tar_path = dir.join("release.tar.gz");
        client
            .download(
                &client.asset_url(&version, &archive),
                &tar_path,
                &client.sha256(&version, &archive).unwrap(),
            )
            .unwrap();
        replace_cli_dir(&tar_path, &dir, "xqua", &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert_eq!(fs::read(dir.join("agent")).unwrap(), b"helper");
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
    #[cfg(not(windows))]
    fn an_archive_keeps_only_the_cli_and_agent() {
        let dir = std::env::temp_dir().join(format!("xqua-extract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let tar_path = dir.join("release.tar.gz");
        fs::write(
            &tar_path,
            tarball_bytes(&[
                ("bin/xqua", b"new"),
                ("bin/doc", b"skip"),
                ("nested/dir/xqua", b"skip"),
            ]),
        )
        .unwrap();
        let exe = dir.join("xqua");
        fs::write(&exe, b"old").unwrap();
        replace_cli_dir(&tar_path, &dir, "xqua", &exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        assert!(!dir.join("doc").exists());
        assert!(!dir.join(".xqua-upgrade").exists());
        assert!(!dir.join("xqua.old").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_major_is_opt_in() {
        let client = Client::with_base("http://127.0.0.1:1");
        assert_eq!(
            choose(&v("0.9.0"), &v("1.0.0"), false, &client).unwrap(),
            Choice::MajorBlocked(v("1.0.0"))
        );
        assert_eq!(
            choose(&v("0.9.0"), &v("1.0.0"), true, &client).unwrap(),
            Choice::Upgrade(v("1.0.0"))
        );
        assert_eq!(
            choose(&v("1.4.2"), &v("2.0.0"), false, &client).unwrap(),
            Choice::MajorBlocked(v("2.0.0"))
        );
    }
}
