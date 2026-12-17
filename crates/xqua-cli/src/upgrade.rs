//! `xqua upgrade`: replace this CLI with a published build.
//!
//! With no `--version`, the newest compatible release is chosen (caret rule).
//! `--version <VER>` installs that tag exactly, including an older release.

use std::{fs, io::Read, path::Path};

use anyhow::{Context, bail};
use flate2::read::GzDecoder;
use semver::Version;
use serde_json::json;

use crate::{
    output::Output,
    releases::{self, Client},
};

/// A `--version` value that is not semver. Exit 2 `upgrade.invalid_version`.
#[derive(Debug)]
struct InvalidVersion {
    raw: String,
}

impl std::fmt::Display for InvalidVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid version '{}'; expected semver such as 0.5.2 or v0.5.2",
            self.raw
        )
    }
}

impl std::error::Error for InvalidVersion {}

/// `--version` and `--major` were both set. Exit 2 `upgrade.conflict`.
#[derive(Debug)]
struct VersionConflict;

impl std::fmt::Display for VersionConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "`--version` pins one release, including a downgrade, so it cannot be combined with `--major`"
        )
    }
}

impl std::error::Error for VersionConflict {}

/// Run `xqua upgrade`. A failure is operational (exit 2) and carries a code:
/// `upgrade.no_release` when nothing is published yet, `upgrade.invalid_version`
/// when `--version` is not semver, `upgrade.conflict` when `--version` is
/// combined with `--major`, else `upgrade.failed`.
pub fn run(allow_major: bool, pinned: Option<&str>) -> xqua_os::Result<Output> {
    upgrade(allow_major, pinned).map_err(|error| {
        let code = if error.downcast_ref::<releases::NoRelease>().is_some() {
            "upgrade.no_release"
        } else if error.downcast_ref::<InvalidVersion>().is_some() {
            "upgrade.invalid_version"
        } else if error.downcast_ref::<VersionConflict>().is_some() {
            "upgrade.conflict"
        } else {
            "upgrade.failed"
        };
        xqua_os::Error::operational(code, format!("{error:#}"))
    })
}

fn upgrade(allow_major: bool, pinned_raw: Option<&str>) -> anyhow::Result<Output> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    if let Some(raw) = pinned_raw {
        let target = parse_pinned(raw)?;
        let pinned = plan_pinned(&current, &target, allow_major)?;
        if let Some(install) = &pinned.install {
            let client = Client::new();
            confirm_release_tag(&client, install)?;
            upgrade_cli(&client, install)?;
        }
        return Ok(pinned_output(&current, &target, pinned.action));
    }
    let client = Client::new();
    let latest = client.latest_version()?;
    let plan = plan(&current, &latest, allow_major, &client)?;
    if let Some(target) = &plan.install {
        upgrade_cli(&client, target)?;
    }
    Ok(caret_output(&current, &latest, &plan))
}

/// Parse `0.5.2` or `v0.5.2` into a semver [`Version`].
///
/// The returned version, not the raw string, is the only token placed in a
/// release URL. `../foo`, `latest`, and an empty string fail here.
fn parse_pinned(raw: &str) -> anyhow::Result<Version> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(InvalidVersion {
            raw: raw.to_string(),
        }
        .into());
    }
    let normalized = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .filter(|rest| !rest.is_empty())
        .unwrap_or(trimmed);
    if !pinned_token_is_safe(normalized) {
        return Err(InvalidVersion {
            raw: raw.to_string(),
        }
        .into());
    }
    Version::parse(normalized).map_err(|_| {
        InvalidVersion {
            raw: raw.to_string(),
        }
        .into()
    })
}

/// Semver tokens are ASCII alphanumerics plus `.`, `-`, and `+`. Anything else
/// (slashes, dots that form `..`, spaces) is rejected before a URL is built.
fn pinned_token_is_safe(token: &str) -> bool {
    !token.is_empty()
        && !token.contains("..")
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}

/// What an explicit `--version` does relative to this CLI.
#[derive(Debug)]
struct PinnedPlan {
    install: Option<Version>,
    action: &'static str,
}

/// An explicit pin installs that release even when it is older or crosses a
/// caret boundary. `--major` is not required and is rejected when combined
/// with the pin. The same version installs nothing.
fn plan_pinned(
    current: &Version,
    target: &Version,
    allow_major: bool,
) -> anyhow::Result<PinnedPlan> {
    if allow_major {
        return Err(VersionConflict.into());
    }
    let action = if target == current {
        "already"
    } else if target > current {
        "upgraded"
    } else {
        "downgraded"
    };
    Ok(PinnedPlan {
        install: (target != current).then(|| target.clone()),
        action,
    })
}

fn pinned_output(current: &Version, target: &Version, action: &str) -> Output {
    let human = match action {
        "already" => format!("already at {target}"),
        "downgraded" => format!("downgraded {current} to {target}"),
        _ => format!("upgraded {current} to {target}"),
    };
    Output::new(
        json!({
            "action": action,
            "from": current.to_string(),
            "to": target.to_string(),
        }),
        human,
    )
}

fn caret_output(current: &Version, latest: &Version, plan: &Plan) -> Output {
    let mut lines = Vec::new();
    if let Some(newer) = &plan.newer {
        lines.push(incompatible_line(current, newer));
    }
    let (action, to) = match &plan.install {
        Some(target) => {
            lines.push(format!("CLI updated to {target}"));
            ("upgraded", target.to_string())
        }
        None if current > latest => {
            lines.push(format!(
                "this CLI is {current}, which is newer than the latest release ({latest}). Not downgrading the CLI."
            ));
            ("ahead", current.to_string())
        }
        None => {
            lines.push(format!("CLI is already {current}"));
            ("already", current.to_string())
        }
    };
    let boundary = plan.newer.as_ref().map(|_| caret_boundary(current));
    let recipes = plan.newer.as_ref().map(|newer| {
        json!({
            "major": "xqua upgrade --major",
            "version": format!("xqua upgrade --version {newer}"),
        })
    });
    Output::new(
        json!({
            "action": action,
            "from": current.to_string(),
            "to": to,
            "newer": plan.newer.as_ref().map(|version| version.to_string()),
            "boundary": boundary,
            "recipes": recipes,
        }),
        lines.join("\n"),
    )
}

/// Cargo caret boundary for `current`: same `0.y`, same major from 1.0, or the
/// same `0.0.z` version only.
fn caret_boundary(current: &Version) -> &'static str {
    match (current.major, current.minor) {
        (0, 0) => "0.0.z",
        (0, _) => "0.y",
        _ => "major",
    }
}

fn incompatible_line(current: &Version, newer: &Version) -> String {
    let stay = match caret_boundary(current) {
        "0.y" => format!(
            "`xqua upgrade` stays on the {major}.{minor} line (Cargo caret: same 0.y)",
            major = current.major,
            minor = current.minor
        ),
        "major" => format!(
            "`xqua upgrade` stays on major {major} (Cargo caret: same major)",
            major = current.major
        ),
        _ => "`xqua upgrade` does not leave a 0.0.z release (Cargo caret: same version only)"
            .to_string(),
    };
    format!(
        "xqua {newer} is available but not compatible with {current}. {stay}. Install it with `xqua upgrade --major`, or pin it with `xqua upgrade --version {newer}`."
    )
}

/// Fetch the release tag `v<VER>` before downloading it.
///
/// The public GitHub channel reads the REST release-by-tag document at
/// `repos/InTacht/xqua/releases/tags/v<VER>`. A fixture channel serves that
/// same suffix under its own base, `<base>/tags/v<VER>`. The path segment is
/// the parsed semver only.
fn confirm_release_tag(client: &Client, version: &Version) -> anyhow::Result<()> {
    let token = version_path_token(version)?;
    let url = release_tag_url(client, &token)?;
    let body = client
        .get(&url)
        .with_context(|| format!("reading release tag {url}"))?;
    tag_body_matches(&url, &body, &token)
}

fn version_path_token(version: &Version) -> anyhow::Result<String> {
    let token = version.to_string();
    if !pinned_token_is_safe(&token) {
        bail!("refusing to place '{token}' in a release URL");
    }
    Ok(token)
}

fn release_tag_url(client: &Client, token: &str) -> anyhow::Result<String> {
    let asset = client.asset_url(
        &Version::parse(token).context("release token is not semver")?,
        releases::SUMS_FILE,
    );
    let suffix = format!("/download/v{token}/{}", releases::SUMS_FILE);
    let base = asset
        .strip_suffix(&suffix)
        .with_context(|| format!("release asset url has an unexpected shape: {asset}"))?;
    if base == releases::RELEASES_URL.trim_end_matches('/') {
        Ok(format!(
            "https://api.github.com/repos/InTacht/xqua/releases/tags/v{token}"
        ))
    } else {
        Ok(format!("{base}/tags/v{token}"))
    }
}

fn tag_body_matches(url: &str, body: &[u8], token: &str) -> anyhow::Result<()> {
    if !url.contains("api.github.com/repos/InTacht/xqua/releases/tags/") {
        return Ok(());
    }
    let value: serde_json::Value = serde_json::from_slice(body)
        .with_context(|| format!("{url} was not a release document"))?;
    let tag = value
        .get("tag_name")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    let expect = format!("v{token}");
    if tag != expect {
        bail!("{url} names {tag}, not {expect}");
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
    fn a_zero_minor_boundary_names_major_and_version_recipes() {
        let output = caret_output(
            &v("0.7.4"),
            &v("0.8.0"),
            &Plan {
                install: None,
                newer: Some(v("0.8.0")),
            },
        );
        assert_eq!(output.data["action"], "already");
        assert_eq!(output.data["from"], "0.7.4");
        assert_eq!(output.data["to"], "0.7.4");
        assert_eq!(output.data["newer"], "0.8.0");
        assert_eq!(output.data["boundary"], "0.y");
        assert_eq!(output.data["recipes"]["major"], "xqua upgrade --major");
        assert_eq!(
            output.data["recipes"]["version"],
            "xqua upgrade --version 0.8.0"
        );
        assert!(
            output
                .human
                .contains("xqua 0.8.0 is available but not compatible with 0.7.4")
        );
        assert!(output.human.contains("stays on the 0.7 line"));
        assert!(output.human.contains("`xqua upgrade --major`"));
        assert!(output.human.contains("`xqua upgrade --version 0.8.0`"));

        let within = caret_output(
            &v("0.7.0"),
            &v("0.8.0"),
            &Plan {
                install: Some(v("0.7.3")),
                newer: Some(v("0.8.0")),
            },
        );
        assert_eq!(within.data["action"], "upgraded");
        assert_eq!(within.data["to"], "0.7.3");
        assert_eq!(within.data["newer"], "0.8.0");
        assert_eq!(within.data["boundary"], "0.y");
        assert!(within.human.contains("CLI updated to 0.7.3"));
        assert!(within.human.contains("`xqua upgrade --version 0.8.0`"));
    }

    #[test]
    fn other_caret_boundaries_name_the_same_recipes() {
        let major = caret_output(
            &v("1.2.0"),
            &v("2.0.0"),
            &Plan {
                install: Some(v("1.9.0")),
                newer: Some(v("2.0.0")),
            },
        );
        assert_eq!(major.data["boundary"], "major");
        assert!(major.human.contains("stays on major 1"));
        assert_eq!(
            major.data["recipes"]["version"],
            "xqua upgrade --version 2.0.0"
        );

        let patch = caret_output(
            &v("0.0.1"),
            &v("0.0.2"),
            &Plan {
                install: None,
                newer: Some(v("0.0.2")),
            },
        );
        assert_eq!(patch.data["boundary"], "0.0.z");
        assert!(patch.human.contains("0.0.z"));
        assert_eq!(
            patch.data["recipes"]["version"],
            "xqua upgrade --version 0.0.2"
        );

        let current = caret_output(
            &v("0.7.4"),
            &v("0.7.4"),
            &Plan {
                install: None,
                newer: None,
            },
        );
        assert!(current.data["boundary"].is_null());
        assert!(current.data["recipes"].is_null());
        assert_eq!(current.data["newer"], serde_json::Value::Null);
        assert_eq!(current.human, "CLI is already 0.7.4");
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

    #[test]
    fn pinned_versions_normalize_and_reject_junk() {
        assert_eq!(parse_pinned("0.5.2").unwrap(), v("0.5.2"));
        assert_eq!(parse_pinned("v0.5.2").unwrap(), v("0.5.2"));
        assert_eq!(parse_pinned("V0.5.2").unwrap(), v("0.5.2"));
        for raw in [
            "../foo",
            "latest",
            "",
            "   ",
            "v",
            "v../foo",
            "0.5.2/../../etc",
        ] {
            let err = parse_pinned(raw).expect_err(raw);
            assert!(
                err.downcast_ref::<InvalidVersion>().is_some(),
                "{raw} should be upgrade.invalid_version, got {err}"
            );
        }
    }

    #[test]
    fn invalid_pins_are_exit_2_before_any_network() {
        for raw in ["../foo", "latest", ""] {
            let err = run(false, Some(raw)).expect_err(raw);
            assert_eq!(err.code, "upgrade.invalid_version");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn an_explicit_pin_may_downgrade_without_major() {
        let plan = plan_pinned(&v("0.6.0"), &v("0.5.2"), false).unwrap();
        assert_eq!(plan.install, Some(v("0.5.2")));
        assert_eq!(plan.action, "downgraded");
        assert_eq!(
            pinned_output(&v("0.6.0"), &v("0.5.2"), plan.action).human,
            "downgraded 0.6.0 to 0.5.2"
        );
        let across = plan_pinned(&v("0.5.2"), &v("0.6.0"), false).unwrap();
        assert_eq!(across.install, Some(v("0.6.0")));
        assert_eq!(across.action, "upgraded");
        assert_eq!(
            pinned_output(&v("0.5.2"), &v("0.6.0"), across.action).human,
            "upgraded 0.5.2 to 0.6.0"
        );
    }

    #[test]
    fn a_pin_of_the_same_version_does_not_install() {
        let plan = plan_pinned(&v("0.5.2"), &v("0.5.2"), false).unwrap();
        assert_eq!(plan.install, None);
        assert_eq!(plan.action, "already");
        let output = pinned_output(&v("0.5.2"), &v("0.5.2"), plan.action);
        assert_eq!(output.human, "already at 0.5.2");
        assert_eq!(output.data["action"], "already");
        assert_eq!(output.data["to"], "0.5.2");
    }

    #[test]
    fn a_pin_conflicts_with_major() {
        let err = plan_pinned(&v("0.6.0"), &v("0.5.2"), true).unwrap_err();
        assert!(err.downcast_ref::<VersionConflict>().is_some());
        let err = run(true, Some("0.5.2")).unwrap_err();
        assert_eq!(err.code, "upgrade.conflict");
        assert_eq!(err.exit, 2);
    }

    #[test]
    fn already_at_the_running_version_skips_the_network() {
        let current = env!("CARGO_PKG_VERSION");
        let output = run(false, Some(current)).expect("already");
        assert_eq!(output.human, format!("already at {current}"));
        assert_eq!(output.data["action"], "already");
        assert_eq!(output.data["from"], current);
        assert_eq!(output.data["to"], current);
        let prefixed = format!("v{current}");
        let output = run(false, Some(&prefixed)).expect("v prefix");
        assert_eq!(output.human, format!("already at {current}"));
    }

    #[test]
    fn a_release_tag_url_uses_only_the_parsed_version() {
        let official = Client::with_base(releases::RELEASES_URL);
        assert_eq!(
            release_tag_url(&official, "0.5.2").unwrap(),
            "https://api.github.com/repos/InTacht/xqua/releases/tags/v0.5.2"
        );
        let fixture_client = Client::with_base("http://127.0.0.1:9/releases");
        assert_eq!(
            release_tag_url(&fixture_client, "0.5.2").unwrap(),
            "http://127.0.0.1:9/releases/tags/v0.5.2"
        );
        let err = release_tag_url(&fixture_client, "../foo").unwrap_err();
        assert!(err.to_string().contains("semver") || format!("{err:#}").contains("../foo"));
    }

    #[test]
    fn a_pinned_release_is_fetched_from_its_tag() {
        let fixture = Fixture::start([("/releases/tags/v0.4.0".to_string(), Reply::ok("present"))]);
        confirm_release_tag(&fixture.client(), &v("0.4.0")).unwrap();
        let missing = Fixture::start([("/releases/latest".to_string(), Reply::ok("unused"))]);
        let err = confirm_release_tag(&missing.client(), &v("0.4.0")).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("/releases/tags/v0.4.0"),
            "missing tag should name the tag url, got {text}"
        );
    }

    #[test]
    fn the_github_tag_document_must_name_the_same_version() {
        let url = "https://api.github.com/repos/InTacht/xqua/releases/tags/v0.5.2";
        tag_body_matches(url, br#"{"tag_name":"v0.5.2"}"#, "0.5.2").unwrap();
        let err = tag_body_matches(url, br#"{"tag_name":"v0.5.1"}"#, "0.5.2").unwrap_err();
        assert!(err.to_string().contains("v0.5.1"));
        tag_body_matches("http://127.0.0.1/releases/tags/v0.5.2", b"present", "0.5.2").unwrap();
    }
}
