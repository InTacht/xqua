use std::fs;

use flate2::{Compression, write::GzEncoder};
use serde_json::json;
use xqua_home::MapEnv;
use xqua_os_sim::SimClock;

use super::*;
use crate::github::fake::{Reply, Server, file, reply};

/// Entries as type, path or name, content or link target, and mode.
pub(crate) fn archive(entries: &[(tar::EntryType, &str, &str, u32)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for (kind, path, text, mode) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        // `set_path` would refuse the bad paths of these tests.
        header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
        header.set_mode(*mode);
        let link = matches!(kind, tar::EntryType::Symlink | tar::EntryType::Link);
        let data = if link { "" } else { text };
        if link {
            header.as_old_mut().linkname[..text.len()].copy_from_slice(text.as_bytes());
        }
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, data.as_bytes()).expect("append");
    }
    let encoder = builder.into_inner().expect("tar");
    encoder.finish().expect("gzip")
}

const FILE: tar::EntryType = tar::EntryType::Regular;
const DIR: tar::EntryType = tar::EntryType::Directory;
const LINK: tar::EntryType = tar::EntryType::Symlink;

pub(crate) fn sha256(bytes: &[u8]) -> String {
    xqua_os::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// Unpack `bytes` into a new directory below `dir`.
fn unpack(dir: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let path = dir.join("archive");
    fs::write(&path, bytes).expect("write");
    let to = dir.join(xqua_os::random_16_hex().expect("random"));
    unpack_program(&Host::real(), &path, &sha256(bytes), &to).map(|()| to)
}

#[test]
fn archive_is_unpacked_with_modes_and_links() {
    let dir = xqua_test_support::scratch("mp-unpack");
    let long = format!("./externals/{}/{}", "d".repeat(90), "f".repeat(90));
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut add = |kind, path: &str, text: &str, mode| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        if kind == LINK {
            header.set_size(0);
            builder.append_link(&mut header, path, text).expect("link");
        } else {
            header.set_size(text.len() as u64);
            let data = text.as_bytes();
            builder.append_data(&mut header, path, data).expect("file");
        }
    };
    add(DIR, "./", "", 0o755);
    add(FILE, "./run.sh", "run", 0o755);
    // Before the file that it names, as in GitHub's archive.
    add(LINK, "./bin/npm", "../lib/npm.js", 0o755);
    add(FILE, "./lib/npm.js", "npm", 0o644);
    add(FILE, &long, "long", 0o644);
    let bytes = builder.into_inner().expect("tar").finish().expect("gzip");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let to = unpack(&dir, &bytes).expect("unpack");
        assert_eq!(fs::read_to_string(to.join("bin/npm")).expect("npm"), "npm");
        assert_eq!(fs::read_to_string(to.join(&long)).expect("long"), "long");
        let mode = |path: &str| fs::metadata(to.join(path)).expect("meta").permissions();
        assert_eq!(mode("run.sh").mode() & 0o7777, 0o755);
        assert_eq!(mode("lib/npm.js").mode() & 0o7777, 0o644);
    }
    #[cfg(not(unix))]
    let _ = (dir, bytes);
}

#[test]
fn archive_path_outside_is_refused() {
    let dir = xqua_test_support::scratch("mp-outside");
    let hard = tar::EntryType::Link;
    let bad: &[&[(tar::EntryType, &str, &str, u32)]] = &[
        &[(FILE, "../x", "x", 0o644)],
        &[(FILE, "a/../../x", "x", 0o644)],
        &[(FILE, "/x", "x", 0o644)],
        &[(DIR, "../d", "", 0o755)],
        &[(LINK, "../l", "a", 0o755)],
        &[(LINK, "l", "/etc/passwd", 0o755)],
        &[(LINK, "l", "../x", 0o755)],
        &[(LINK, "a/l", "../../x", 0o755)],
        &[(LINK, "a/l", "b/../../../x", 0o755)],
        // A link that a later entry would go through.
        &[(LINK, "a", "b", 0o755), (FILE, "a/x", "x", 0o644)],
        &[(LINK, "a", "b", 0o755), (LINK, "a/c", "..", 0o755)],
        &[(FILE, "x", "x", 0o644), (hard, "y", "x", 0o644)],
        &[(tar::EntryType::Fifo, "f", "", 0o644)],
        &[(FILE, "x", "x", 0o4755)],
        &[(FILE, "x", "x", 0o2755)],
    ];
    for entries in bad {
        unpack(&dir, &archive(entries)).expect_err(&format!("{entries:?}"));
    }
    let names: Vec<_> = fs::read_dir(&dir)
        .expect("list")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(
        names,
        ["archive"],
        "nothing is left or was written elsewhere"
    );
}

const DOWNLOADS: &str = "/orgs/o/actions/runners/downloads";
const DAY: u64 = 24 * 60 * 60;

struct Fixture {
    server: Server,
    clock: SimClock,
    home: Home,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = xqua_test_support::home(tag);
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        Self {
            server: Server::start(),
            clock: SimClock::new(),
            home: Home::resolve(&env, &Host::real()).expect("resolve"),
        }
    }

    /// Offer `bytes` as `version`, with the checksum `sha256`.
    fn offer(&self, version: &str, bytes: &[u8], sha256: Option<&str>) {
        let (os, chip) = crate::github::program_target();
        let name = format!("actions-runner-{os}-{chip}-{version}.tar.gz");
        let path = format!("/files/{name}");
        let mut own = json!({
            "os": os,
            "architecture": chip,
            "download_url": format!("http://{}{path}", self.server.address),
            "filename": name,
        });
        if let Some(sha256) = sha256 {
            own["sha256_checksum"] = json!(sha256);
        }
        let mut other = own.clone();
        other["os"] = json!("plan9");
        self.server
            .set("GET", DOWNLOADS, reply(200, json!([other, own])));
        self.server.set("GET", path, file(bytes.to_vec()));
    }

    fn refresh(&self) -> Result<Program> {
        let real = Host::real();
        let host = Host::new(real.fs, &self.clock, real.fp);
        let github = self.server.github(&self.clock);
        let token = crate::github::fake::token("o");
        refresh_program(&self.home, &host, &github, &token, "o")
    }

    fn current(&self) -> Option<Program> {
        current_program(&self.home, &Host::real()).expect("current")
    }
}

#[test]
fn wrong_or_missing_sha256_is_refused() {
    let fixture = Fixture::new("mp-sum");
    let bytes = archive(&[(FILE, "run.sh", "run", 0o755)]);
    let wrong = sha256(b"other");
    for (sum, code) in [
        (None, "machine.program_unchecked"),
        (Some(""), "machine.program_unchecked"),
        (Some("../x"), "machine.program_unchecked"),
        (Some(wrong.as_str()), "machine.program_checksum"),
    ] {
        fixture.offer("2.1.0", &bytes, sum);
        let error = fixture.refresh().expect_err("refused");
        assert_eq!(error.code, code, "{sum:?}: {error}");
        assert_eq!(fixture.current(), None);
    }
    // The archive is checked again where it is used.
    let path = fixture.home.path("changed");
    fs::write(&path, &bytes).expect("write");
    let to = fixture.home.path("to");
    let error = unpack_program(&Host::real(), &path, &wrong, &to).expect_err("changed");
    assert_eq!(error.code, "machine.program_checksum");
    assert!(!to.exists());
}

#[test]
fn program_is_checked_daily_and_replaced() {
    let fixture = Fixture::new("mp-daily");
    let (old, new) = (
        archive(&[(FILE, "run.sh", "old", 0o755)]),
        archive(&[(FILE, "run.sh", "new", 0o755)]),
    );
    fixture.offer("2.1.0", &old, Some(&sha256(&old).to_uppercase()));
    let first = fixture.refresh().expect("first");
    assert_eq!(first.version, "2.1.0");
    assert_eq!(fixture.current(), Some(first.clone()));
    let log = fixture.server.take_log();
    assert!(
        log[1].auth.is_empty(),
        "the file is public, so it gets no token"
    );

    fixture.offer("2.2.0", &new, Some(&sha256(&new)));
    fixture.clock.advance_ms((DAY - 1) * 1000);
    assert_eq!(fixture.refresh().expect("same day"), first);
    assert!(fixture.server.take_log().is_empty());
    fixture.clock.advance_ms(1000);
    let second = fixture.refresh().expect("next day");
    assert_eq!(second.version, "2.2.0");
    assert_eq!(fs::read(&second.archive).expect("archive"), new);
    assert!(!first.archive.exists(), "old versions are removed");

    // The same version is not downloaded again, and an error changes nothing.
    fixture.server.take_log();
    fixture.clock.advance_ms(DAY * 1000);
    let third = fixture.refresh().expect("unchanged");
    assert_eq!(third.checked_at, second.checked_at + DAY);
    assert_eq!(fixture.server.take_log().len(), 1);
    fixture.clock.advance_ms(DAY * 1000);
    fixture.server.set("GET", DOWNLOADS, reply(500, json!({})));
    fixture.refresh().expect_err("server error");
    assert_eq!(fixture.current(), Some(third.clone()));
    fs::remove_file(&third.archive).expect("remove");
    assert_eq!(fixture.current(), None, "a lost archive is fetched again");
}

#[test]
fn download_address_must_be_safe() {
    let fixture = Fixture::new("mp-url");
    for url in [
        "http://192.168.0.1/x",
        "file:///etc/passwd",
        "http://localhost/x",
        "",
    ] {
        let list = json!([{
            "os": crate::github::program_target().0,
            "architecture": crate::github::program_target().1,
            "download_url": url,
            "filename": "actions-runner-osx-arm64-2.1.0.tar.gz",
            "sha256_checksum": "0".repeat(64),
        }]);
        let answer: Reply = reply(200, list);
        fixture.server.set("GET", DOWNLOADS, answer);
        let error = fixture.refresh().expect_err(url);
        assert_eq!(error.code, "machine.github_answer", "{url}");
    }
}
