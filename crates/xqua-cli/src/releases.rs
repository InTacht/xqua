//! The public release channel: the GitHub Releases of this repository.
//!
//! The CLI reads the latest published version from the redirect of
//! `<releases>/latest` (no API call, so no rate limit) and downloads the
//! archive for this machine from the same release. The archive's SHA-256
//! comes from that release's `SHA256SUMS`.
//!
//! `XQUA_RELEASES_URL` points the client at another release channel. It
//! exists for tests against a local fixture; the published releases are the
//! default.

use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};
use semver::Version;
use sha2::{Digest, Sha256};

/// Where the releases live.
pub const RELEASES_URL: &str = "https://github.com/InTacht/xqua/releases";

/// The file in a release that lists the SHA-256 of every archive in it.
pub const SUMS_FILE: &str = "SHA256SUMS";

/// The release channel answered, and has no published release yet.
#[derive(Debug)]
pub struct NoRelease {
    /// The releases' base URL.
    pub base: String,
}

impl std::fmt::Display for NoRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no xqua release is published at {} yet; build from source instead (see README.md)",
            self.base
        )
    }
}

impl std::error::Error for NoRelease {}

/// The client for the release channel.
pub struct Client {
    /// The releases' base URL, without a trailing slash.
    base: String,
}

impl Client {
    /// The client for the published releases.
    pub fn new() -> Self {
        Self::with_base(
            &std::env::var("XQUA_RELEASES_URL").unwrap_or_else(|_| RELEASES_URL.to_string()),
        )
    }

    /// The client for another release channel (a test fixture).
    pub fn with_base(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
        }
    }

    /// The latest published version, read from the redirect of
    /// `<base>/latest`.
    pub fn latest_version(&self) -> anyhow::Result<Version> {
        let url = format!("{}/latest", self.base);
        let location = self
            .redirect(&url)
            .with_context(|| format!("reading the latest release at {url}"))?;
        // With no release published, `<base>/latest` redirects to the
        // release list instead of to a tag.
        if !location.contains("/tag/") {
            return Err(NoRelease {
                base: self.base.clone(),
            }
            .into());
        }
        version_of_tag(&location)
            .with_context(|| format!("the release at {location} names no version"))
    }

    /// The published production versions, newest first, read from the
    /// release feed. The feed lists the recent releases; the same-major
    /// choice needs it. Each entry links to `releases/tag/<tag>`, whatever
    /// its title is. The feed also lists preview releases (`vX.Y.Z-<pre>`);
    /// they are skipped, so `xqua upgrade` never moves onto a preview.
    pub fn versions(&self) -> anyhow::Result<Vec<Version>> {
        let url = format!("{}.atom", self.base);
        let body = self.get(&url).with_context(|| format!("reading {url}"))?;
        let text = String::from_utf8_lossy(&body);
        let mut versions = Vec::new();
        for chunk in text.split("/releases/tag/").skip(1) {
            let tag = chunk
                .split(['"', '<', '?', '#', '/'])
                .next()
                .unwrap_or_default();
            if let Ok(version) = Version::parse(tag.trim_start_matches('v'))
                && version.pre.is_empty()
            {
                versions.push(version);
            }
        }
        versions.sort();
        versions.dedup();
        versions.reverse();
        Ok(versions)
    }

    /// The URL of the archive `name` of the release `version`.
    pub fn asset_url(&self, version: &Version, name: &str) -> String {
        format!("{}/download/v{version}/{name}", self.base)
    }

    /// The SHA-256 of the archive `name` of the release `version`, read from
    /// that release's `SHA256SUMS`.
    pub fn sha256(&self, version: &Version, name: &str) -> anyhow::Result<String> {
        let url = self.asset_url(version, SUMS_FILE);
        let body = self.get(&url).with_context(|| format!("reading {url}"))?;
        let text = String::from_utf8_lossy(&body);
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(sum), Some(entry)) = (parts.next(), parts.next()) else {
                continue;
            };
            let entry = entry.trim_start_matches('*');
            if entry == name {
                return Ok(sum.to_ascii_lowercase());
            }
        }
        bail!("{url} has no SHA-256 for {name}")
    }

    /// The bytes at `url`.
    pub fn get(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        let mut body = Vec::new();
        self.open(url)?
            .read_to_end(&mut body)
            .with_context(|| format!("reading {url}"))?;
        Ok(body)
    }

    /// Downloads `url` to `dest`, checking the hex SHA-256 as the bytes
    /// arrive. The file is written next to `dest` and moved into place only
    /// when the sum matches.
    pub fn download(&self, url: &str, dest: &Path, sha256_hex: &str) -> anyhow::Result<()> {
        if let Some(dir) = dest.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = tmp_beside(dest);
        let mut reader = self.open(url)?;
        let mut file = File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])?;
        }
        file.flush()?;
        drop(file);
        let got = hex::encode(hasher.finalize());
        if !got.eq_ignore_ascii_case(sha256_hex.trim()) {
            let _ = fs::remove_file(&tmp);
            bail!("{url} checksum mismatch:\n  expected {sha256_hex}\n  got      {got}");
        }
        fs::rename(&tmp, dest).with_context(|| format!("moving download to {}", dest.display()))?;
        Ok(())
    }

    /// The `Location` header of the response to `url`, without following it.
    fn redirect(&self, url: &str) -> anyhow::Result<String> {
        let agent = ureq::AgentBuilder::new().redirects(0).build();
        let response = agent
            .get(url)
            .call()
            .with_context(|| format!("GET {url}"))?;
        Ok(response
            .header("location")
            .with_context(|| format!("GET {url} names no release"))?
            .to_string())
    }

    /// The body of the response to `url`.
    fn open(&self, url: &str) -> anyhow::Result<Box<dyn Read + Send + Sync>> {
        match ureq::get(url).call() {
            Ok(response) => Ok(Box::new(response.into_reader())),
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                bail!("{url} returned {code}: {body}");
            }
            Err(err) => bail!("{url}: {err}"),
        }
    }
}

/// The version a release tag or URL names (`v1.2.3` or `.../tag/v1.2.3`).
fn version_of_tag(location: &str) -> anyhow::Result<Version> {
    let tag = location
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim_start_matches('v');
    Version::parse(tag).with_context(|| format!("{location} names no version"))
}

/// Rust target triple of this binary. Published artifact names use the same
/// string.
pub fn host_triple() -> anyhow::Result<&'static str> {
    host_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn host_triple_for(os: &str, arch: &str) -> anyhow::Result<&'static str> {
    Ok(match (os, arch) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => {
            bail!("macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required")
        }
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        (os, arch) => bail!("no published xqua build for {os} {arch}"),
    })
}

/// The name of the archive for this machine in a release.
pub fn archive_name() -> anyhow::Result<String> {
    Ok(format!("xqua-{}.tar.gz", host_triple()?))
}

fn tmp_beside(dest: &Path) -> PathBuf {
    let mut name = dest
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "download".into());
    name.push(".partial");
    dest.with_file_name(name)
}

/// A local release channel for tests: no network, and one request per
/// connection. The thread lives until the test process exits.
#[cfg(test)]
pub(crate) mod fixture {
    use std::{
        collections::BTreeMap,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        sync::Arc,
        thread,
    };

    /// One route's response.
    pub(crate) struct Reply {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        pub(crate) fn ok(body: impl AsRef<[u8]>) -> Self {
            Self {
                status: 200,
                headers: Vec::new(),
                body: body.as_ref().to_vec(),
            }
        }

        /// A redirect to `location`.
        pub(crate) fn redirect(location: &str) -> Self {
            Self {
                status: 302,
                headers: vec![("Location", location.to_owned())],
                body: Vec::new(),
            }
        }
    }

    /// A release channel served from `127.0.0.1` on an ephemeral port.
    pub(crate) struct Fixture {
        base: String,
    }

    impl Fixture {
        /// Serves `routes` (request paths to replies).
        pub(crate) fn start<S: Into<String>>(routes: impl IntoIterator<Item = (S, Reply)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
            let port = listener.local_addr().expect("the bound port").port();
            let routes: Arc<BTreeMap<String, Reply>> = Arc::new(
                routes
                    .into_iter()
                    .map(|(path, reply)| (path.into(), reply))
                    .collect(),
            );
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let routes = Arc::clone(&routes);
                    thread::spawn(move || serve(stream, &routes));
                }
            });
            Self {
                base: format!("http://127.0.0.1:{port}"),
            }
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        /// The client rooted at `/releases` of this fixture.
        pub(crate) fn client(&self) -> super::Client {
            super::Client::with_base(&self.url("/releases"))
        }
    }

    fn serve(mut stream: TcpStream, routes: &BTreeMap<String, Reply>) {
        let mut reader = BufReader::new(stream.try_clone().expect("a clone of the stream"));
        let mut request = String::new();
        if reader.read_line(&mut request).is_err() {
            return;
        }
        let path = request
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        loop {
            let mut header = String::new();
            match reader.read_line(&mut header) {
                Ok(0) | Err(_) => break,
                Ok(_) if header == "\r\n" || header == "\n" => break,
                Ok(_) => {}
            }
        }
        let reply = routes.get(path.split('?').next().unwrap_or_default());
        let (status, headers, body) = match reply {
            Some(reply) => (reply.status, reply.headers.clone(), reply.body.clone()),
            None => (404, Vec::new(), b"not found".to_vec()),
        };
        let reason = match status {
            200 => "OK",
            302 => "Found",
            _ => "Not Found",
        };
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::releases::fixture::{Fixture, Reply};

    fn sha_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn the_latest_version_comes_from_the_redirect() {
        let fixture = Fixture::start([(
            "/releases/latest",
            Reply::redirect("https://github.test/InTacht/xqua/releases/tag/v0.3.0"),
        )]);
        assert_eq!(
            fixture.client().latest_version().unwrap(),
            Version::new(0, 3, 0)
        );
    }

    #[test]
    fn a_channel_without_a_release_says_so() {
        let fixture = Fixture::start([(
            "/releases/latest",
            Reply::redirect("https://github.test/InTacht/xqua/releases"),
        )]);
        let error = fixture.client().latest_version().unwrap_err();
        let none = error.downcast_ref::<NoRelease>().expect("a typed error");
        assert!(none.to_string().contains("no xqua release is published"));
    }

    #[test]
    fn the_feed_lists_the_production_versions_newest_first() {
        let feed = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <feed xmlns=\"http://www.w3.org/2005/Atom\">\n\
            <title>Release notes from xqua</title>\n\
            <link href=\"https://github.test/InTacht/xqua/releases\"/>\n\
            <entry><title>xqua v0.4.0-rc.1</title>\
            <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.4.0-rc.1\"/></entry>\n\
            <entry><title>xqua v0.3.0</title>\
            <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.3.0\"/></entry>\n\
            <entry><title>xqua v0.2.0</title>\
            <link href=\"https://github.test/InTacht/xqua/releases/tag/v0.2.0\"/></entry>\n\
            <entry><title>nightly</title>\
            <link href=\"https://github.test/InTacht/xqua/releases/tag/nightly\"/></entry>\n\
            </feed>\n";
        let fixture = Fixture::start([("/releases.atom", Reply::ok(feed))]);
        assert_eq!(
            fixture.client().versions().unwrap(),
            vec![Version::new(0, 3, 0), Version::new(0, 2, 0)]
        );
    }

    #[test]
    fn the_sums_file_names_a_checksum() {
        let archive = archive_name().unwrap();
        let sums = format!(
            "{0}  {archive}\n{1} *other.tar.gz\n",
            "AB".repeat(32),
            "cd".repeat(32)
        );
        let version = Version::new(0, 3, 0);
        let path = format!("/releases/download/v{version}/{SUMS_FILE}");
        let fixture = Fixture::start([(path, Reply::ok(sums))]);
        assert_eq!(
            fixture.client().sha256(&version, &archive).unwrap(),
            "ab".repeat(32)
        );
        assert!(fixture.client().sha256(&version, "absent.tar.gz").is_err());
    }

    #[test]
    fn a_download_keeps_only_its_verified_bytes() {
        let archive = archive_name().unwrap();
        let version = Version::new(0, 3, 0);
        let bytes = b"an archive".to_vec();
        let path = format!("/releases/download/v{version}/{archive}");
        let fixture = Fixture::start([(path.clone(), Reply::ok(&bytes))]);
        let client = fixture.client();
        let url = client.asset_url(&version, &archive);
        let dir = std::env::temp_dir().join(format!("xqua-download-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let good = dir.join("good.tar.gz");
        client.download(&url, &good, &sha_hex(&bytes)).unwrap();
        assert_eq!(fs::read(&good).unwrap(), bytes);

        let bad = dir.join("bad.tar.gz");
        assert!(client.download(&url, &bad, &sha_hex(b"another")).is_err());
        assert!(!bad.exists());
        assert!(!tmp_beside(&bad).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_archive_name_carries_the_host_triple() {
        let name = archive_name().unwrap();
        assert!(name.starts_with("xqua-"), "{name}");
        assert!(name.ends_with(".tar.gz"), "{name}");
    }

    #[test]
    fn host_triple_for_rejects_intel_macos_and_maps_supported_targets() {
        assert_eq!(
            host_triple_for("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert_eq!(
            host_triple_for("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            host_triple_for("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            host_triple_for("windows", "x86_64").unwrap(),
            "x86_64-pc-windows-msvc"
        );
        let err = host_triple_for("macos", "x86_64").unwrap_err().to_string();
        assert!(
            err.contains(
                "macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required"
            ),
            "{err}"
        );
        assert!(host_triple_for("freebsd", "x86_64").is_err());
    }

    #[test]
    fn the_asset_url_names_the_release() {
        let client = Client::with_base("https://example.test/releases");
        let version = Version::parse("1.2.3").unwrap();
        assert_eq!(
            client.asset_url(&version, "xqua-linux.tar.gz"),
            "https://example.test/releases/download/v1.2.3/xqua-linux.tar.gz"
        );
        assert_eq!(
            client.asset_url(&version, SUMS_FILE),
            "https://example.test/releases/download/v1.2.3/SHA256SUMS"
        );
    }

    #[test]
    fn a_release_tag_names_its_version() {
        assert_eq!(
            version_of_tag("https://example.test/releases/tag/v1.2.3").unwrap(),
            Version::new(1, 2, 3)
        );
        assert_eq!(
            version_of_tag("https://example.test/releases/tag/v0.2.0?x=1").unwrap(),
            Version::new(0, 2, 0)
        );
        assert!(version_of_tag("https://example.test/releases/tag/nightly").is_err());
    }
}
