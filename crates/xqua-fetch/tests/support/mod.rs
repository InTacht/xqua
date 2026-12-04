//! Shared test fixtures: isolated homes, cargo-like crates, fixture
//! workspaces, and a scripted transport.

#![allow(dead_code)]

use std::{
    collections::VecDeque,
    io::{Cursor, Read, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use xqua_cas::TreeHash;
use xqua_eco_rust::lock::CargoLock;
use xqua_fetch::{
    RegistryUrl,
    fetch::{self, FetchOptions, FetchReport},
    transport::{HttpResponse, Transport},
};
use xqua_home::{Home, MapEnv};
use xqua_os::{Host, Result};
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

/// A fresh, isolated real home.
pub fn fixture_home(tag: &str) -> (PathBuf, Home) {
    let root = xqua_test_support::home(tag);
    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let home = Home::resolve(&env, &host).expect("resolve home");
    home.ensure(&host).expect("ensure home");
    (root, home)
}

/// A fresh scratch directory.
pub fn scratch(tag: &str) -> PathBuf {
    xqua_test_support::scratch(tag)
}

/// SHA-256 lowercase hex.
pub fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// One fixture crate file.
pub struct CrateFile<'a> {
    /// Path under `<name>-<version>/`.
    pub path: &'a str,
    /// File bytes.
    pub bytes: &'a [u8],
    /// Executable bit.
    pub exec: bool,
}

impl<'a> CrateFile<'a> {
    /// A regular non-executable file.
    pub fn new(path: &'a str, bytes: &'a [u8]) -> Self {
        CrateFile {
            path,
            bytes,
            exec: false,
        }
    }
}

/// Build a valid gzip `.crate` with cargo's leading directory.
pub fn make_crate(name: &str, version: &str, files: &[CrateFile<'_>]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for file in files {
            let mut header = tar::Header::new_gnu();
            header
                .set_path(format!("{name}-{version}/{}", file.path))
                .expect("tar path");
            header.set_size(file.bytes.len() as u64);
            header.set_mode(if file.exec { 0o755 } else { 0o644 });
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append(&header, file.bytes)
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    gzip(&tar_bytes)
}

/// Gzip arbitrary bytes.
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

/// One raw tar entry for the safety matrix.
#[derive(Clone, Copy)]
pub struct RawEntry<'a> {
    /// Raw header name bytes, written verbatim.
    pub name: &'a [u8],
    /// The type flag.
    pub typeflag: u8,
    /// Data.
    pub data: &'a [u8],
    /// Mode.
    pub mode: u32,
    /// Link name for links.
    pub linkname: &'a [u8],
}

impl<'a> RawEntry<'a> {
    /// A regular file.
    pub fn file(name: &'a [u8], data: &'a [u8]) -> Self {
        RawEntry {
            name,
            typeflag: b'0',
            data,
            mode: 0o644,
            linkname: b"",
        }
    }
}

/// Build a valid ustar archive, then patch the first header of each entry so
/// the safety matrix can express paths and types cargo's builder would refuse.
pub fn raw_tar(entries: &[RawEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut single = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut single);
            let mut header = tar::Header::new_gnu();
            header.set_path("PAYLOAD").expect("placeholder path");
            header.set_size(entry.data.len() as u64);
            header.set_mode(entry.mode);
            header.set_mtime(0);
            header.set_cksum();
            builder.append(&header, entry.data).expect("append");
            builder.finish().expect("finish");
        }
        let mut header = [0u8; 512];
        header.copy_from_slice(&single[..512]);
        header[..100].fill(0);
        let name = &entry.name[..entry.name.len().min(100)];
        header[..name.len()].copy_from_slice(name);
        header[156] = entry.typeflag;
        header[157..257].fill(0);
        let link = &entry.linkname[..entry.linkname.len().min(100)];
        header[157..157 + link.len()].copy_from_slice(link);
        write_octal(&mut header[100..108], entry.mode as u64);
        header[148..156].fill(b' ');
        let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        write_octal(&mut header[148..155], sum);
        header[155] = b' ';
        let padded = 512 + (entry.data.len().div_ceil(512)) * 512;
        out.extend_from_slice(&header);
        out.extend_from_slice(&single[512..padded]);
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// Build a raw tar header with an explicit type flag, stored size, and mode.
fn tar_header(name: &[u8], typeflag: u8, size: u64, mode: u32) -> [u8; 512] {
    let mut header = [0u8; 512];
    let name = &name[..name.len().min(100)];
    header[..name.len()].copy_from_slice(name);
    write_octal(&mut header[100..108], mode as u64);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], size);
    write_octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    write_octal(&mut header[148..155], sum);
    header[155] = b' ';
    header
}

fn pad_to_block(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
}

/// One PAX record, `<len> <key>=<value>\n`, with a self-consistent length.
pub fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let record = format!("{length}{body}");
        if record.len() == length {
            return record.into_bytes();
        }
        length = record.len();
    }
}

/// A tar whose first file is preceded by a PAX local header carrying
/// `pax_data`. The file's header stores `stored_size` while `file_data` is
/// what actually follows it, so a test can make the stored and PAX sizes
/// disagree. `tail` is appended verbatim before the end-of-archive blocks.
pub fn pax_tar(
    pax_data: &[u8],
    file_name: &str,
    stored_size: u64,
    file_data: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    let pax_name = format!("PaxHeaders.0/{file_name}");
    out.extend_from_slice(&tar_header(
        pax_name.as_bytes(),
        b'x',
        pax_data.len() as u64,
        0o644,
    ));
    out.extend_from_slice(pax_data);
    pad_to_block(&mut out);
    out.extend_from_slice(&tar_header(file_name.as_bytes(), b'0', stored_size, 0o644));
    out.extend_from_slice(file_data);
    pad_to_block(&mut out);
    out.extend_from_slice(tail);
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// One raw ustar entry (header, data, padding) for composing archives.
pub fn tar_entry(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
    let mut out = tar_header(name.as_bytes(), typeflag, data.len() as u64, 0o644).to_vec();
    out.extend_from_slice(data);
    pad_to_block(&mut out);
    out
}

fn write_octal(field: &mut [u8], value: u64) {
    let text = format!("{value:o}");
    let width = field.len() - 1;
    let text = if text.len() > width {
        &text[text.len() - width..]
    } else {
        &text[..]
    };
    field[..width - text.len()].fill(b'0');
    field[width - text.len()..width].copy_from_slice(text.as_bytes());
    field[width] = 0;
}

/// One registry crate the fixture serves.
pub struct FixtureCrate {
    /// Crate name.
    pub name: String,
    /// Version.
    pub version: String,
    /// The gzip `.crate` bytes.
    pub bytes: Vec<u8>,
    /// Whether the index marks it yanked.
    pub yanked: bool,
}

impl FixtureCrate {
    /// A crate with one `src/lib.rs`.
    pub fn simple(name: &str, version: &str) -> Self {
        let source = format!("pub fn {name}() {{}}\n");
        let bytes = make_crate(
            name,
            version,
            &[CrateFile::new("src/lib.rs", source.as_bytes())],
        );
        FixtureCrate {
            name: name.to_string(),
            version: version.to_string(),
            bytes,
            yanked: false,
        }
    }

    /// The index path.
    pub fn index_path(&self) -> String {
        xqua_fetch::index::index_path(&self.name)
    }

    /// The index line.
    pub fn index_line(&self) -> Vec<u8> {
        format!(
            "{{\"name\":\"{}\",\"vers\":\"{}\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":{}}}\n",
            self.name,
            self.version,
            sha256(&self.bytes),
            self.yanked
        )
        .into_bytes()
    }

    /// The download path the fixture serves, after the `dl` base.
    pub fn download_path(&self) -> String {
        format!("/crates/{}/{}/download", self.name, self.version)
    }
}

/// A started fixture registry plus its URL.
pub struct FixtureRegistry {
    /// The running server.
    pub server: RegistryServer,
}

impl FixtureRegistry {
    /// Start a registry serving `crates` and a `config.json` whose `dl` points
    /// back at this server.
    pub fn start(crates: &[FixtureCrate]) -> Self {
        Self::build(crates, 0)
    }

    /// Start a registry whose crate downloads each take `delay_ms`.
    pub fn start_with_delay(crates: &[FixtureCrate], delay_ms: u64) -> Self {
        Self::build(crates, delay_ms)
    }

    fn build(crates: &[FixtureCrate], delay_ms: u64) -> Self {
        let mut entries = Vec::new();
        for crate_ in crates {
            entries.push(RegistryEntry::new(
                format!("/{}", crate_.index_path().trim_start_matches('/')),
                crate_.index_line(),
            ));
            let mut download = RegistryEntry::new(crate_.download_path(), crate_.bytes.clone());
            download.concurrent = true;
            download.delay_ms = delay_ms;
            entries.push(download);
        }
        let server = RegistryServer::start(entries).expect("start registry");
        let port = server.port();
        let config = format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}");
        server.set_entry(RegistryEntry::new("/config.json", config.into_bytes()));
        FixtureRegistry { server }
    }

    /// The base URL.
    pub fn url(&self) -> String {
        self.server.url()
    }
}

/// A fixture workspace and its lock.
pub struct FixtureWorkspace {
    /// The workspace directory.
    pub dir: PathBuf,
    /// The home root.
    pub home_root: PathBuf,
    /// The parsed home.
    pub home: Home,
    /// The lockfile path.
    pub lock_path: PathBuf,
    /// The workspace's expected lock model.
    pub lock: CargoLock,
}

/// Build a workspace whose single `app` member depends on every fixture crate
/// at `=version`.
pub fn fixture_workspace(tag: &str, crates: &[FixtureCrate]) -> FixtureWorkspace {
    let (home_root, home) = fixture_home(tag);
    let dir = scratch(&format!("{tag}-ws"));
    std::fs::create_dir_all(dir.join("app/src")).expect("workspace");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\n",
    )
    .expect("root manifest");
    let mut dependency_lines = String::new();
    for crate_ in crates {
        dependency_lines.push_str(&format!("{} = \"={}\"\n", crate_.name, crate_.version));
    }
    std::fs::write(
        dir.join("app/Cargo.toml"),
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/lib.rs\"\n[dependencies]\n{dependency_lines}"
        ),
    )
    .expect("app manifest");
    std::fs::write(dir.join("app/src/lib.rs"), "").expect("lib");
    let mut text = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    for crate_ in crates {
        text.push_str(&format!(
            "\n[[package]]\nname = {:?}\nversion = {:?}\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = {:?}\n",
            crate_.name,
            crate_.version,
            sha256(&crate_.bytes)
        ));
    }
    let lock = CargoLock::parse(text.as_bytes()).expect("fixture lock");
    let lock_path = dir.join("Cargo.lock");
    std::fs::write(&lock_path, lock.serialize().expect("serialize")).expect("lock");
    FixtureWorkspace {
        dir,
        home_root,
        home,
        lock_path,
        lock,
    }
}

/// Run the fetch pipeline against a fixture workspace.
pub fn fetch_fixture(
    workspace: &FixtureWorkspace,
    registry: &FixtureRegistry,
    offline: bool,
) -> Result<FetchReport> {
    let host = Host::real();
    let options = FetchOptions {
        manifest_path: Some(workspace.dir.join("Cargo.toml")),
        registry: Some(registry.url()),
        offline,
        refresh: false,
        jobs: Some(2),
        no_retain: false,
    };
    fetch::run(&host, &workspace.home, &options)
}

/// A scripted transport response.
pub enum Script {
    /// A full response.
    Response {
        /// Status.
        status: u16,
        /// Headers.
        headers: Vec<(String, String)>,
        /// Body.
        body: Vec<u8>,
    },
    /// A transport error code.
    Error(String),
}

impl Script {
    /// A 200 body.
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Script::Response {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// A status with headers.
    pub fn status(status: u16, headers: Vec<(String, String)>) -> Self {
        Script::Response {
            status,
            headers,
            body: Vec::new(),
        }
    }
}

type RequestLog = Vec<(String, Vec<(String, String)>)>;

/// A transport that replays a script and logs every request.
#[derive(Default)]
pub struct ScriptedTransport {
    queue: Mutex<VecDeque<Script>>,
    log: Mutex<RequestLog>,
}

impl ScriptedTransport {
    /// An empty script.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one response.
    pub fn push(&self, script: Script) -> &Self {
        self.queue.lock().expect("queue").push_back(script);
        self
    }

    /// Every request seen.
    pub fn log(&self) -> Vec<(String, Vec<(String, String)>)> {
        self.log.lock().expect("log").clone()
    }
}

impl Transport for ScriptedTransport {
    fn get(&self, url: &RegistryUrl, headers: &[(String, String)]) -> Result<HttpResponse> {
        self.log
            .lock()
            .expect("log")
            .push((url.to_string(), headers.to_vec()));
        let script = self.queue.lock().expect("queue").pop_front();
        match script {
            Some(Script::Response {
                status,
                headers,
                body,
            }) => Ok(HttpResponse {
                status,
                headers,
                body: Box::new(Cursor::new(body)),
            }),
            Some(Script::Error(code)) => Err(xqua_os::Error::operational(code, "scripted")),
            None => Ok(HttpResponse {
                status: 500,
                headers: Vec::new(),
                body: Box::new(Cursor::new(Vec::new())),
            }),
        }
    }
}

/// A transport that blocks longer than any watchdog.
pub struct SlowTransport;

impl Transport for SlowTransport {
    fn get(&self, _url: &RegistryUrl, _headers: &[(String, String)]) -> Result<HttpResponse> {
        std::thread::sleep(std::time::Duration::from_secs(3));
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: Box::new(Cursor::new(Vec::new())),
        })
    }
}

/// Box a reader for tests.
pub fn reader(bytes: Vec<u8>) -> Box<dyn Read + Send> {
    Box::new(Cursor::new(bytes))
}

/// Read a tree's manifest from the CAS.
pub fn tree_manifest(home: &Home, tree: &str) -> serde_json::Value {
    let host = Host::real();
    let cas = xqua_cas::Cas::new(home, &host);
    let key = TreeHash::parse(tree.to_string()).expect("tree");
    let bytes = cas.get_tree(&key).expect("get tree");
    serde_json::from_slice(&bytes).expect("tree json")
}

/// A shared scripted transport.
pub fn shared(transport: ScriptedTransport) -> Arc<ScriptedTransport> {
    Arc::new(transport)
}
