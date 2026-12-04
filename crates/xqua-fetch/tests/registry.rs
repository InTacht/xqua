//! Registry protocol, trust boundary, cache integrity, retries, and watchdog.

mod support;

use std::{sync::Arc, time::Duration};

use support::{Script, ScriptedTransport, SlowTransport};
use xqua_fetch::{
    cache::{CacheStore, sha256_hex},
    index::{download_base, download_url, entry_for, index_path, prefix_parts},
    registry_url::RegistryUrl,
    transport::{NetworkConfig, get_bytes, read_capped, retryable_status},
};
use xqua_home::{Home, MapEnv};
use xqua_os::Host;

fn host() -> Host<'static> {
    Host::real()
}

fn home(tag: &str) -> Home {
    let root = xqua_test_support::home(tag);
    let host = Host::real();
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    let home = Home::resolve(&env, &host).expect("home");
    home.ensure(&host).expect("ensure");
    home
}

fn net() -> NetworkConfig {
    let config = xqua_home::Config::default();
    NetworkConfig::from_config(&config)
}

#[test]
fn test_registry_index_paths() {
    assert_eq!(index_path("a"), "1/a");
    assert_eq!(index_path("ab"), "2/ab");
    assert_eq!(index_path("abc"), "3/a/abc");
    assert_eq!(index_path("serde"), "se/rd/serde");
    assert_eq!(index_path("SERDE"), "se/rd/serde");
    assert_eq!(prefix_parts("a"), ("1".to_string(), "1".to_string()));
    assert_eq!(
        prefix_parts("serde"),
        ("se/rd".to_string(), "se/rd".to_string())
    );
    // Download URL markers.
    let dl = "https://static.crates.io/crates";
    assert_eq!(
        download_url(dl, "index.crates.io", "serde", "1.0.229", &"a".repeat(64))
            .expect("url")
            .to_string(),
        "https://static.crates.io/crates/serde/1.0.229/download"
    );
    let marked = "https://static.crates.io/{prefix}/{crate}/{version}/{sha256-checksum}";
    assert_eq!(
        download_url(
            marked,
            "index.crates.io",
            "serde",
            "1.0.229",
            &"a".repeat(64)
        )
        .expect("url")
        .to_string(),
        format!(
            "https://static.crates.io/se/rd/serde/1.0.229/{}",
            "a".repeat(64)
        )
    );
    // `+` in a version is `%2B`.
    let url = download_url(
        dl,
        "index.crates.io",
        "serde",
        "1.0.0+build",
        &"a".repeat(64),
    )
    .expect("plus");
    assert!(url.to_string().contains("1.0.0%2Bbuild"));
    // A cross-host download is refused.
    let error = download_url(
        "https://evil.example/crates",
        "index.crates.io",
        "serde",
        "1",
        &"a".repeat(64),
    )
    .expect_err("host");
    assert_eq!(error.code, "registry.host_refused");
}

#[test]
fn test_registry_entry_parsing() {
    let body = b"{\"name\":\"serde\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"features\":{},\"yanked\":true,\"v\":2,\"unknown\":1}\n".to_vec();
    let entry = entry_for(&body, "serde", "1.0.0").expect("entry");
    assert!(entry.yanked);
    assert_eq!(entry.checksum, "a".repeat(64));
    assert_eq!(
        entry_for(&body, "other", "1.0.0").expect_err("name").code,
        "registry.malformed"
    );
    assert_eq!(
        entry_for(&body, "serde", "2.0.0")
            .expect_err("version")
            .code,
        "registry.index_missing"
    );
    let bad = b"{\"name\":\"serde\",\"vers\":\"1.0.0\",\"cksum\":\"ABC\"}\n";
    assert_eq!(
        entry_for(bad, "serde", "1.0.0").expect_err("cksum").code,
        "registry.malformed"
    );
    let config = b"{\"dl\":\"https://static.crates.io/crates\",\"auth-required\":true}";
    assert_eq!(
        download_base(config).expect_err("auth").code,
        "registry.auth_required"
    );
}

#[test]
fn test_registry_trust_boundary() {
    assert!(RegistryUrl::parse("https://index.crates.io/").is_ok());
    assert!(RegistryUrl::parse("http://127.0.0.1:1234/").is_ok());
    assert_eq!(
        RegistryUrl::parse("http://example.com/")
            .expect_err("http")
            .code,
        "registry.tls_required"
    );
    assert_eq!(
        RegistryUrl::parse("file:///etc/passwd")
            .expect_err("file")
            .code,
        "registry.tls_required"
    );
    assert_eq!(
        RegistryUrl::parse("ext::git").expect_err("ext").code,
        "registry.host_refused"
    );
    assert_eq!(
        RegistryUrl::parse("https://user:pass@index.crates.io/")
            .expect_err("userinfo")
            .code,
        "registry.host_refused"
    );
    // 3xx is never retried; the fetch layer maps it to redirect_refused.
    assert!(!retryable_status(301));
    assert!(!retryable_status(304));
    assert!(!retryable_status(404));
    assert!(retryable_status(503));
    assert!(retryable_status(429));
}

#[test]
fn test_registry_watchdog() {
    let slow: Arc<dyn xqua_fetch::transport::Transport> = Arc::new(SlowTransport);
    let config = NetworkConfig {
        request_timeout: Duration::from_millis(50),
        ..net()
    };
    let url = RegistryUrl::parse("https://index.crates.io/config.json").expect("url");
    let error = match xqua_fetch::transport::attempt(&slow, &url, &[], config.request_timeout) {
        Ok(_) => panic!("the watchdog returned a response"),
        Err(error) => error,
    };
    assert_eq!(error.code, "registry.timeout");
    assert_eq!(error.exit, 2);
}

#[test]
fn test_registry_retry_set() {
    let scripted = Arc::new(ScriptedTransport::new());
    scripted.push(Script::Response {
        status: 503,
        headers: vec![("Retry-After".to_string(), "0".to_string())],
        body: b"busy".to_vec(),
    });
    scripted.push(Script::ok("ok"));
    let config = net();
    let url = RegistryUrl::parse("https://index.crates.io/3/s/ser").expect("url");
    let transport: Arc<dyn xqua_fetch::transport::Transport> = scripted.clone();
    let (status, _, body) = get_bytes(&transport, &url, &[], &config, 1024).expect("retry");
    assert_eq!(status, 200);
    assert_eq!(body, b"ok");
    assert_eq!(scripted.log().len(), 2);

    // A 404 is not retried.
    let scripted = Arc::new(ScriptedTransport::new());
    scripted.push(Script::status(404, Vec::new()));
    let url = RegistryUrl::parse("https://index.crates.io/3/s/ser").expect("url");
    let transport: Arc<dyn xqua_fetch::transport::Transport> = scripted.clone();
    let (status, _, _) = get_bytes(&transport, &url, &[], &config, 1024).expect("404");
    assert_eq!(status, 404);
    assert_eq!(scripted.log().len(), 1);

    // The body cap refuses one byte over.
    let error = read_capped(Box::new(std::io::Cursor::new(vec![0u8; 10])), 9).expect_err("cap");
    assert_eq!(error.code, "registry.body_too_large");
}

#[test]
fn test_registry_cache_integrity() {
    let home = home("cache-integrity");
    let host = host();
    let cache = CacheStore::new(&home, &host, "index.crates.io");
    let path = cache.index_path("3/s/ser");
    cache
        .store(&path, b"body", Some("etag".to_string()), None, 200, 1_000)
        .expect("store");
    let (body, meta) = cache.read(&path).expect("read");
    assert_eq!(body, b"body");
    assert_eq!(meta.body_sha256, sha256_hex(b"body"));
    assert!(cache.fresh(&meta, 600, 1_500));
    assert!(!cache.fresh(&meta, 600, 601_000));
    // A torn body is a miss and removes the meta.
    std::fs::write(&path, b"tampered").expect("tamper");
    assert!(cache.read(&path).is_none());
    assert!(!std::fs::metadata(format!("{}.meta.json", path.display())).is_ok());
}

#[test]
fn test_registry_sanitized_host() {
    assert_eq!(
        xqua_fetch::cache::sanitize_host("Index.Crates.IO"),
        "index.crates.io"
    );
    assert_eq!(
        xqua_fetch::cache::sanitize_host("127.0.0.1:8080"),
        "127.0.0.1_8080"
    );
}

#[test]
fn test_registry_loopback_dl_requires_loopback_registry() {
    let checksum = "0".repeat(64);
    // A crates.io config.json must not be able to point `dl` at loopback.
    for dl in ["http://127.0.0.1:9/crates", "http://localhost:9/crates"] {
        let error = download_url(dl, "index.crates.io", "serde", "1.0.229", &checksum)
            .expect_err("loopback dl for a non-loopback registry");
        assert_eq!(error.code, "registry.host_refused", "{dl}");
    }
    // A loopback test registry may serve its own crates from loopback.
    let url = download_url(
        "http://127.0.0.1:9/crates",
        "127.0.0.1",
        "serde",
        "1.0.229",
        &checksum,
    )
    .expect("loopback registry");
    assert_eq!(url.host(), "127.0.0.1");
    // The production pair is unchanged.
    download_url(
        "https://static.crates.io/crates",
        "index.crates.io",
        "serde",
        "1.0.229",
        &checksum,
    )
    .expect("static.crates.io");
    let error = download_url(
        "https://evil.example/crates",
        "index.crates.io",
        "serde",
        "1.0.229",
        &checksum,
    )
    .expect_err("foreign host");
    assert_eq!(error.code, "registry.host_refused");
}
