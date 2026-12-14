#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Cursor, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::json;
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_RECORD, DOMAIN_TREE, hash_bytes, hex_encode},
};
use xqua_remote::{
    ClientConfig, ObjectKind, ObjectRef, ObjectStore, RedactedSecret, RemoteCas, RemoteUrl,
    ServerConfig, SharedKind, StorageIndex, build_shared_envelope, build_ssh_args,
    constant_time_token_eq, decode_record_frame, encode_record_frame, open,
    parse_s3_shared_listing, parse_url, serve_stdio, sign_v4_request, start_server,
    url::parse_file_url_path, verify_shared_envelope,
};
use xqua_test_support::scratch;

const TEST_STDIO_DIR_ENV: &str = "XQUA_REMOTE_STDIO_FIXTURE_DIR";
const TEST_STDIO_RO_ENV: &str = "XQUA_REMOTE_STDIO_FIXTURE_RO";

#[test]
fn stdio_fixture_entry() {
    let Some(dir) = std::env::var_os(TEST_STDIO_DIR_ENV) else {
        return;
    };
    let read_only = std::env::var(TEST_STDIO_RO_ENV).is_ok_and(|v| v == "1");
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    use std::io::Write as _;
    writeln!(stdout, "\nXQUA_STDIO_READY").expect("ready");
    stdout.flush().expect("flush");
    serve_stdio(
        Path::new(&dir),
        read_only,
        10 * 1024 * 1024,
        1024 * 1024,
        stdin.lock(),
        stdout,
    )
    .expect("serve_stdio fixture");
}

fn make_blob(data: &[u8]) -> (BlobKey, Vec<u8>) {
    let key = BlobKey::parse(hex_encode(&hash_bytes(DOMAIN_BLOB, data))).unwrap();
    (key, data.to_vec())
}

fn make_tree(entries: &[(&str, &BlobKey)]) -> (TreeHash, Vec<u8>) {
    let arr: Vec<_> = entries
        .iter()
        .map(|(p, k)| json!({"path": p, "blob": k.as_str(), "mode": 0o644}))
        .collect();
    let manifest = canonical_json(&json!({"v": 1, "entries": arr})).unwrap();
    let key = TreeHash::parse(hex_encode(&hash_bytes(DOMAIN_TREE, &manifest))).unwrap();
    (key, manifest)
}

fn make_record(key_seed: &[u8], out_tree: &TreeHash) -> (String, Vec<u8>) {
    let key = hex_encode(&hash_bytes(DOMAIN_RECORD, key_seed));
    let payload = canonical_json(&json!({
        "key": key,
        "output_tree": out_tree.as_str(),
        "exit": 0,
    }))
    .unwrap();
    (key, payload)
}

fn roundtrip_all_operations(client: &dyn RemoteCas) {
    let caps = client.health().expect("health");
    assert_eq!(caps.protocol, "xqua-remote-v1");
    assert!(caps.capabilities.contains(&"cas-v1".to_string()));
    assert!(caps.capabilities.contains(&"shared-v1".to_string()));

    let (b_key, b_bytes) = make_blob(b"hello remote cas blob payload");
    let (t_key, t_bytes) = make_tree(&[("out/lib.rlib", &b_key)]);
    let (r_key, r_bytes) = make_record(b"action-1", &t_key);

    let refs = vec![
        ObjectRef {
            kind: ObjectKind::Blob,
            key: b_key.as_str().to_string(),
        },
        ObjectRef {
            kind: ObjectKind::Tree,
            key: t_key.as_str().to_string(),
        },
        ObjectRef {
            kind: ObjectKind::Record,
            key: r_key.clone(),
        },
    ];
    let missing = client.find_missing(&refs).expect("find_missing initial");
    assert_eq!(missing.len(), 3);

    assert_eq!(client.get_blob(&b_key).unwrap(), None);
    assert_eq!(client.get_tree(&t_key).unwrap(), None);
    assert_eq!(client.get_record(&r_key).unwrap(), None);

    client.put_blob(&b_key, &b_bytes).unwrap();
    client.put_tree(&t_key, &t_bytes).unwrap();
    client.put_record(&r_key, &r_bytes).unwrap();

    // Idempotent duplicate put succeeds.
    client.put_blob(&b_key, &b_bytes).unwrap();
    client.put_record(&r_key, &r_bytes).unwrap();

    let missing_after = client.find_missing(&refs).unwrap();
    assert!(missing_after.is_empty());

    assert_eq!(
        client.get_blob(&b_key).unwrap().as_deref(),
        Some(b_bytes.as_slice())
    );
    assert_eq!(
        client.get_tree(&t_key).unwrap().as_deref(),
        Some(t_bytes.as_slice())
    );
    assert_eq!(
        client.get_record(&r_key).unwrap().as_deref(),
        Some(r_bytes.as_slice())
    );

    let pre = hex_encode(&hash_bytes(DOMAIN_BLOB, b"unit-pre"));
    let unit_key = hex_encode(&hash_bytes(DOMAIN_BLOB, b"unit-key"));
    let env = build_shared_envelope(
        SharedKind::Compile,
        pre.clone(),
        unit_key.clone(),
        json!({
            "pre": pre,
            "key": unit_key,
            "outputs": {"rmeta": {"blob": b_key.as_str(), "bytes": b_bytes.len()}},
            "diagnostics": {"blob": b_key.as_str(), "bytes": b_bytes.len()},
        }),
        String::new(),
        vec![b_key.as_str().to_string()],
    )
    .unwrap();
    client.put_shared(&env).unwrap();
    let listed = client.list_shared(SharedKind::Compile, &pre).unwrap();
    assert_eq!(listed, vec![unit_key.clone()]);
    let fetched = client
        .get_shared(SharedKind::Compile, &pre, &unit_key)
        .unwrap()
        .expect("shared envelope");
    assert_eq!(fetched, env);
}

#[test]
fn test_url_parsing_and_security_allowlists() {
    // Explicit POSIX file:// parser + host-native parse_url check
    assert_eq!(
        parse_file_url_path("/var/cache/xqua", false).unwrap(),
        PathBuf::from("/var/cache/xqua")
    );
    #[cfg(unix)]
    {
        let parsed = parse_url("file:///var/cache/xqua", false).unwrap();
        assert_eq!(
            parsed,
            RemoteUrl::File {
                root: PathBuf::from("/var/cache/xqua")
            }
        );
    }
    #[cfg(windows)]
    {
        let parsed = parse_url("file:///C:/var/cache/xqua", false).unwrap();
        assert_eq!(
            parsed,
            RemoteUrl::File {
                root: PathBuf::from("C:/var/cache/xqua")
            }
        );
        assert_eq!(parsed.sanitized(), "file:///C:/var/cache/xqua");
    }

    // Windows drive & UNC helpers
    assert_eq!(
        parse_file_url_path("/C:/xqua/cache/", true).unwrap(),
        PathBuf::from("C:/xqua/cache")
    );
    assert_eq!(
        parse_file_url_path("fileserver/share/xqua/cache", true).unwrap(),
        PathBuf::from(r"\\fileserver\share\xqua\cache")
    );
    assert_eq!(
        parse_file_url_path("relative/path", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );
    assert_eq!(
        parse_url("file:///var/../etc/passwd", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );

    // Embedded credentials & query/fragment refused
    assert_eq!(
        parse_url("https://user:pass@cache.example.com/x", false)
            .unwrap_err()
            .code,
        "workspace.remote_token_forbidden"
    );
    assert_eq!(
        parse_url("https://cache.example.com/?token=abc", false)
            .unwrap_err()
            .code,
        "workspace.remote_token_forbidden"
    );
    assert_eq!(
        parse_url("s3://AKIA:SECRET@my-bucket", false)
            .unwrap_err()
            .code,
        "workspace.remote_token_forbidden"
    );
    assert_eq!(
        parse_url("ssh://user:pass@host/var/cache", false)
            .unwrap_err()
            .code,
        "workspace.remote_token_forbidden"
    );

    // Non-loopback http:// refused without allow_insecure_http
    assert_eq!(
        parse_url("http://cache.internal/cas", false)
            .unwrap_err()
            .code,
        "remote.tls_required"
    );
    assert!(parse_url("http://cache.internal/cas", true).is_ok());
    assert!(parse_url("http://127.0.0.1:7878/team", false).is_ok());
    assert!(parse_url("http://[::1]:7878", false).is_ok());

    // Positive ssh:// allowlists
    assert_eq!(
        parse_url("ssh://-oProxyCommand=id@host/var/cache", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );
    assert_eq!(
        parse_url("ssh://user@-host/var/cache", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );
    assert_eq!(
        parse_url("ssh://user@host/var/cache;id", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );
    assert_eq!(
        parse_url("ssh://user@host/var/../cache", false)
            .unwrap_err()
            .code,
        "remote.bad_url"
    );
    let ssh_ok = parse_url(
        "ssh://ci_bot@build.example.com:2222/var/lib/xqua-cas",
        false,
    )
    .unwrap();
    let args = build_ssh_args(
        Some("ci_bot"),
        "build.example.com",
        Some(2222),
        "/var/lib/xqua-cas",
        10,
    );
    assert_eq!(
        args,
        vec![
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-T",
            "-p",
            "2222",
            "--",
            "ci_bot@build.example.com",
            "xqua",
            "server",
            "--stdio",
            "--data-dir",
            "/var/lib/xqua-cas"
        ]
    );
    assert!(!args.last().unwrap().contains('\''));
    assert_eq!(
        ssh_ok.sanitized(),
        "ssh://ci_bot@build.example.com:2222/var/lib/xqua-cas"
    );
}

#[test]
fn test_redacted_secret_and_constant_time_eq() {
    assert!(RedactedSecret::new("").is_none());
    let sec = RedactedSecret::new("super-secret-token-value").unwrap();
    assert_eq!(format!("{sec:?}"), "[REDACTED]");
    assert_eq!(format!("{sec}"), "[REDACTED]");
    assert!(!format!("{sec:?}").contains("super-secret"));
    assert!(constant_time_token_eq("super-secret-token-value", &sec));
    assert!(!constant_time_token_eq("super-secret-token-valu", &sec));
    assert!(!constant_time_token_eq("super-secret-token-value2", &sec));
}

#[test]
fn test_xqr1_and_shared_envelope_verification() {
    let (_, tree_bytes) = make_tree(&[]);
    let tree_key = TreeHash::parse(hex_encode(&hash_bytes(DOMAIN_TREE, &tree_bytes))).unwrap();
    let (r_key, r_bytes) = make_record(b"rec-1", &tree_key);

    let mut frame = encode_record_frame(&r_key, &r_bytes).unwrap();
    assert_eq!(decode_record_frame(&r_key, &frame).unwrap(), r_bytes);

    // Tamper payload -> hash_mismatch
    let last = frame.len() - 1;
    frame[last] ^= 0x01;
    assert_eq!(
        decode_record_frame(&r_key, &frame).unwrap_err().code,
        "remote.hash_mismatch"
    );

    // Wrong key -> corrupt
    let other_key = hex_encode(&hash_bytes(DOMAIN_RECORD, b"other"));
    assert_eq!(
        decode_record_frame(&other_key, &encode_record_frame(&r_key, &r_bytes).unwrap())
            .unwrap_err()
            .code,
        "remote.corrupt"
    );

    // All-zero key refused
    let zero_key = "0".repeat(64);
    assert_eq!(
        encode_record_frame(&zero_key, b"{}").unwrap_err().code,
        "remote.corrupt"
    );

    // Shared envelope validation
    let pre = hex_encode(&hash_bytes(DOMAIN_BLOB, b"pre-1"));
    let ukey = hex_encode(&hash_bytes(DOMAIN_BLOB, b"ukey-1"));
    let (b1, _) = make_blob(b"b1");
    let (b2, _) = make_blob(b"b2");
    let mut env = build_shared_envelope(
        SharedKind::Compile,
        pre.clone(),
        ukey.clone(),
        json!({
            "pre": pre,
            "key": ukey,
            "outputs": {"rmeta": {"blob": b1.as_str()}},
            "diagnostics": {"blob": b2.as_str()},
        }),
        String::new(),
        vec![
            b2.as_str().to_string(),
            b1.as_str().to_string(),
            b1.as_str().to_string(),
        ],
    )
    .unwrap();
    let mut expected_blobs = vec![b1.as_str().to_string(), b2.as_str().to_string()];
    expected_blobs.sort();
    assert_eq!(env.blobs, expected_blobs);
    verify_shared_envelope(&env, SharedKind::Compile, &pre, &ukey).unwrap();

    // Tampered digest
    env.digest = hex_encode(&hash_bytes(DOMAIN_BLOB, b"bad"));
    assert_eq!(
        verify_shared_envelope(&env, SharedKind::Compile, &pre, &ukey)
            .unwrap_err()
            .code,
        "remote.hash_mismatch"
    );

    // Cross-check failure (entry blob absent from envelope.blobs)
    let (b3, _) = make_blob(b"b3");
    assert_eq!(
        build_shared_envelope(
            SharedKind::Compile,
            pre.clone(),
            ukey.clone(),
            json!({"outputs": {"rmeta": {"blob": b3.as_str()}}}),
            String::new(),
            vec![b1.as_str().to_string()],
        )
        .unwrap_err()
        .code,
        "remote.corrupt"
    );
}

#[test]
fn test_file_transport_roundtrip_and_symlinks() {
    let dir = scratch("remote-file-rt");
    let url = RemoteUrl::File { root: dir.clone() };
    let client = open(&url, ClientConfig::default()).unwrap();
    assert_eq!(client.transport_name(), "file");
    roundtrip_all_operations(client.as_ref());

    #[cfg(unix)]
    {
        let sym_root = scratch("remote-file-sym").join("link_root");
        std::os::unix::fs::symlink(&dir, &sym_root).unwrap();
        let sym_client =
            open(&RemoteUrl::File { root: sym_root }, ClientConfig::default()).unwrap();
        assert_eq!(
            sym_client.health().unwrap_err().code,
            "remote.symlink_refused"
        );

        let sub_dir = scratch("remote-file-sub");
        let v1_blobs = sub_dir.join("v1").join("blobs");
        std::fs::create_dir_all(sub_dir.join("v1")).unwrap();
        std::os::unix::fs::symlink(&dir, &v1_blobs).unwrap();
        let sub_client = open(&RemoteUrl::File { root: sub_dir }, ClientConfig::default()).unwrap();
        let (b_key, b_bytes) = make_blob(b"symlink-segment");
        assert_eq!(
            sub_client.put_blob(&b_key, &b_bytes).unwrap_err().code,
            "remote.symlink_refused"
        );
    }
}

#[test]
fn test_http_server_roundtrip_rbac_ui_smuggling_and_eviction() {
    let data_dir = scratch("remote-http-srv");
    let read_tok = RedactedSecret::new("read-token-alpha").unwrap();
    let write_tok = RedactedSecret::new("write-token-beta").unwrap();

    // Non-loopback bind without write token or --read-only refused
    let bad_cfg = ServerConfig {
        listen: "0.0.0.0:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        prefix: String::new(),
        read_token: Some(read_tok.clone()),
        write_token: None,
        read_only: false,
        max_bytes: 1024 * 1024,
        max_blob_bytes: 1024 * 1024,
        max_connections: 16,
        ui: false,
    };
    assert_eq!(
        start_server(bad_cfg).unwrap_err().code,
        "server.insecure_bind"
    );

    // Duplicate tokens refused
    let dup_cfg = ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        prefix: String::new(),
        read_token: Some(read_tok.clone()),
        write_token: Some(read_tok.clone()),
        read_only: false,
        max_bytes: 1024 * 1024,
        max_blob_bytes: 1024 * 1024,
        max_connections: 16,
        ui: false,
    };
    assert_eq!(
        start_server(dup_cfg).unwrap_err().code,
        "server.duplicate_tokens"
    );

    let mut srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        prefix: "team".to_string(),
        read_token: Some(read_tok.clone()),
        write_token: Some(write_tok.clone()),
        read_only: false,
        max_bytes: 4096,
        max_blob_bytes: 4096,
        max_connections: 8,
        ui: true,
    })
    .unwrap();

    let base_url = parse_url(&srv.url(), false).unwrap();

    // Write client roundtrip
    let writer = open(
        &base_url,
        ClientConfig {
            token: Some(write_tok.clone()),
            retries: 1,
            ..ClientConfig::default()
        },
    )
    .unwrap();
    roundtrip_all_operations(writer.as_ref());

    // Read-only token can read, gets 403 remote.forbidden on PUT
    let reader = open(
        &base_url,
        ClientConfig {
            token: Some(read_tok.clone()),
            retries: 1,
            ..ClientConfig::default()
        },
    )
    .unwrap();
    let (b_new, b_new_bytes) = make_blob(b"pr-ci-cannot-write");
    assert_eq!(
        reader.put_blob(&b_new, &b_new_bytes).unwrap_err().code,
        "remote.forbidden"
    );

    // Unauthenticated client gets 401 before 403 on PUT
    let unauth = open(
        &base_url,
        ClientConfig {
            token: None,
            retries: 1,
            ..ClientConfig::default()
        },
    )
    .unwrap();
    assert_eq!(
        unauth.put_blob(&b_new, &b_new_bytes).unwrap_err().code,
        "remote.unauthorized"
    );
    assert_eq!(
        unauth.get_blob(&b_new).unwrap_err().code,
        "remote.unauthorized"
    );
    // /v1/health stays public
    assert!(unauth.health().is_ok());

    // --ui HTML exposes zero tokens and carries strict security headers
    let ui_resp = raw_http(
        srv.addr(),
        &format!(
            "GET /team/ HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            read_tok.expose()
        ),
    );
    assert!(ui_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        ui_resp.contains("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'")
    );
    assert!(ui_resp.contains("X-Content-Type-Options: nosniff"));
    assert!(ui_resp.contains("Cache-Control: no-store"));
    assert!(!ui_resp.contains(read_tok.expose()));
    assert!(!ui_resp.contains(write_tok.expose()));

    // HTTP/1.1 smuggling & malformed request checks
    let chunked = raw_http(
        srv.addr(),
        "PUT /team/v1/blobs/0000 HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert!(chunked.starts_with("HTTP/1.1 501 "));

    let te_cl = raw_http(
        srv.addr(),
        "PUT /team/v1/blobs/0000 HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(te_cl.starts_with("HTTP/1.1 400 "));

    let dup_cl = raw_http(
        srv.addr(),
        "PUT /team/v1/blobs/0000 HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
    );
    assert!(dup_cl.starts_with("HTTP/1.1 400 "));

    let plus_cl = raw_http(
        srv.addr(),
        "PUT /team/v1/blobs/0000 HTTP/1.1\r\nHost: x\r\nContent-Length: +10\r\n\r\n",
    );
    assert!(plus_cl.starts_with("HTTP/1.1 400 "));

    let obs_fold = raw_http(
        srv.addr(),
        "GET /team/v1/health HTTP/1.1\r\nHost: x\r\n continued: yes\r\n\r\n",
    );
    assert!(obs_fold.starts_with("HTTP/1.1 400 "));

    let get_cl = raw_http(
        srv.addr(),
        "GET /team/v1/health HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert!(get_cl.starts_with("HTTP/1.1 400 "));

    let trav = raw_http(
        srv.addr(),
        "GET /team/v1/blobs/../stats HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(trav.starts_with("HTTP/1.1 400 "));

    let pct = raw_http(
        srv.addr(),
        "GET /team/v1/blobs/%2e%2e HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    assert!(pct.starts_with("HTTP/1.1 400 "));

    // Eviction capped <= 4096 bytes after uploading multiple 1500-byte blobs
    for i in 0u8..5 {
        let payload = vec![i + 1; 1500];
        let (k, bytes) = make_blob(&payload);
        writer.put_blob(&k, &bytes).unwrap();
    }
    let stats = srv.stats();
    assert!(stats.used_bytes <= 4096, "used_bytes={}", stats.used_bytes);
    assert!(stats.evictions >= 1);

    srv.shutdown();
}

#[test]
fn test_lru_eviction_referencers_first_and_inflight_pin() {
    let dir = scratch("remote-evict-pin");
    let store = ObjectStore::new(dir);
    let (b1, b1_bytes) = make_blob(&[1u8; 600]);
    let (b2, b2_bytes) = make_blob(&[2u8; 600]);
    let (t1, t1_bytes) = make_tree(&[("a", &b1)]);
    let (r1, r1_bytes) = make_record(b"rec-evict", &t1);

    let _ = store.put_blob(&b1, &b1_bytes).unwrap();
    let _ = store.put_blob(&b2, &b2_bytes).unwrap();
    let _ = store.put_tree(&t1, &t1_bytes).unwrap();
    let _ = store.put_record(&r1, &r1_bytes).unwrap();

    let index = StorageIndex::scan_store(&store).unwrap();
    assert_eq!(index.stats().blobs, 2);
    assert_eq!(index.stats().trees, 1);
    assert_eq!(index.stats().records, 1);

    // Pin b1 as an inflight read while enforcing a tight max_bytes = 1024
    let pin = index.pin_read(xqua_remote::IndexedObject::cas(
        ObjectKind::Blob,
        b1.as_str(),
    ));
    let _ = index.maybe_evict(&store, 1024);

    // Referencers (record, tree) and unpinned blob b2 should evict before pinned b1
    assert!(
        store.get_blob(&b1).unwrap().is_some(),
        "pinned blob must survive"
    );
    assert!(
        store.get_record(&r1).unwrap().is_none(),
        "record referencer evicts first"
    );
    assert!(
        store.get_tree(&t1).unwrap().is_none(),
        "tree evicts before blob"
    );

    drop(pin);
    let _ = index.maybe_evict(&store, 1024);
    assert!(index.stats().used_bytes <= 1024);
}

#[test]
fn test_server_conn_guard_503() {
    let dir = scratch("remote-conn-guard");
    let mut srv = start_server(ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        prefix: String::new(),
        read_token: None,
        write_token: None,
        read_only: false,
        max_bytes: 1024 * 1024,
        max_blob_bytes: 1024 * 1024,
        max_connections: 1,
        ui: false,
    })
    .unwrap();

    // Hold the single connection slot open without sending headers
    let mut held = TcpStream::connect(srv.addr()).unwrap();
    held.write_all(b"GET /v1/health HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let second = raw_http(
        srv.addr(),
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(second.starts_with("HTTP/1.1 503 "), "got: {second}");
    assert!(second.contains("Retry-After: 1"));

    drop(held);
    srv.shutdown();
}

#[test]
fn test_s3_sigv4_vector_shared_listing_and_mock_server() {
    // Verify SigV4 against official AWS S3 example inputs
    let signed = sign_v4_request(
        "GET",
        "examplebucket.s3.amazonaws.com",
        None,
        true,
        "/test.txt",
        &[],
        b"",
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        1_369_353_600, // 2013-05-24T00:00:00Z
    );
    assert_eq!(signed.amz_date, "20130524T000000Z");
    assert_eq!(signed.host_header, "examplebucket.s3.amazonaws.com");
    assert_eq!(
        signed.payload_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // Exact signature from AWS SigV4 S3 GetObject vector (host;x-amz-content-sha256;x-amz-date)
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4"
    );

    // Non-default port included in signed host header
    let signed_port = sign_v4_request(
        "GET",
        "127.0.0.1",
        Some(9000),
        false,
        "/bucket/key",
        &[("prefix", "v1/shared/")],
        b"",
        "us-east-1",
        "AKID",
        "SECRET",
        Some("TOK"),
        1_700_000_000,
    );
    assert_eq!(signed_port.host_header, "127.0.0.1:9000");
    assert!(signed_port.authorization.contains("x-amz-security-token"));

    // >16 shared ordering in XML listing (newest first)
    let pre = "a".repeat(64);
    let prefix = format!("team/v1/shared/compile/aa/{pre}/");
    let mut xml = String::from("<ListBucketResult>");
    let mut expected_keys = Vec::new();
    for i in 0u8..20 {
        let k = hex_encode(&hash_bytes(DOMAIN_BLOB, &[i]));
        let ts = format!("2026-12-14T10:{i:02}:00Z");
        xml.push_str(&format!(
            "<Contents><Key>{prefix}{k}.json</Key><LastModified>{ts}</LastModified></Contents>"
        ));
        expected_keys.push((ts, k));
    }
    xml.push_str("</ListBucketResult>");
    expected_keys.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let parsed_keys = parse_s3_shared_listing(&xml, &prefix).unwrap();
    assert_eq!(parsed_keys.len(), 16);
    assert_eq!(
        parsed_keys,
        expected_keys
            .into_iter()
            .take(16)
            .map(|(_, k)| k)
            .collect::<Vec<_>>()
    );

    // Mock S3 server roundtrip
    let mock = MockS3::start();
    let s3_url = parse_url("s3://test-bucket/ci-cache", false).unwrap();
    let cfg = ClientConfig {
        allow_insecure_http: false,
        s3_endpoint: Some(format!("http://127.0.0.1:{}", mock.port)),
        aws_region: Some("us-east-1".to_string()),
        aws_access_key_id: Some("TESTKEY".to_string()),
        aws_secret_access_key: RedactedSecret::new("TESTSECRET"),
        retries: 1,
        ..ClientConfig::default()
    };
    let client = open(&s3_url, cfg).unwrap();
    roundtrip_all_operations(client.as_ref());
    mock.stop();
}

#[test]
fn test_ssh_with_program_and_stdio_rejected_put_no_desync() {
    let dir = scratch("remote-ssh-stdio");
    let exe = std::env::current_exe().unwrap();

    // Direct stdio stream test: rejected put (read_only) drains exact payload_len without desync
    let (b_key, b_bytes) = make_blob(b"drain-me-completely-without-desync");
    let reqs = format!(
        "{{\"v\":1,\"id\":1,\"op\":\"put\",\"kind\":\"blob\",\"key\":\"{}\",\"digest\":\"{}\",\"payload_len\":{}}}\n",
        b_key.as_str(),
        b_key.as_str(),
        b_bytes.len()
    );
    let mut input_bytes = reqs.into_bytes();
    input_bytes.extend_from_slice(&b_bytes);
    input_bytes.extend_from_slice(br#"{"v":1,"id":2,"op":"health"}"#);
    input_bytes.push(b'\n');

    let mut output = Vec::new();
    serve_stdio(
        &dir,
        true,
        1024 * 1024,
        1024 * 1024,
        BufReader::new(Cursor::new(input_bytes)),
        &mut output,
    )
    .unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["ok"], false);
    assert_eq!(r1["code"], "remote.read_only");
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["writable"], false);

    // End-to-end SshTransport::with_program -> serve_stdio via env wrapper
    #[cfg(unix)]
    {
        let script_dir = scratch("remote-ssh-wrap");
        let wrapper = script_dir.join("ssh-wrap.sh");
        let script = format!(
            "#!/bin/sh\nexport {TEST_STDIO_DIR_ENV}='{}'\n'{}' --exact stdio_fixture_entry --nocapture | {{ while IFS= read -r line; do case \"$line\" in *XQUA_STDIO_READY) break ;; esac; done; exec cat; }}\n",
            dir.display(),
            exe.display(),
        );
        std::fs::write(&wrapper, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ssh_client = xqua_remote::SshTransport::with_program(
            wrapper,
            Vec::new(),
            "ssh://mock@localhost/remote".to_string(),
            ClientConfig {
                retries: 1,
                connect_timeout: Duration::from_secs(30),
                ..ClientConfig::default()
            },
        );
        roundtrip_all_operations(&ssh_client);
    }
    let _ = exe;
}

#[test]
fn test_stale_part_sweep() {
    let dir = scratch("remote-part-sweep");
    let store = ObjectStore::new(dir.clone());
    let tmp = dir.join("v1").join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let stale = tmp.join("1-0000000000000001.part");
    let fresh = tmp.join("2-0000000000000002.part");
    std::fs::write(&stale, b"old").unwrap();
    std::fs::write(&fresh, b"new").unwrap();
    // Set stale mtime to 2 hours ago using File::set_modified
    let old_time = std::time::SystemTime::now() - Duration::from_secs(7_200);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    let swept = store.sweep_stale_parts(3600).unwrap();
    assert_eq!(swept, 1);
    assert!(!stale.exists());
    assert!(fresh.exists());
}

fn raw_http(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

struct MockS3 {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

type S3Objects = BTreeMap<String, (Vec<u8>, String)>;

impl MockS3 {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = Arc::clone(&stop);
        let objects: Arc<Mutex<S3Objects>> = Arc::new(Mutex::new(BTreeMap::new()));
        let seq = Arc::new(AtomicUsize::new(1));

        let handle = std::thread::spawn(move || {
            while !stop_loop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let objects = Arc::clone(&objects);
                        let seq = Arc::clone(&seq);
                        std::thread::spawn(move || handle_mock_s3_conn(stream, &objects, &seq));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], self.port)));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_s3_conn(
    mut stream: TcpStream,
    objects: &Mutex<BTreeMap<String, (Vec<u8>, String)>>,
    seq: &AtomicUsize,
) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = line.trim_end().split(' ').collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let mut cl = 0usize;
    let mut has_sigv4 = false;
    let mut has_sha256 = false;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            return;
        }
        let h_trim = h.trim_end();
        if h_trim.is_empty() {
            break;
        }
        if let Some((k, v)) = h_trim.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization")
                && v.trim().starts_with("AWS4-HMAC-SHA256 ")
            {
                has_sigv4 = true;
            } else if k.eq_ignore_ascii_case("x-amz-content-sha256") {
                has_sha256 = true;
            }
        }
    }
    let mut body = vec![0u8; cl];
    if cl > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    if !has_sigv4 || !has_sha256 {
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let key = path.trim_start_matches("/test-bucket/");
    match method {
        "PUT" => {
            let n = seq.fetch_add(1, Ordering::Relaxed);
            let ts = format!("2026-12-14T12:00:{:02}Z", n % 60);
            objects.lock().unwrap().insert(key.to_string(), (body, ts));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
        "HEAD" => {
            let exists = objects.lock().unwrap().contains_key(key);
            if exists {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        "GET" if query.contains("list-type=2") => {
            let prefix = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("prefix="))
                .unwrap_or("")
                .replace("%2F", "/");
            let map = objects.lock().unwrap();
            let mut xml = String::from("<ListBucketResult>");
            for (k, (_, ts)) in map.iter() {
                if k.starts_with(&prefix) {
                    xml.push_str(&format!(
                        "<Contents><Key>{k}</Key><LastModified>{ts}</LastModified></Contents>"
                    ));
                }
            }
            xml.push_str("</ListBucketResult>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                xml.len(),
                xml
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        "GET" => {
            if let Some((data, _)) = objects.lock().unwrap().get(key).cloned() {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&data);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        _ => {
            let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    }
}
