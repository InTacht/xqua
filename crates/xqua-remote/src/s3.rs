//! `s3://` remote CAS transport with pure-Rust AWS SigV4 signing.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use ring::hmac;
use sha2::{Digest, Sha256};
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, Host, Result};

use crate::{
    ClientConfig, ObjectKind, ObjectRef, RemoteCapabilities, RemoteCas, RemoteUrl, SharedKind,
    frame::{
        MAX_RECORD_BYTES, MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES,
        RECORD_FRAME_HEADER_LEN, SharedUnitEnvelope, decode_record_frame, encode_record_frame,
        verify_shared_envelope,
    },
    http::{HttpResponse, backoff_delay, execute_ureq_watchdog, retryable_error, retryable_status},
    url::is_loopback,
};

const MAX_LIST_XML_BYTES: u64 = 4 * 1024 * 1024;
const MAX_S3_ERROR_BODY: u64 = 16 * 1024;

#[derive(Clone, Debug)]
struct EndpointSpec {
    scheme: String,
    host: String,
    port: Option<u16>,
    base_path: String,
    path_style: bool,
}

/// Signed HTTP headers produced by [`sign_v4_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedV4 {
    pub host_header: String,
    pub amz_date: String,
    pub payload_sha256: String,
    pub authorization: String,
    pub security_token: Option<String>,
}

/// Amazon S3 or S3-compatible object store transport (`s3://bucket[/prefix]`).
pub struct S3Transport {
    bucket: String,
    prefix: String,
    sanitized: String,
    config: ClientConfig,
    agent: Arc<ureq::Agent>,
    custom_endpoint: Option<EndpointSpec>,
}

impl S3Transport {
    /// Construct a lazy `s3://` transport (validates endpoint TLS rules, zero network I/O).
    pub fn new(bucket: String, prefix: String, config: ClientConfig) -> Result<Self> {
        let sanitized = RemoteUrl::S3 {
            bucket: bucket.clone(),
            prefix: prefix.clone(),
        }
        .sanitized();
        let custom_endpoint = match config.s3_endpoint.as_deref() {
            Some(ep) if !ep.trim().is_empty() => {
                Some(parse_endpoint(ep.trim(), config.allow_insecure_http)?)
            }
            _ => None,
        };
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(config.connect_timeout)
            .timeout_read(config.read_timeout)
            .timeout_write(config.read_timeout)
            .build();
        Ok(Self {
            bucket,
            prefix,
            sanitized,
            config,
            agent: Arc::new(agent),
            custom_endpoint,
        })
    }

    fn require_creds(&self) -> Result<(&str, &str, &str, Option<&str>)> {
        let region = self
            .config
            .aws_region
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "remote.auth_missing",
                    "AWS_REGION or AWS_DEFAULT_REGION is required for s3:// remotes",
                )
            })?;
        let access_key = self
            .config
            .aws_access_key_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "remote.auth_missing",
                    "AWS_ACCESS_KEY_ID is required for s3:// remotes",
                )
            })?;
        let secret_key = self
            .config
            .aws_secret_access_key
            .as_ref()
            .map(|s| s.expose())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "remote.auth_missing",
                    "AWS_SECRET_ACCESS_KEY is required for s3:// remotes",
                )
            })?;
        let session_token = self
            .config
            .aws_session_token
            .as_ref()
            .map(|s| s.expose())
            .filter(|s| !s.is_empty());
        Ok((region, access_key, secret_key, session_token))
    }

    fn resolve_endpoint(&self, region: &str) -> EndpointSpec {
        if let Some(ep) = &self.custom_endpoint {
            return ep.clone();
        }
        let path_style = self.config.s3_path_style || self.bucket.contains('.');
        if path_style {
            EndpointSpec {
                scheme: "https".to_string(),
                host: format!("s3.{region}.amazonaws.com"),
                port: None,
                base_path: String::new(),
                path_style: true,
            }
        } else {
            EndpointSpec {
                scheme: "https".to_string(),
                host: format!("{}.s3.{region}.amazonaws.com", self.bucket),
                port: None,
                base_path: String::new(),
                path_style: false,
            }
        }
    }

    fn build_uri_and_url(
        &self,
        ep: &EndpointSpec,
        object_key: Option<&str>,
        query: &[(&str, &str)],
    ) -> (String, String) {
        let mut raw_path = String::new();
        if !ep.base_path.is_empty() {
            raw_path.push('/');
            raw_path.push_str(ep.base_path.trim_matches('/'));
        }
        if ep.path_style {
            raw_path.push('/');
            raw_path.push_str(&self.bucket);
        }
        if let Some(key) = object_key
            && !key.is_empty()
        {
            raw_path.push('/');
            raw_path.push_str(key.trim_start_matches('/'));
        }
        if raw_path.is_empty() {
            raw_path.push('/');
        }
        let canonical_uri = encode_uri_path(&raw_path);
        let canonical_query = encode_canonical_query(query);
        let port_part = match ep.port {
            Some(p) => format!(":{p}"),
            None => String::new(),
        };
        let url = if canonical_query.is_empty() {
            format!("{}://{}{}{}", ep.scheme, ep.host, port_part, canonical_uri)
        } else {
            format!(
                "{}://{}{}{}?{}",
                ep.scheme, ep.host, port_part, canonical_uri, canonical_query
            )
        };
        (canonical_uri, url)
    }

    fn signed_request(
        &self,
        method: &str,
        object_key: Option<&str>,
        query: &[(&str, &str)],
        body: Option<&[u8]>,
        cap: u64,
    ) -> Result<HttpResponse> {
        let (region, access_key, secret_key, session_token) = self.require_creds()?;
        let ep = self.resolve_endpoint(region);
        let (canonical_uri, url) = self.build_uri_and_url(&ep, object_key, query);
        let tls = ep.scheme == "https";
        let payload = body.unwrap_or(&[]);

        let max_attempts = self.config.retries.max(1);
        let mut attempt_num = 0u32;
        loop {
            attempt_num += 1;
            let unix_secs = Host::real().clock.wall_ms() / 1000;
            let signed = sign_v4_request(
                method,
                &ep.host,
                ep.port,
                tls,
                &canonical_uri,
                query,
                payload,
                region,
                access_key,
                secret_key,
                session_token,
                unix_secs,
            );
            let mut headers = vec![
                ("Connection".to_string(), "close".to_string()),
                ("Host".to_string(), signed.host_header),
                ("x-amz-date".to_string(), signed.amz_date),
                ("x-amz-content-sha256".to_string(), signed.payload_sha256),
                ("Authorization".to_string(), signed.authorization),
            ];
            if let Some(tok) = signed.security_token {
                headers.push(("x-amz-security-token".to_string(), tok));
            }
            match execute_ureq_watchdog(
                &self.agent,
                method,
                &url,
                &headers,
                body,
                cap,
                self.config.request_timeout,
            ) {
                Ok(resp) => {
                    if retryable_status(resp.0) && attempt_num < max_attempts {
                        std::thread::sleep(backoff_delay(attempt_num, &resp.1));
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if retryable_error(&err) && attempt_num < max_attempts {
                        std::thread::sleep(backoff_delay(attempt_num, &[]));
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    fn object_key(&self, kind: ObjectKind, key: &str) -> String {
        format!(
            "{}v1/{}/{}/{}/{}",
            self.prefix,
            kind.plural(),
            &key[0..2],
            &key[2..4],
            key
        )
    }

    fn shared_dir_prefix(&self, kind: SharedKind, pre: &str) -> String {
        format!(
            "{}v1/shared/{}/{}/{}/",
            self.prefix,
            kind.as_str(),
            &pre[0..2],
            pre
        )
    }

    fn shared_object_key(&self, kind: SharedKind, pre: &str, key: &str) -> String {
        format!("{}{}.json", self.shared_dir_prefix(kind, pre), key)
    }
}

impl RemoteCas for S3Transport {
    fn transport_name(&self) -> &'static str {
        "s3"
    }

    fn sanitized_url(&self) -> String {
        self.sanitized.clone()
    }

    fn health(&self) -> Result<RemoteCapabilities> {
        let prefix_arg = format!("{}v1/", self.prefix);
        let (status, _, body) = self.signed_request(
            "GET",
            None,
            &[
                ("list-type", "2"),
                ("max-keys", "1"),
                ("prefix", &prefix_arg),
            ],
            None,
            MAX_LIST_XML_BYTES,
        )?;
        if status != 200 {
            return Err(map_s3_error(status, &body));
        }
        Ok(RemoteCapabilities {
            protocol: "xqua-remote-v1".to_string(),
            transport: "s3".to_string(),
            capabilities: vec!["cas-v1".to_string(), "shared-v1".to_string()],
            server_version: None,
            writable: None,
        })
    }

    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.require_creds()?;
        let workers = self.config.max_concurrency.clamp(1, 8).min(refs.len());
        let next = AtomicUsize::new(0);
        let missing = Mutex::new(vec![false; refs.len()]);
        let first_err: Mutex<Option<Error>> = Mutex::new(None);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .is_some()
                        {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= refs.len() {
                            break;
                        }
                        let obj = &refs[idx];
                        if !is_hex64(&obj.key) {
                            let mut err_slot = first_err.lock().unwrap_or_else(|p| p.into_inner());
                            if err_slot.is_none() {
                                *err_slot = Some(Error::invariant(
                                    "remote.corrupt",
                                    "object key must be 64 lowercase hex",
                                ));
                            }
                            break;
                        }
                        let s3_key = self.object_key(obj.kind, &obj.key);
                        match self.signed_request("HEAD", Some(&s3_key), &[], None, 0) {
                            Ok((200, _, _)) => {}
                            Ok((404, _, _)) => {
                                missing.lock().unwrap_or_else(|p| p.into_inner())[idx] = true;
                            }
                            Ok((status, _, body)) => {
                                let mut err_slot =
                                    first_err.lock().unwrap_or_else(|p| p.into_inner());
                                if err_slot.is_none() {
                                    *err_slot = Some(map_s3_error(status, &body));
                                }
                                break;
                            }
                            Err(err) => {
                                let mut err_slot =
                                    first_err.lock().unwrap_or_else(|p| p.into_inner());
                                if err_slot.is_none() {
                                    *err_slot = Some(err);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(err);
        }
        let flags = missing.into_inner().unwrap_or_else(|p| p.into_inner());
        Ok(refs
            .iter()
            .zip(flags)
            .filter_map(|(r, is_miss)| if is_miss { Some(r.clone()) } else { None })
            .collect())
    }

    fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
        let s3_key = self.object_key(ObjectKind::Blob, key.as_str());
        let (status, _, body) =
            self.signed_request("GET", Some(&s3_key), &[], None, self.config.max_blob_bytes)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_s3_error(status, &body));
        }
        if hex_encode(&hash_bytes(DOMAIN_BLOB, &body)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("s3 blob {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        Ok(Some(body))
    }

    fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 > self.config.max_blob_bytes {
            return Err(Error::operational(
                "remote.body_too_large",
                format!("blob exceeds {} byte cap", self.config.max_blob_bytes),
            ));
        }
        if hex_encode(&hash_bytes(DOMAIN_BLOB, bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("blob {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        let s3_key = self.object_key(ObjectKind::Blob, key.as_str());
        let (status, _, body) =
            self.signed_request("PUT", Some(&s3_key), &[], Some(bytes), MAX_S3_ERROR_BODY)?;
        if matches!(status, 200 | 201 | 204) {
            Ok(())
        } else {
            Err(map_s3_error(status, &body))
        }
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        let s3_key = self.object_key(ObjectKind::Tree, key.as_str());
        let (status, _, body) =
            self.signed_request("GET", Some(&s3_key), &[], None, MAX_TREE_BYTES as u64)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_s3_error(status, &body));
        }
        if hex_encode(&hash_bytes(DOMAIN_TREE, &body)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("s3 tree {} failed BLAKE3 verification", key.as_str()),
            ));
        }
        validate_tree_manifest(&body).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        Ok(Some(body))
    }

    fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "tree manifest exceeds 16 MiB cap",
            ));
        }
        if hex_encode(&hash_bytes(DOMAIN_TREE, bytes)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("tree {} BLAKE3 digest mismatch", key.as_str()),
            ));
        }
        validate_tree_manifest(bytes).map_err(|e| Error::invariant("remote.corrupt", e.message))?;
        let s3_key = self.object_key(ObjectKind::Tree, key.as_str());
        let (status, _, body) =
            self.signed_request("PUT", Some(&s3_key), &[], Some(bytes), MAX_S3_ERROR_BODY)?;
        if matches!(status, 200 | 201 | 204) {
            Ok(())
        } else {
            Err(map_s3_error(status, &body))
        }
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let _ = crate::frame::validate_record_key(key)?;
        let s3_key = self.object_key(ObjectKind::Record, key);
        let cap = (RECORD_FRAME_HEADER_LEN + MAX_RECORD_BYTES) as u64;
        let (status, _, frame) = self.signed_request("GET", Some(&s3_key), &[], None, cap)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_s3_error(status, &frame));
        }
        let payload = decode_record_frame(key, &frame)?;
        Ok(Some(payload))
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        let frame = encode_record_frame(key, payload)?;
        let s3_key = self.object_key(ObjectKind::Record, key);
        let (status, _, body) =
            self.signed_request("PUT", Some(&s3_key), &[], Some(&frame), MAX_S3_ERROR_BODY)?;
        if matches!(status, 200 | 201 | 204) {
            Ok(())
        } else {
            Err(map_s3_error(status, &body))
        }
    }

    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre must be 64 lowercase hex",
            ));
        }
        let prefix_arg = self.shared_dir_prefix(kind, pre);
        let (status, _, body) = self.signed_request(
            "GET",
            None,
            &[
                ("list-type", "2"),
                ("max-keys", "1000"),
                ("prefix", &prefix_arg),
            ],
            None,
            MAX_LIST_XML_BYTES,
        )?;
        if status != 200 {
            return Err(map_s3_error(status, &body));
        }
        let xml = std::str::from_utf8(&body)
            .map_err(|_| Error::operational("remote.protocol", "S3 list response is not UTF-8"))?;
        parse_s3_shared_listing(xml, &prefix_arg)
    }

    fn get_shared(
        &self,
        kind: SharedKind,
        pre: &str,
        key: &str,
    ) -> Result<Option<SharedUnitEnvelope>> {
        if !is_hex64(pre) || !is_hex64(key) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre and key must be 64 lowercase hex",
            ));
        }
        let s3_key = self.shared_object_key(kind, pre, key);
        let (status, _, body) = self.signed_request(
            "GET",
            Some(&s3_key),
            &[],
            None,
            MAX_SHARED_ENVELOPE_BYTES as u64,
        )?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_s3_error(status, &body));
        }
        let env: SharedUnitEnvelope = serde_json::from_slice(&body).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid shared envelope JSON: {e}"),
            )
        })?;
        verify_shared_envelope(&env, kind, pre, key)?;
        Ok(Some(env))
    }

    fn put_shared(&self, envelope: &SharedUnitEnvelope) -> Result<()> {
        verify_shared_envelope(envelope, envelope.kind, &envelope.pre, &envelope.key)?;
        let payload = canonical_json(envelope)?;
        if payload.len() > MAX_SHARED_ENVELOPE_BYTES {
            return Err(Error::operational(
                "remote.body_too_large",
                "shared envelope exceeds 256 KiB cap",
            ));
        }
        let s3_key = self.shared_object_key(envelope.kind, &envelope.pre, &envelope.key);
        let (status, _, body) =
            self.signed_request("PUT", Some(&s3_key), &[], Some(&payload), MAX_S3_ERROR_BODY)?;
        if matches!(status, 200 | 201 | 204) {
            Ok(())
        } else {
            Err(map_s3_error(status, &body))
        }
    }
}

/// Pure-Rust AWS Signature Version 4 signing helper (exposed for deterministic vector tests).
#[allow(clippy::too_many_arguments)]
pub fn sign_v4_request(
    method: &str,
    host: &str,
    port: Option<u16>,
    tls: bool,
    canonical_uri: &str,
    query: &[(&str, &str)],
    payload: &[u8],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    unix_secs: u64,
) -> SignedV4 {
    let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
    let payload_sha256 = hex_encode(&Sha256::digest(payload));
    let host_header = match port {
        Some(p) if !((tls && p == 443) || (!tls && p == 80)) => format!("{host}:{p}"),
        _ => host.to_string(),
    };
    let canonical_query = encode_canonical_query(query);

    let mut header_rows: Vec<(&str, &str)> = vec![
        ("host", &host_header),
        ("x-amz-content-sha256", &payload_sha256),
        ("x-amz-date", &amz_date),
    ];
    if let Some(tok) = session_token {
        header_rows.push(("x-amz-security-token", tok));
    }
    header_rows.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (name, val)) in header_rows.iter().enumerate() {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(val.trim());
        canonical_headers.push('\n');
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(name);
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let hashed_canonical = hex_encode(&Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{hashed_canonical}");

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_ref(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), b"s3");
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    let signature = hex_encode(hmac_sha256(k_signing.as_ref(), string_to_sign.as_bytes()).as_ref());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SignedV4 {
        host_header,
        amz_date,
        payload_sha256,
        authorization,
        security_token: session_token.map(str::to_string),
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, data)
}

/// Convert Unix epoch seconds to `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
pub fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn encode_uri_component(raw: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let keep = matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        ) || (!encode_slash && byte == b'/');
        if keep {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn encode_uri_path(raw: &str) -> String {
    if raw.is_empty() {
        return "/".to_string();
    }
    encode_uri_component(raw, false)
}

fn encode_canonical_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_uri_component(k, true), encode_uri_component(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_endpoint(raw: &str, allow_insecure_http: bool) -> Result<EndpointSpec> {
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
        Error::usage(
            "remote.bad_url",
            "S3 endpoint must include http:// or https://",
        )
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(Error::usage(
            "remote.bad_url",
            "S3 endpoint scheme must be http or https",
        ));
    }
    let rest = rest.trim_end_matches('/');
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.contains('@') || authority.is_empty() {
        return Err(Error::usage(
            "remote.bad_url",
            "invalid S3 endpoint authority",
        ));
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| Error::usage("remote.bad_url", "unclosed IPv6 host in S3 endpoint"))?;
        let host = authority[..=end].to_ascii_lowercase();
        let port = if let Some(p) = authority[end + 1..].strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .map_err(|_| Error::usage("remote.bad_url", "invalid S3 endpoint port"))?,
            )
        } else {
            None
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| Error::usage("remote.bad_url", "invalid S3 endpoint port"))?;
        (h.to_ascii_lowercase(), Some(port))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    if scheme_lower == "http" && !is_loopback(&host) && !allow_insecure_http {
        return Err(Error::operational(
            "remote.tls_required",
            format!("non-loopback http://{host} S3 endpoint requires allow_insecure_http = true"),
        ));
    }
    Ok(EndpointSpec {
        scheme: scheme_lower,
        host,
        port,
        base_path,
        path_style: true,
    })
}

/// Parse S3 `ListObjectsV2` XML `<Contents>` entries, sorting valid 64-hex `.json` stems
/// by `<LastModified>` descending (tie-break key descending), capped at 16.
pub fn parse_s3_shared_listing(xml: &str, dir_prefix: &str) -> Result<Vec<String>> {
    let mut items: Vec<(String, String)> = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("<Contents>") {
        let after_start = &cursor[start + "<Contents>".len()..];
        let Some(end) = after_start.find("</Contents>") else {
            return Err(Error::operational(
                "remote.protocol",
                "truncated <Contents> block in S3 XML listing",
            ));
        };
        let block = &after_start[..end];
        cursor = &after_start[end + "</Contents>".len()..];

        let Some(raw_key) = extract_xml_tag(block, "Key") else {
            continue;
        };
        let key = unescape_xml(&raw_key);
        let rel = key.strip_prefix(dir_prefix).unwrap_or(&key);
        if rel.contains('/') {
            continue;
        }
        let Some(stem) = rel.strip_suffix(".json") else {
            continue;
        };
        if !is_hex64(stem) {
            continue;
        }
        let last_modified = extract_xml_tag(block, "LastModified")
            .map(|s| normalize_iso8601_sort_key(&unescape_xml(&s)))
            .unwrap_or_default();
        items.push((last_modified, stem.to_string()));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    items.truncate(MAX_SHARED_CANDIDATES);
    Ok(items.into_iter().map(|(_, key)| key).collect())
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let rest = &block[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_string())
}

fn unescape_xml(text: &str) -> String {
    text.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn normalize_iso8601_sort_key(ts: &str) -> String {
    // Normalize fractional seconds to 9 digits so e.g. `.5Z` sorts after `.123Z`.
    if let Some((head, tail)) = ts.split_once('.')
        && let Some(frac) = tail.strip_suffix('Z')
    {
        let mut padded = frac.to_string();
        while padded.len() < 9 {
            padded.push('0');
        }
        padded.truncate(9);
        return format!("{head}.{padded}Z");
    }
    if let Some(head) = ts.strip_suffix('Z') {
        return format!("{head}.000000000Z");
    }
    ts.to_string()
}

fn map_s3_error(status: u16, body: &[u8]) -> Error {
    let snippet = std::str::from_utf8(body)
        .ok()
        .and_then(|xml| extract_xml_tag(xml, "Code").zip(extract_xml_tag(xml, "Message")))
        .map(|(c, m)| format!("{c}: {m}"))
        .unwrap_or_else(|| format!("S3 HTTP {status}"));
    match status {
        401 => Error::operational("remote.unauthorized", snippet),
        403 => Error::operational("remote.forbidden", snippet),
        408 | 504 => Error::operational("remote.timeout", snippet),
        413 => Error::operational("remote.body_too_large", snippet),
        503 => Error::operational("remote.unavailable", snippet),
        500 | 502 | 505..=599 => Error::operational("remote.transport", snippet),
        _ => Error::operational("remote.protocol", snippet),
    }
}
