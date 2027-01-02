//! GitHub Actions Cache API v2 (`gha://` / `gha://<prefix>`) remote CAS transport.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use serde::{Deserialize, Serialize};
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_manifest,
};
use xqua_os::{Error, Result};

use crate::{
    ClientConfig, ObjectKind, ObjectRef, RedactedSecret, RemoteCapabilities, RemoteCas, RemoteUrl,
    SharedKind,
    frame::{
        MAX_RECORD_BYTES, MAX_SHARED_CANDIDATES, MAX_SHARED_ENVELOPE_BYTES, MAX_TREE_BYTES,
        RECORD_FRAME_HEADER_LEN, SharedUnitEnvelope, decode_record_frame, encode_record_frame,
        validate_record_key, verify_shared_envelope,
    },
    http::{HttpResponse, backoff_delay, execute_ureq_watchdog, retryable_error, retryable_status},
    url::is_loopback,
};

/// Fixed GitHub Actions Cache API v2 version tag for xqua content-addressed entries.
pub const GHA_CACHE_VERSION: &str = "xqua-v1";

const TWIRP_CACHE_SERVICE: &str = "/twirp/github.actions.results.api.v1.CacheService";
const MAX_JSON_META_BYTES: u64 = 65_536;
const MAX_UPLOAD_RESP_BYTES: u64 = 16_384;

/// Build a deterministic content-addressed GitHub Actions cache key.
pub fn gha_cache_key(prefix: &str, kind: &str, key: &str) -> String {
    format!("xqua-gha-v1-{prefix}-{kind}-{key}")
}

#[derive(Serialize)]
struct KeyVersionReq<'a> {
    key: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct FinalizeReq<'a> {
    key: &'a str,
    version: &'a str,
    size_bytes: u64,
}

#[derive(Deserialize)]
struct DownloadUrlResp {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    signed_download_url: Option<String>,
}

#[derive(Deserialize)]
struct CreateEntryResp {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    signed_upload_url: Option<String>,
}

#[derive(Deserialize)]
struct FinalizeResp {
    #[serde(default = "default_true")]
    ok: bool,
}

#[derive(Deserialize)]
struct TwirpErrorResp {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    msg: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SharedIndex {
    keys: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn object_kind_label(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Blob => "blob",
        ObjectKind::Tree => "tree",
        ObjectKind::Record => "record",
    }
}

/// GitHub Actions Cache API v2 transport (`gha://` or `gha://<prefix>`).
pub struct GhaTransport {
    prefix: String,
    sanitized: String,
    base_url: Option<String>,
    token: Option<RedactedSecret>,
    config: ClientConfig,
    agent: Arc<ureq::Agent>,
}

impl GhaTransport {
    /// Construct a lazy `gha://` transport reading `ACTIONS_RESULTS_URL` (falling back
    /// to `ACTIONS_CACHE_URL`) and `ACTIONS_RUNTIME_TOKEN` from the process environment.
    pub fn new(prefix: String, config: ClientConfig) -> Result<Self> {
        let base_url =
            env_nonempty("ACTIONS_RESULTS_URL").or_else(|| env_nonempty("ACTIONS_CACHE_URL"));
        let token = env_nonempty("ACTIONS_RUNTIME_TOKEN").and_then(RedactedSecret::new);
        Self::with_endpoint(prefix, base_url, token, config)
    }

    /// Construct a lazy `gha://` transport with explicit runtime URL and bearer token.
    pub fn with_endpoint(
        prefix: String,
        base_url: Option<String>,
        token: Option<RedactedSecret>,
        config: ClientConfig,
    ) -> Result<Self> {
        let normalized_prefix = {
            let trimmed = prefix.trim_matches('/');
            if trimmed.is_empty() {
                "default".to_string()
            } else {
                trimmed.to_string()
            }
        };
        let sanitized = RemoteUrl::Gha {
            prefix: normalized_prefix.clone(),
        }
        .sanitized();
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(config.connect_timeout)
            .timeout_read(config.read_timeout)
            .timeout_write(config.read_timeout)
            .build();
        Ok(Self {
            prefix: normalized_prefix,
            sanitized,
            base_url: base_url
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
            token,
            config,
            agent: Arc::new(agent),
        })
    }

    fn require_runtime(&self) -> Result<(&str, &str)> {
        let base = self.base_url.as_deref().ok_or_else(|| {
            Error::operational(
                "remote.auth_missing",
                "ACTIONS_RESULTS_URL or ACTIONS_CACHE_URL is required for gha:// remotes",
            )
        })?;
        validate_http_url(
            base,
            self.config.allow_insecure_http,
            false,
            "GHA cache URL",
        )?;
        let token = self
            .token
            .as_ref()
            .map(|s| s.expose())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "remote.auth_missing",
                    "ACTIONS_RUNTIME_TOKEN is required for gha:// remotes",
                )
            })?;
        Ok((base.trim_end_matches('/'), token))
    }

    fn request_with_retries(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        cap: u64,
    ) -> Result<HttpResponse> {
        let max_attempts = self.config.retries.max(1);
        let mut attempt_num = 0u32;
        loop {
            attempt_num += 1;
            let result = execute_ureq_watchdog(
                &self.agent,
                method,
                url,
                headers,
                body,
                cap,
                self.config.request_timeout,
            );
            match result {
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

    fn twirp_post(&self, method_name: &str, body: &[u8]) -> Result<HttpResponse> {
        let (base, token) = self.require_runtime()?;
        let url = format!("{base}{TWIRP_CACHE_SERVICE}/{method_name}");
        let headers = vec![
            ("Connection".to_string(), "close".to_string()),
            ("Authorization".to_string(), format!("Bearer {token}")),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        self.request_with_retries("POST", &url, &headers, Some(body), MAX_JSON_META_BYTES)
    }

    fn get_download_url(&self, cache_key: &str) -> Result<Option<String>> {
        let req = serde_json::to_vec(&KeyVersionReq {
            key: cache_key,
            version: GHA_CACHE_VERSION,
        })
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
        let (status, _, body) = self.twirp_post("GetCacheEntryDownloadURL", &req)?;
        if matches!(status, 204 | 404) {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_gha_error(status, &body));
        }
        let parsed: DownloadUrlResp = serde_json::from_slice(&body).map_err(|e| {
            Error::operational(
                "remote.protocol",
                format!("invalid GetCacheEntryDownloadURL JSON: {e}"),
            )
        })?;
        if !parsed.ok {
            return Ok(None);
        }
        let Some(signed_url) = parsed
            .signed_download_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        validate_http_url(
            &signed_url,
            self.config.allow_insecure_http,
            true,
            "signed download URL",
        )?;
        Ok(Some(signed_url))
    }

    fn get_raw(&self, cache_key: &str, cap: u64) -> Result<Option<Vec<u8>>> {
        let Some(signed_url) = self.get_download_url(cache_key)? else {
            return Ok(None);
        };
        // Never send ACTIONS_RUNTIME_TOKEN to the signed blob storage URL.
        let headers = vec![("Connection".to_string(), "close".to_string())];
        let (status, _, body) =
            self.request_with_retries("GET", &signed_url, &headers, None, cap)?;
        if matches!(status, 204 | 404) {
            return Ok(None);
        }
        if status != 200 {
            return Err(map_gha_error(status, &body));
        }
        Ok(Some(body))
    }

    fn put_raw(&self, cache_key: &str, bytes: &[u8]) -> Result<()> {
        let create_req = serde_json::to_vec(&KeyVersionReq {
            key: cache_key,
            version: GHA_CACHE_VERSION,
        })
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
        let (status, _, body) = self.twirp_post("CreateCacheEntry", &create_req)?;
        if status == 409 {
            return Ok(());
        }
        if status != 200 {
            if is_twirp_already_exists(&body) {
                return Ok(());
            }
            return Err(map_gha_error(status, &body));
        }
        let created: CreateEntryResp = serde_json::from_slice(&body).map_err(|e| {
            Error::operational(
                "remote.protocol",
                format!("invalid CreateCacheEntry JSON: {e}"),
            )
        })?;
        if !created.ok {
            return Ok(());
        }
        let signed_upload_url = created
            .signed_upload_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::operational(
                    "remote.protocol",
                    "CreateCacheEntry returned ok=true without signed_upload_url",
                )
            })?;
        validate_http_url(
            &signed_upload_url,
            self.config.allow_insecure_http,
            true,
            "signed upload URL",
        )?;

        // Never send ACTIONS_RUNTIME_TOKEN to the signed blob storage URL.
        let put_headers = vec![
            ("Connection".to_string(), "close".to_string()),
            ("x-ms-blob-type".to_string(), "BlockBlob".to_string()),
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
        ];
        let (put_status, _, put_body) = self.request_with_retries(
            "PUT",
            &signed_upload_url,
            &put_headers,
            Some(bytes),
            MAX_UPLOAD_RESP_BYTES,
        )?;
        if put_status == 409 {
            return Ok(());
        }
        if !matches!(put_status, 200 | 201 | 204) {
            return Err(map_gha_error(put_status, &put_body));
        }

        let finalize_req = serde_json::to_vec(&FinalizeReq {
            key: cache_key,
            version: GHA_CACHE_VERSION,
            size_bytes: bytes.len() as u64,
        })
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
        let (fin_status, _, fin_body) =
            self.twirp_post("FinalizeCacheEntryUpload", &finalize_req)?;
        if fin_status == 409 {
            return Ok(());
        }
        if fin_status != 200 {
            if is_twirp_already_exists(&fin_body) {
                return Ok(());
            }
            return Err(map_gha_error(fin_status, &fin_body));
        }
        if !fin_body.is_empty() {
            let parsed: FinalizeResp = serde_json::from_slice(&fin_body).map_err(|e| {
                Error::operational(
                    "remote.protocol",
                    format!("invalid FinalizeCacheEntryUpload JSON: {e}"),
                )
            })?;
            if !parsed.ok {
                return Err(Error::operational(
                    "remote.transport",
                    "FinalizeCacheEntryUpload returned ok=false",
                ));
            }
        }
        Ok(())
    }

    fn shared_entry_key(&self, kind: SharedKind, pre: &str, key: &str) -> String {
        gha_cache_key(
            &self.prefix,
            &format!("shared-{}", kind.as_str()),
            &format!("{pre}-{key}"),
        )
    }

    fn shared_index_key(&self, kind: SharedKind, pre: &str) -> String {
        gha_cache_key(
            &self.prefix,
            &format!("shared-index-{}", kind.as_str()),
            pre,
        )
    }
}

impl RemoteCas for GhaTransport {
    fn transport_name(&self) -> &'static str {
        "gha"
    }

    fn sanitized_url(&self) -> String {
        self.sanitized.clone()
    }

    fn health(&self) -> Result<RemoteCapabilities> {
        let probe_key = gha_cache_key(&self.prefix, "health", "probe");
        let req = serde_json::to_vec(&KeyVersionReq {
            key: &probe_key,
            version: GHA_CACHE_VERSION,
        })
        .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
        let (status, _, body) = self.twirp_post("GetCacheEntryDownloadURL", &req)?;
        if !matches!(status, 200 | 204 | 404) {
            return Err(map_gha_error(status, &body));
        }
        Ok(RemoteCapabilities {
            protocol: "xqua-remote-v1".to_string(),
            transport: "gha".to_string(),
            capabilities: vec!["cas-v1".to_string(), "shared-v1".to_string()],
            server_version: None,
            writable: Some(true),
        })
    }

    fn find_missing(&self, refs: &[ObjectRef]) -> Result<Vec<ObjectRef>> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let _ = self.require_runtime()?;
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
                        let cache_key =
                            gha_cache_key(&self.prefix, object_kind_label(obj.kind), &obj.key);
                        match self.get_download_url(&cache_key) {
                            Ok(Some(_)) => {}
                            Ok(None) => {
                                missing.lock().unwrap_or_else(|p| p.into_inner())[idx] = true;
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
        let cache_key = gha_cache_key(&self.prefix, "blob", key.as_str());
        let Some(body) = self.get_raw(&cache_key, self.config.max_blob_bytes)? else {
            return Ok(None);
        };
        if hex_encode(&hash_bytes(DOMAIN_BLOB, &body)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("gha blob {} failed BLAKE3 verification", key.as_str()),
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
        let cache_key = gha_cache_key(&self.prefix, "blob", key.as_str());
        self.put_raw(&cache_key, bytes)
    }

    fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
        let cache_key = gha_cache_key(&self.prefix, "tree", key.as_str());
        let Some(body) = self.get_raw(&cache_key, MAX_TREE_BYTES as u64)? else {
            return Ok(None);
        };
        if hex_encode(&hash_bytes(DOMAIN_TREE, &body)) != key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("gha tree {} failed BLAKE3 verification", key.as_str()),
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
        let cache_key = gha_cache_key(&self.prefix, "tree", key.as_str());
        self.put_raw(&cache_key, bytes)
    }

    fn get_record(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let _ = validate_record_key(key)?;
        let cache_key = gha_cache_key(&self.prefix, "record", key);
        let cap = (RECORD_FRAME_HEADER_LEN + MAX_RECORD_BYTES) as u64;
        let Some(frame) = self.get_raw(&cache_key, cap)? else {
            return Ok(None);
        };
        let payload = decode_record_frame(key, &frame)?;
        Ok(Some(payload))
    }

    fn put_record(&self, key: &str, payload: &[u8]) -> Result<()> {
        let frame = encode_record_frame(key, payload)?;
        let cache_key = gha_cache_key(&self.prefix, "record", key);
        self.put_raw(&cache_key, &frame)
    }

    fn list_shared(&self, kind: SharedKind, pre: &str) -> Result<Vec<String>> {
        if !is_hex64(pre) {
            return Err(Error::usage(
                "remote.corrupt",
                "shared pre must be 64 lowercase hex",
            ));
        }
        let idx_key = self.shared_index_key(kind, pre);
        let Some(body) = self.get_raw(&idx_key, MAX_JSON_META_BYTES)? else {
            return Ok(Vec::new());
        };
        let parsed: SharedIndex = serde_json::from_slice(&body).map_err(|e| {
            Error::operational("remote.protocol", format!("invalid shared index JSON: {e}"))
        })?;
        let mut keys: Vec<String> = parsed.keys.into_iter().filter(|k| is_hex64(k)).collect();
        keys.truncate(MAX_SHARED_CANDIDATES);
        Ok(keys)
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
        let cache_key = self.shared_entry_key(kind, pre, key);
        let Some(body) = self.get_raw(&cache_key, MAX_SHARED_ENVELOPE_BYTES as u64)? else {
            return Ok(None);
        };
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
        let cache_key = self.shared_entry_key(envelope.kind, &envelope.pre, &envelope.key);
        self.put_raw(&cache_key, &payload)?;

        let idx_key = self.shared_index_key(envelope.kind, &envelope.pre);
        let mut keys = vec![envelope.key.clone()];
        if let Ok(existing) = self.list_shared(envelope.kind, &envelope.pre) {
            for k in existing {
                if k != envelope.key {
                    keys.push(k);
                }
            }
        }
        keys.truncate(MAX_SHARED_CANDIDATES);
        let idx_bytes = serde_json::to_vec(&SharedIndex { keys })
            .map_err(|e| Error::operational("remote.protocol", e.to_string()))?;
        self.put_raw(&idx_key, &idx_bytes)
    }
}

fn validate_http_url(
    raw: &str,
    allow_insecure_http: bool,
    allow_query: bool,
    label: &str,
) -> Result<()> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::operational(
            "remote.bad_url",
            format!("{label} contains control characters"),
        ));
    }
    if raw.contains('#') || (!allow_query && raw.contains('?')) {
        return Err(Error::operational(
            "remote.bad_url",
            format!("{label} contains forbidden query or fragment"),
        ));
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
        Error::operational("remote.bad_url", format!("{label} must include scheme://"))
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(Error::operational(
            "remote.bad_url",
            format!("{label} must use http:// or https://"),
        ));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::operational(
            "remote.bad_url",
            format!("{label} has invalid authority"),
        ));
    }
    let host = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| {
            Error::operational("remote.bad_url", format!("{label} has unclosed IPv6 host"))
        })?;
        &authority[..=end]
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if host.is_empty() {
        return Err(Error::operational(
            "remote.bad_url",
            format!("{label} is missing host"),
        ));
    }
    if scheme_lower == "http" && !is_loopback(host) && !allow_insecure_http {
        return Err(Error::operational(
            "remote.tls_required",
            format!("non-loopback http {label} requires allow_insecure_http = true"),
        ));
    }
    Ok(())
}

fn is_twirp_already_exists(body: &[u8]) -> bool {
    serde_json::from_slice::<TwirpErrorResp>(body)
        .ok()
        .and_then(|e| e.code)
        .is_some_and(|c| c.eq_ignore_ascii_case("already_exists"))
}

fn map_gha_error(status: u16, body: &[u8]) -> Error {
    let parsed = serde_json::from_slice::<TwirpErrorResp>(body).ok();
    let msg = parsed
        .as_ref()
        .and_then(|e| e.msg.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("GHA cache HTTP {status}"));
    match status {
        401 => Error::operational("remote.unauthorized", msg),
        403 => Error::operational("remote.forbidden", msg),
        404 => Error::operational("remote.not_found", msg),
        408 | 504 => Error::operational("remote.timeout", msg),
        413 => Error::operational("remote.body_too_large", msg),
        429 | 503 => Error::operational("remote.unavailable", msg),
        500..=599 => Error::operational("remote.transport", msg),
        _ => Error::operational("remote.protocol", msg),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    use serde_json::{Value, json};
    use xqua_cas::hash::DOMAIN_RECORD;

    use super::*;
    use crate::{build_shared_envelope, parse_url};

    #[derive(Clone, Copy)]
    enum MissMode {
        Status404,
        Status204,
        OkFalse,
    }

    struct MockState {
        expected_token: String,
        miss_mode: MissMode,
        corrupt_downloads: bool,
        entries: BTreeMap<(String, String), Vec<u8>>,
        staged: BTreeMap<usize, (String, String, Vec<u8>)>,
        next_upload_id: usize,
        create_conflicts: usize,
        saw_blob_type_header: bool,
        saw_auth_on_signed_url: bool,
    }

    struct MockGhaServer {
        addr: SocketAddr,
        state: Arc<Mutex<MockState>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockGhaServer {
        fn start(expected_token: &str, miss_mode: MissMode) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            let state = Arc::new(Mutex::new(MockState {
                expected_token: expected_token.to_string(),
                miss_mode,
                corrupt_downloads: false,
                entries: BTreeMap::new(),
                staged: BTreeMap::new(),
                next_upload_id: 1,
                create_conflicts: 0,
                saw_blob_type_header: false,
                saw_auth_on_signed_url: false,
            }));
            let stop = Arc::new(AtomicBool::new(false));
            let state_bg = Arc::clone(&state);
            let stop_bg = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop_bg.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        handle_conn(stream, addr, &state_bg);
                    }
                }
            });
            Self {
                addr,
                state,
                stop,
                handle: Some(handle),
            }
        }

        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }
    }

    impl Drop for MockGhaServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    type ParsedHttpReq = (String, String, Vec<(String, String)>, Vec<u8>);

    fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpReq> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k_trim = k.trim().to_string();
                let v_trim = v.trim().to_string();
                if k_trim.eq_ignore_ascii_case("content-length") {
                    content_len = v_trim.parse::<usize>().unwrap_or(0);
                }
                headers.push((k_trim, v_trim));
            }
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some((method, target, headers, body))
    }

    fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        if status != 204 && !body.is_empty() {
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
    }

    fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn handle_conn(mut stream: TcpStream, addr: SocketAddr, state: &Arc<Mutex<MockState>>) {
        let Some((method, target, headers, body)) = read_http_request(&mut stream) else {
            return;
        };
        let path = target.split('?').next().unwrap_or(&target);
        let mut st = state.lock().expect("lock");

        if path.starts_with("/blob/") {
            if header_val(&headers, "authorization").is_some() {
                st.saw_auth_on_signed_url = true;
            }
            let key_param = target
                .split_once("key=")
                .map(|(_, rest)| rest.split('&').next().unwrap_or(""))
                .unwrap_or("");
            if let Some(mut data) = st
                .entries
                .get(&(key_param.to_string(), GHA_CACHE_VERSION.to_string()))
                .cloned()
            {
                if st.corrupt_downloads && !data.is_empty() {
                    data[0] ^= 0xff;
                }
                write_http_response(&mut stream, 200, "application/octet-stream", &data);
            } else {
                write_http_response(&mut stream, 404, "text/plain", b"not found");
            }
            return;
        }

        if let Some(id_str) = path.strip_prefix("/upload/") {
            if header_val(&headers, "authorization").is_some() {
                st.saw_auth_on_signed_url = true;
            }
            if header_val(&headers, "x-ms-blob-type") == Some("BlockBlob") {
                st.saw_blob_type_header = true;
            } else {
                write_http_response(&mut stream, 400, "text/plain", b"missing x-ms-blob-type");
                return;
            }
            let Ok(id) = id_str.parse::<usize>() else {
                write_http_response(&mut stream, 400, "text/plain", b"bad upload id");
                return;
            };
            if let Some(slot) = st.staged.get_mut(&id) {
                slot.2 = body;
                write_http_response(&mut stream, 201, "text/plain", b"");
            } else {
                write_http_response(&mut stream, 404, "text/plain", b"unknown upload");
            }
            return;
        }

        let expected_auth = format!("Bearer {}", st.expected_token);
        if header_val(&headers, "authorization") != Some(expected_auth.as_str()) {
            write_http_response(
                &mut stream,
                401,
                "application/json",
                br#"{"code":"unauthenticated","msg":"invalid token"}"#,
            );
            return;
        }

        if method != "POST" {
            write_http_response(
                &mut stream,
                400,
                "application/json",
                br#"{"msg":"bad method"}"#,
            );
            return;
        }

        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let key = parsed["key"].as_str().unwrap_or("").to_string();
        let version = parsed["version"].as_str().unwrap_or("").to_string();

        match path {
            "/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL" => {
                if st.entries.contains_key(&(key.clone(), version)) {
                    let resp = json!({
                        "ok": true,
                        "signed_download_url": format!("http://{addr}/blob/data?key={key}&sig=mock-sas"),
                        "matched_key": key,
                    });
                    let bytes = serde_json::to_vec(&resp).unwrap();
                    write_http_response(&mut stream, 200, "application/json", &bytes);
                } else {
                    match st.miss_mode {
                        MissMode::Status404 => {
                            write_http_response(
                                &mut stream,
                                404,
                                "application/json",
                                br#"{"code":"not_found","msg":"cache miss"}"#,
                            );
                        }
                        MissMode::Status204 => {
                            write_http_response(&mut stream, 204, "application/json", b"");
                        }
                        MissMode::OkFalse => {
                            write_http_response(
                                &mut stream,
                                200,
                                "application/json",
                                br#"{"ok":false}"#,
                            );
                        }
                    }
                }
            }
            "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry" => {
                if st.entries.contains_key(&(key.clone(), version.clone())) {
                    st.create_conflicts += 1;
                    write_http_response(
                        &mut stream,
                        409,
                        "application/json",
                        br#"{"code":"already_exists","msg":"cache entry already exists"}"#,
                    );
                } else {
                    let id = st.next_upload_id;
                    st.next_upload_id += 1;
                    st.staged.insert(id, (key, version, Vec::new()));
                    let resp = json!({
                        "ok": true,
                        "signed_upload_url": format!("http://{addr}/upload/{id}?sig=mock-sas"),
                    });
                    let bytes = serde_json::to_vec(&resp).unwrap();
                    write_http_response(&mut stream, 200, "application/json", &bytes);
                }
            }
            "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload" => {
                let size_bytes = parsed["size_bytes"].as_u64().unwrap_or(0);
                let found_id = st
                    .staged
                    .iter()
                    .find(|(_, (k, v, _))| k == &key && v == &version)
                    .map(|(id, _)| *id);
                if let Some(id) = found_id {
                    let (_, _, data) = st.staged.remove(&id).unwrap();
                    if data.len() as u64 != size_bytes {
                        write_http_response(
                            &mut stream,
                            400,
                            "application/json",
                            br#"{"code":"invalid_argument","msg":"size mismatch"}"#,
                        );
                        return;
                    }
                    st.entries.insert((key, version), data);
                    write_http_response(&mut stream, 200, "application/json", br#"{"ok":true}"#);
                } else if st.entries.contains_key(&(key, version)) {
                    write_http_response(
                        &mut stream,
                        409,
                        "application/json",
                        br#"{"code":"already_exists","msg":"already finalized"}"#,
                    );
                } else {
                    write_http_response(
                        &mut stream,
                        404,
                        "application/json",
                        br#"{"code":"not_found","msg":"no staged upload"}"#,
                    );
                }
            }
            _ => {
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    br#"{"msg":"unknown"}"#,
                );
            }
        }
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

    fn make_record(seed: &[u8], kind: &str) -> (String, Vec<u8>) {
        let key = hex_encode(&hash_bytes(DOMAIN_RECORD, seed));
        let payload = canonical_json(&json!({
            "key": key,
            "kind": kind,
            "exit": 0,
        }))
        .unwrap();
        (key, payload)
    }

    #[test]
    fn gha_url_parse_and_sanitize() {
        let def = parse_url("gha://", false).unwrap();
        assert_eq!(
            def,
            RemoteUrl::Gha {
                prefix: "default".to_string()
            }
        );
        assert_eq!(def.sanitized(), "gha://default");

        let custom = parse_url("gha://ci-main", false).unwrap();
        assert_eq!(
            custom,
            RemoteUrl::Gha {
                prefix: "ci-main".to_string()
            }
        );
        assert_eq!(custom.sanitized(), "gha://ci-main");

        let err_cred = parse_url("gha://user:pass@ci", false).unwrap_err();
        assert_eq!(err_cred.code, "workspace.remote_token_forbidden");

        let err_comma = parse_url("gha://bad,prefix", false).unwrap_err();
        assert_eq!(err_comma.code, "remote.bad_url");

        let err_dotdot = parse_url("gha://../escape", false).unwrap_err();
        assert_eq!(err_dotdot.code, "remote.bad_url");
    }

    #[test]
    fn gha_roundtrip_all_object_kinds() {
        let srv = MockGhaServer::start("secret-gha-token", MissMode::Status404);
        let client = GhaTransport::with_endpoint(
            "ci".to_string(),
            Some(srv.base_url()),
            RedactedSecret::new("secret-gha-token"),
            ClientConfig::default(),
        )
        .unwrap();
        assert_eq!(client.transport_name(), "gha");
        assert_eq!(client.sanitized_url(), "gha://ci");

        let caps = client.health().unwrap();
        assert_eq!(caps.transport, "gha");
        assert_eq!(caps.protocol, "xqua-remote-v1");

        let (b_key, b_bytes) = make_blob(b"hello gha cache v2 blob");
        let (t_key, t_bytes) = make_tree(&[("out/lib.rlib", &b_key)]);
        let (act_key, act_bytes) = make_record(b"action-1", "action_result");
        let (test_key, test_bytes) = make_record(b"test-1", "test_result");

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
                key: act_key.clone(),
            },
        ];
        assert_eq!(client.find_missing(&refs).unwrap().len(), 3);

        client.put_blob(&b_key, &b_bytes).unwrap();
        client.put_tree(&t_key, &t_bytes).unwrap();
        client.put_record(&act_key, &act_bytes).unwrap();
        client.put_record(&test_key, &test_bytes).unwrap();

        assert!(client.find_missing(&refs).unwrap().is_empty());
        assert_eq!(
            client.get_blob(&b_key).unwrap().as_deref(),
            Some(b_bytes.as_slice())
        );
        assert_eq!(
            client.get_tree(&t_key).unwrap().as_deref(),
            Some(t_bytes.as_slice())
        );
        assert_eq!(
            client.get_record(&act_key).unwrap().as_deref(),
            Some(act_bytes.as_slice())
        );
        assert_eq!(
            client.get_record(&test_key).unwrap().as_deref(),
            Some(test_bytes.as_slice())
        );

        for kind in [SharedKind::Compile, SharedKind::Run] {
            let pre = hex_encode(&hash_bytes(
                DOMAIN_BLOB,
                format!("pre-{}", kind.as_str()).as_bytes(),
            ));
            let unit_key = hex_encode(&hash_bytes(
                DOMAIN_BLOB,
                format!("key-{}", kind.as_str()).as_bytes(),
            ));
            let env = build_shared_envelope(
                kind,
                pre.clone(),
                unit_key.clone(),
                json!({"pre": pre, "key": unit_key}),
                String::new(),
                vec![b_key.as_str().to_string()],
            )
            .unwrap();
            client.put_shared(&env).unwrap();
            assert_eq!(
                client.list_shared(kind, &pre).unwrap(),
                vec![unit_key.clone()]
            );
            assert_eq!(client.get_shared(kind, &pre, &unit_key).unwrap(), Some(env));
        }

        let st = srv.state.lock().unwrap();
        assert!(
            st.saw_blob_type_header,
            "must send x-ms-blob-type: BlockBlob"
        );
        assert!(
            !st.saw_auth_on_signed_url,
            "must never leak Authorization header to signed blob URLs"
        );
        assert!(st.entries.contains_key(&(
            gha_cache_key("ci", "blob", b_key.as_str()),
            GHA_CACHE_VERSION.to_string()
        )));
        assert!(st.entries.contains_key(&(
            gha_cache_key("ci", "tree", t_key.as_str()),
            GHA_CACHE_VERSION.to_string()
        )));
        assert!(st.entries.contains_key(&(
            gha_cache_key("ci", "record", &test_key),
            GHA_CACHE_VERSION.to_string()
        )));
    }

    #[test]
    fn gha_soft_miss_404_204_and_ok_false() {
        let (b_key, _) = make_blob(b"absent-blob");
        let (t_key, _) = make_tree(&[("missing", &b_key)]);
        let (r_key, _) = make_record(b"absent-record", "test_result");

        for mode in [MissMode::Status404, MissMode::Status204, MissMode::OkFalse] {
            let srv = MockGhaServer::start("tok", mode);
            let client = GhaTransport::with_endpoint(
                "default".to_string(),
                Some(srv.base_url()),
                RedactedSecret::new("tok"),
                ClientConfig::default(),
            )
            .unwrap();
            assert_eq!(client.get_blob(&b_key).unwrap(), None);
            assert_eq!(client.get_tree(&t_key).unwrap(), None);
            assert_eq!(client.get_record(&r_key).unwrap(), None);
            assert_eq!(
                client.list_shared(SharedKind::Compile, &r_key).unwrap(),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn gha_upload_409_already_exists_is_idempotent() {
        let srv = MockGhaServer::start("tok", MissMode::Status404);
        let client = GhaTransport::with_endpoint(
            "default".to_string(),
            Some(srv.base_url()),
            RedactedSecret::new("tok"),
            ClientConfig::default(),
        )
        .unwrap();
        let (b_key, b_bytes) = make_blob(b"duplicate-upload-blob");
        client.put_blob(&b_key, &b_bytes).unwrap();
        client.put_blob(&b_key, &b_bytes).unwrap();
        assert_eq!(srv.state.lock().unwrap().create_conflicts, 1);
    }

    #[test]
    fn gha_missing_url_and_token_errors() {
        let no_url = GhaTransport::with_endpoint(
            "default".to_string(),
            None,
            RedactedSecret::new("tok"),
            ClientConfig::default(),
        )
        .unwrap();
        let err = no_url.health().unwrap_err();
        assert_eq!(err.code, "remote.auth_missing");

        let no_tok = GhaTransport::with_endpoint(
            "default".to_string(),
            Some("http://127.0.0.1:9999".to_string()),
            None,
            ClientConfig::default(),
        )
        .unwrap();
        let err = no_tok.health().unwrap_err();
        assert_eq!(err.code, "remote.auth_missing");
    }

    #[test]
    fn gha_tamper_rejected() {
        let srv = MockGhaServer::start("tok", MissMode::Status404);
        let client = GhaTransport::with_endpoint(
            "default".to_string(),
            Some(srv.base_url()),
            RedactedSecret::new("tok"),
            ClientConfig::default(),
        )
        .unwrap();
        let (b_key, b_bytes) = make_blob(b"integrity-checked-payload");
        client.put_blob(&b_key, &b_bytes).unwrap();
        srv.state.lock().unwrap().corrupt_downloads = true;
        let err = client.get_blob(&b_key).unwrap_err();
        assert_eq!(err.code, "remote.hash_mismatch");
    }
}
