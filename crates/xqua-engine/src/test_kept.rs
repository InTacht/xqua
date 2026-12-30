//! 8-deep local test verdict undo cache (`<engine_dir>/test-kept/<suite>/<key>.json`).
//!
//! Stores verified dev-only test results per suite so reverting an edit hits
//! without re-running tests, while remaining strictly disabled during gates.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use xqua_build::{ReadPatch, ReadPatchVerification};
use xqua_cas::hash::{DOMAIN_BLOB, hash_bytes, hex_encode};
use xqua_home::TestSandboxMode;
use xqua_os::Result;

use crate::{
    statcache::StatCache,
    test_cache::{self, TestResultRecord, TestSuiteKey},
};

/// Maximum number of kept test verdicts retained per suite.
pub(crate) const MAX_TEST_KEPT_PER_SUITE: usize = 8;
/// Maximum combined stdout + stderr size stored in a single kept entry (4 MiB).
const MAX_TEST_KEPT_STDIO_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TestKeptEntry {
    key: String,
    record: TestResultRecord,
    read_patch_json: String,
    stdout_hex: String,
    stderr_hex: String,
    used: u64,
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = (b0 as char).to_digit(16)? as u8;
        let lo = (b1 as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn suite_dir(engine_dir: &Path, suite_id: &str) -> PathBuf {
    let bucket = &hex_encode(&hash_bytes(DOMAIN_BLOB, suite_id.as_bytes()))[..24];
    engine_dir.join("test-kept").join(bucket)
}

fn entry_path(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("{key}.json"))
}

fn max_used(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                return None;
            }
            let bytes = fs::read(&p).ok()?;
            serde_json::from_slice::<TestKeptEntry>(&bytes)
                .ok()
                .map(|entry| entry.used)
        })
        .max()
        .unwrap_or(0)
}

fn atomic_write_entry(path: &Path, entry: &TestKeptEntry) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let nonce = xqua_os::random_16_hex().unwrap_or_else(|_| format!("{}", std::process::id()));
    let tmp = parent.join(format!(".tmp-{}-{nonce}", std::process::id()));
    let bytes = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub(crate) type KeptTestLookup = (TestResultRecord, Vec<u8>, Vec<u8>);

/// Look up a cached dev-only test verdict in `<engine_dir>/test-kept/`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lookup(
    engine_dir: &Path,
    suite_id: &str,
    workspace_root: &Path,
    stat: &Mutex<&mut StatCache>,
    suite_key: &TestSuiteKey,
    is_gate: bool,
    sandbox_mode: TestSandboxMode,
    allow_confined: bool,
    open_network_label: Option<&str>,
) -> Result<Option<KeptTestLookup>> {
    if is_gate {
        return Ok(None);
    }
    let dir = suite_dir(engine_dir, suite_id);
    let path = entry_path(&dir, &suite_key.key);
    let Ok(bytes) = fs::read(&path) else {
        return Ok(None);
    };
    let Ok(mut entry) = serde_json::from_slice::<TestKeptEntry>(&bytes) else {
        let _ = fs::remove_file(&path);
        return Ok(None);
    };
    if entry.key != suite_key.key
        || entry
            .record
            .validate(&suite_key.key, "test.cache_corrupt")
            .is_err()
    {
        let _ = fs::remove_file(&path);
        return Ok(None);
    }
    let expected_scope = match suite_key.accepts_local {
        true => "local",
        false => &suite_key.replay_scope,
    };
    if !test_cache::replay_posture_ok(
        &entry.record,
        false,
        sandbox_mode,
        expected_scope,
        allow_confined,
        open_network_label,
    ) {
        return Ok(None);
    }
    let Ok(patch) = serde_json::from_str::<ReadPatch>(&entry.read_patch_json) else {
        let _ = fs::remove_file(&path);
        return Ok(None);
    };
    if patch.backend != entry.record.read_patch_backend
        || patch.outside_root
        || patch.racy
        || patch.unexpected_writes
        || patch.network_attempts
        || patch.nondet_probes
    {
        return Ok(None);
    }
    match test_cache::verify_patch_with_stat(workspace_root, &patch, stat)? {
        ReadPatchVerification::Fresh => {}
        ReadPatchVerification::Stale { .. } => return Ok(None),
    }
    let Some(stdout) = decode_hex(&entry.stdout_hex) else {
        let _ = fs::remove_file(&path);
        return Ok(None);
    };
    let Some(stderr) = decode_hex(&entry.stderr_hex) else {
        let _ = fs::remove_file(&path);
        return Ok(None);
    };
    let next_used = max_used(&dir).saturating_add(1);
    if entry.used < next_used {
        entry.used = next_used;
        let _ = atomic_write_entry(&path, &entry);
    }
    Ok(Some((entry.record, stdout, stderr)))
}

/// Store a verified dev-only passing test verdict in `<engine_dir>/test-kept/`
/// and prune LRU entries beyond [`MAX_TEST_KEPT_PER_SUITE`].
pub(crate) fn store(
    engine_dir: &Path,
    suite_id: &str,
    record: &TestResultRecord,
    read_patch_bytes: &[u8],
    stdout: &[u8],
    stderr: &[u8],
    is_gate: bool,
) -> Result<()> {
    if is_gate
        || record.exit != 0
        || record.failed != 0
        || stdout.len().saturating_add(stderr.len()) > MAX_TEST_KEPT_STDIO_BYTES
    {
        return Ok(());
    }
    let Ok(read_patch_json) = std::str::from_utf8(read_patch_bytes) else {
        return Ok(());
    };
    if serde_json::from_str::<ReadPatch>(read_patch_json).is_err() {
        return Ok(());
    }
    let dir = suite_dir(engine_dir, suite_id);
    let next_used = max_used(&dir).saturating_add(1);
    let entry = TestKeptEntry {
        key: record.key.clone(),
        record: record.clone(),
        read_patch_json: read_patch_json.to_string(),
        stdout_hex: hex_encode(stdout),
        stderr_hex: hex_encode(stderr),
        used: next_used,
    };
    let path = entry_path(&dir, &record.key);
    if atomic_write_entry(&path, &entry).is_err() {
        return Ok(());
    }
    prune_suite_dir(&dir);
    Ok(())
}

fn prune_suite_dir(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<(u64, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                return None;
            }
            let used = fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice::<TestKeptEntry>(&b).ok())
                .map(|entry| entry.used)
                .unwrap_or(0);
            Some((used, p))
        })
        .collect();
    if items.len() <= MAX_TEST_KEPT_PER_SUITE {
        return;
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, old_path) in items.into_iter().skip(MAX_TEST_KEPT_PER_SUITE) {
        let _ = fs::remove_file(old_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_cache::TEST_RESULT_SCHEMA;

    fn mk_record(key: &str) -> TestResultRecord {
        TestResultRecord {
            schema: TEST_RESULT_SCHEMA.to_string(),
            v: 1,
            kind: "test_result".to_string(),
            key: key.to_string(),
            suite_kind: "bin_test".to_string(),
            unit: "pkg::lib".to_string(),
            target: "x86_64-unknown-linux-gnu".to_string(),
            replay_scope: "portable".to_string(),
            test_args: Vec::new(),
            env_digest: "e".to_string(),
            passed: 1,
            failed: 0,
            ignored: 0,
            exit: 0,
            stdout_blob: String::new(),
            stderr_blob: String::new(),
            duration_ms: 1,
            sandbox: "landlock-v7".to_string(),
            net_enforced: true,
            read_patch_status: "verified".to_string(),
            read_patch_backend: "seccomp-trace-v1".to_string(),
            read_patch_blob: "b".repeat(64),
            read_patch_entries: 0,
            created_at_ms: 0,
            session: String::new(),
            checkout: String::new(),
            host: String::new(),
        }
    }

    fn mk_patch_bytes() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "backend": "seccomp-trace-v1",
            "entries": []
        }))
        .expect("patch json")
    }

    #[test]
    fn test_kept_retains_8_entries_and_evicts_lru_and_hits_on_undo() {
        let dir = xqua_test_support::scratch("test-kept-ring");
        let engine_dir = dir.join("engine");
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).expect("ws");
        let patch = mk_patch_bytes();
        let suite = "pkg::lib";

        for i in 0..10u32 {
            let key = format!("{:064x}", i + 1);
            let rec = mk_record(&key);
            store(&engine_dir, suite, &rec, &patch, b"ok", b"", false).expect("store");
        }
        let sdir = suite_dir(&engine_dir, suite);
        let count = fs::read_dir(&sdir).expect("read_dir").count();
        assert_eq!(count, MAX_TEST_KEPT_PER_SUITE);

        // Oldest 2 (keys 1 and 2) were evicted; key 3..10 remain and hit on undo.
        let mut stat =
            StatCache::load_with_boot(&dir.join("statcache.json"), Vec::new(), true, None);
        let stat_mutex = Mutex::new(&mut stat);
        let evicted_key = TestSuiteKey {
            key: format!("{:064x}", 1),
            env_digest: "e".to_string(),
            replay_scope: "portable".to_string(),
            accepts_local: false,
            test_args: Vec::new(),
            confinement_tag: None,
        };
        assert!(
            lookup(
                &engine_dir,
                suite,
                &ws,
                &stat_mutex,
                &evicted_key,
                false,
                TestSandboxMode::Auto,
                false,
                None,
            )
            .expect("lookup")
            .is_none()
        );

        let kept_key = TestSuiteKey {
            key: format!("{:064x}", 3),
            env_digest: "e".to_string(),
            replay_scope: "portable".to_string(),
            accepts_local: false,
            test_args: Vec::new(),
            confinement_tag: None,
        };
        let hit = lookup(
            &engine_dir,
            suite,
            &ws,
            &stat_mutex,
            &kept_key,
            false,
            TestSandboxMode::Auto,
            false,
            None,
        )
        .expect("lookup")
        .expect("should hit on undo");
        assert_eq!(hit.1, b"ok");

        // Gate mode never reads from test-kept.
        assert!(
            lookup(
                &engine_dir,
                suite,
                &ws,
                &stat_mutex,
                &kept_key,
                true,
                TestSandboxMode::Auto,
                false,
                None,
            )
            .expect("gate lookup")
            .is_none()
        );
    }
}
