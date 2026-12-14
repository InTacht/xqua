//! Flake detection ledger and quarantine state machine (`<home>/state/test-quarantine/<ws_key>.json`),
//! synchronized under rank-37 lock (`state/test-quarantine/<ws_key>.lock`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hex_encode};
use xqua_home::{FlakeDetectMode, Home};
use xqua_os::{Error, FileMode, Host, LockMode, Result, atomic_write, lock_with};

use crate::keys;

pub const QUARANTINE_SCHEMA: &str = "xqua.test_quarantine.v1";
pub const QUARANTINE_KEY_DOMAIN: &str = "xqua/test-quarantine/v1";
pub const MAX_QUARANTINE_ENTRIES_PER_WORKSPACE: usize = 512;
pub const MAX_FLAKE_HISTORY_PER_SUITE: usize = 16;
pub const MAX_FAILING_NAMES: usize = 16;

/// Quarantine state for a single suite in the dynamic flake ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SuiteQuarantineState {
    #[default]
    Clean,
    Suspected {
        flake_count: u32,
        last_seen_ms: u64,
    },
    Quarantined {
        flake_count: u32,
        quarantined_at_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
        reason: String,
    },
}

/// One bounded historical observation for a suite in the flake ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlakeHistoryEvent {
    pub ts_ms: u64,
    pub outcome: String,
    pub test_key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failing_tests: Vec<String>,
}

/// Per-suite entry persisted in [`FlakeLedger`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteFlakeEntry {
    pub suite_id: String,
    pub state: SuiteQuarantineState,
    pub last_seen_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<FlakeHistoryEvent>,
}

/// Persisted workspace flake ledger (`<home>/state/test-quarantine/<ws_key>.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlakeLedger {
    pub schema: String,
    pub v: u32,
    pub workspace_key: String,
    pub entries: BTreeMap<String, SuiteFlakeEntry>,
}

/// Read-only view of one quarantined/suspected suite for `--quarantine-list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntryView {
    pub suite_id: String,
    pub state: String,
    pub pinned: bool,
    pub flake_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    pub last_seen_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<FlakeHistoryEvent>,
}

/// Output of `xqua test --quarantine-list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListReport {
    pub workspace_key: String,
    pub entries: Vec<QuarantineEntryView>,
}

/// Output of `xqua test --quarantine-clear <SUITE_ID|all>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineClearReport {
    pub workspace_key: String,
    pub target: String,
    pub cleared: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_unchanged: Vec<String>,
}

/// Canonical workspace key isolating `<home>/state/test-quarantine/<ws_key>.json`.
pub fn workspace_key(host: &Host<'_>, workspace_root: &Path) -> String {
    let canon = xqua_os::simplify_windows_verbatim(
        host.fs
            .canonicalize(workspace_root)
            .unwrap_or_else(|_| workspace_root.to_path_buf()),
    );
    hex_encode(&hash(
        QUARANTINE_KEY_DOMAIN,
        &[canon.to_string_lossy().as_bytes()],
    ))
}

pub fn ledger_path(home: &Home, ws_key: &str) -> PathBuf {
    home.path("state/test-quarantine")
        .join(format!("{ws_key}.json"))
}

pub fn ledger_lock_path(home: &Home, ws_key: &str) -> PathBuf {
    home.path("state/test-quarantine")
        .join(format!("{ws_key}.lock"))
}

impl FlakeLedger {
    /// Create an empty ledger bound to `ws_key`.
    pub fn empty(ws_key: String) -> Self {
        Self {
            schema: QUARANTINE_SCHEMA.to_string(),
            v: 1,
            workspace_key: ws_key,
            entries: BTreeMap::new(),
        }
    }

    /// Parse and validate a serialized [`FlakeLedger`].
    pub fn parse_and_validate(bytes: &[u8], expected_ws_key: &str) -> Result<Self> {
        let ledger: FlakeLedger = serde_json::from_slice(bytes).map_err(|e| {
            Error::invariant(
                "test.quarantine_corrupt",
                format!("corrupt test quarantine ledger: {e}"),
            )
        })?;
        if ledger.schema != QUARANTINE_SCHEMA
            || ledger.v != 1
            || ledger.workspace_key != expected_ws_key
        {
            return Err(Error::invariant(
                "test.quarantine_corrupt",
                "test quarantine ledger schema or workspace key mismatch",
            ));
        }
        Ok(ledger)
    }

    /// Expire any auto-quarantined entries whose `expires_at_ms <= now_ms`.
    /// Returns `true` when at least one entry changed state.
    pub fn expire_ttl(&mut self, now_ms: u64) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if let SuiteQuarantineState::Quarantined {
                expires_at_ms: Some(exp),
                ..
            } = entry.state
                && now_ms >= exp
            {
                entry.state = SuiteQuarantineState::Clean;
                entry.last_seen_ms = now_ms;
                push_history(
                    &mut entry.history,
                    FlakeHistoryEvent {
                        ts_ms: now_ms,
                        outcome: "ttl_expired".to_string(),
                        test_key: String::new(),
                        failing_tests: Vec::new(),
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// True if `suite_id` is currently quarantined (either pinned declaratively or auto-quarantined).
    pub fn is_quarantined(&self, suite_id: &str, pinned: &BTreeSet<String>, now_ms: u64) -> bool {
        if pinned.contains(suite_id) {
            return true;
        }
        let Some(entry) = self.entries.get(suite_id) else {
            return false;
        };
        match entry.state {
            SuiteQuarantineState::Quarantined { expires_at_ms, .. } => {
                !expires_at_ms.is_some_and(|exp| now_ms >= exp)
            }
            SuiteQuarantineState::Clean | SuiteQuarantineState::Suspected { .. } => false,
        }
    }

    /// True if `suite_id` is in `Suspected` state.
    pub fn is_suspected(&self, suite_id: &str) -> bool {
        self.entries
            .get(suite_id)
            .is_some_and(|e| matches!(e.state, SuiteQuarantineState::Suspected { .. }))
    }

    /// Apply `(Clean | Suspected | Quarantined, FlakyPass)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_flaky_pass(
        &mut self,
        suite_id: &str,
        test_key: &str,
        failing_tests: &[String],
        now_ms: u64,
        flake_detect: FlakeDetectMode,
        threshold: u32,
        ttl_secs: u64,
    ) {
        let entry = self
            .entries
            .entry(suite_id.to_string())
            .or_insert_with(|| SuiteFlakeEntry {
                suite_id: suite_id.to_string(),
                state: SuiteQuarantineState::Clean,
                last_seen_ms: now_ms,
                history: Vec::new(),
            });
        let prev_count = match entry.state {
            SuiteQuarantineState::Clean => 0,
            SuiteQuarantineState::Suspected { flake_count, .. }
            | SuiteQuarantineState::Quarantined { flake_count, .. } => flake_count,
        };
        let new_count = prev_count.saturating_add(1);
        let next_state =
            if flake_detect == FlakeDetectMode::Quarantine && new_count >= threshold.max(1) {
                let expires_at_ms =
                    (ttl_secs > 0).then(|| now_ms.saturating_add(ttl_secs.saturating_mul(1000)));
                let quarantined_at_ms = match entry.state {
                    SuiteQuarantineState::Quarantined {
                        quarantined_at_ms, ..
                    } => quarantined_at_ms,
                    _ => now_ms,
                };
                SuiteQuarantineState::Quarantined {
                    flake_count: new_count,
                    quarantined_at_ms,
                    expires_at_ms,
                    reason: "auto_quarantine".to_string(),
                }
            } else {
                SuiteQuarantineState::Suspected {
                    flake_count: new_count,
                    last_seen_ms: now_ms,
                }
            };
        let outcome_label = match &next_state {
            SuiteQuarantineState::Quarantined { .. } => "quarantined",
            SuiteQuarantineState::Suspected { .. } => "flaky_pass",
            SuiteQuarantineState::Clean => "clean_pass",
        };
        entry.state = next_state;
        entry.last_seen_ms = now_ms;
        let bounded_failing: Vec<String> = failing_tests
            .iter()
            .take(MAX_FAILING_NAMES)
            .cloned()
            .collect();
        push_history(
            &mut entry.history,
            FlakeHistoryEvent {
                ts_ms: now_ms,
                outcome: outcome_label.to_string(),
                test_key: test_key.to_string(),
                failing_tests: bounded_failing,
            },
        );
        self.enforce_entry_cap(now_ms);
    }

    /// Graduate an auto-quarantined or suspected suite on clean `--rerun-flaky` pass.
    /// Returns `true` when the suite transitioned to `Clean`.
    pub fn record_rerun_flaky_clean_pass(
        &mut self,
        suite_id: &str,
        test_key: &str,
        now_ms: u64,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(suite_id) else {
            return false;
        };
        if matches!(entry.state, SuiteQuarantineState::Clean) {
            return false;
        }
        entry.state = SuiteQuarantineState::Clean;
        entry.last_seen_ms = now_ms;
        push_history(
            &mut entry.history,
            FlakeHistoryEvent {
                ts_ms: now_ms,
                outcome: "rerun_flaky_clean_pass".to_string(),
                test_key: test_key.to_string(),
                failing_tests: Vec::new(),
            },
        );
        true
    }

    /// Clear a single suite or `"all"` suites from the dynamic ledger.
    pub fn clear_target(&mut self, target: &str) -> Vec<String> {
        if target == "all" {
            let mut cleared = Vec::new();
            for (id, entry) in &mut self.entries {
                if !matches!(entry.state, SuiteQuarantineState::Clean) {
                    cleared.push(id.clone());
                }
            }
            self.entries.clear();
            return cleared;
        }
        if let Some(removed) = self.entries.remove(target)
            && !matches!(removed.state, SuiteQuarantineState::Clean)
        {
            return vec![target.to_string()];
        }
        Vec::new()
    }

    fn enforce_entry_cap(&mut self, now_ms: u64) {
        while self.entries.len() > MAX_QUARANTINE_ENTRIES_PER_WORKSPACE {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(id, entry)| {
                    let (tier, count) = match entry.state {
                        SuiteQuarantineState::Clean => (0u8, 0u32),
                        SuiteQuarantineState::Quarantined {
                            expires_at_ms: Some(exp),
                            flake_count,
                            ..
                        } if now_ms >= exp => (0u8, flake_count),
                        SuiteQuarantineState::Suspected { flake_count, .. } => (1u8, flake_count),
                        SuiteQuarantineState::Quarantined { flake_count, .. } => (2u8, flake_count),
                    };
                    (tier, count, entry.last_seen_ms, (*id).clone())
                })
                .map(|(id, _)| id.clone());
            match victim {
                Some(id) => {
                    self.entries.remove(&id);
                }
                None => break,
            }
        }
    }
}

fn push_history(history: &mut Vec<FlakeHistoryEvent>, ev: FlakeHistoryEvent) {
    if history.len() >= MAX_FLAKE_HISTORY_PER_SUITE {
        let drop_count = history.len() + 1 - MAX_FLAKE_HISTORY_PER_SUITE;
        history.drain(..drop_count);
    }
    history.push(ev);
}

/// Read-only load of the workspace [`FlakeLedger`] without creating any files
/// when `<home>/state/test-quarantine/<ws_key>.json` does not exist.
pub fn load_ledger_readonly(
    host: &Host<'_>,
    home: &Home,
    ws_key: &str,
) -> Result<Option<FlakeLedger>> {
    let path = ledger_path(home, ws_key);
    if host.fs.metadata(&path).is_err() {
        return Ok(None);
    }
    let lock_path = ledger_lock_path(home, ws_key);
    let _lock = lock_with(
        host.fs,
        &lock_path,
        LockMode::Shared,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    match host.fs.read(&path) {
        Ok(bytes) => Ok(Some(FlakeLedger::parse_and_validate(&bytes, ws_key)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::from_io("test.quarantine_io", e)),
    }
}

/// Load, mutate under rank-37 exclusive lock, and atomically persist the
/// workspace [`FlakeLedger`] (calling `host.barrier()?` before writing).
pub fn update_ledger<F>(
    host: &Host<'_>,
    home: &Home,
    ws_key: &str,
    mutator: F,
) -> Result<FlakeLedger>
where
    F: FnOnce(&mut FlakeLedger) -> Result<bool>,
{
    let path = ledger_path(home, ws_key);
    let lock_path = ledger_lock_path(home, ws_key);
    let _lock = lock_with(
        host.fs,
        &lock_path,
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;
    let mut ledger = match host.fs.read(&path) {
        Ok(bytes) => FlakeLedger::parse_and_validate(&bytes, ws_key)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            FlakeLedger::empty(ws_key.to_string())
        }
        Err(e) => return Err(Error::from_io("test.quarantine_io", e)),
    };
    let dirty = mutator(&mut ledger)?;
    if dirty {
        host.barrier()?;
        atomic_write(
            host.fs,
            &home.cas_tmp(),
            &path,
            &keys::canon(&ledger),
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("test.quarantine_io", e))?;
    }
    Ok(ledger)
}

/// Inspect active and suspected quarantine entries for a workspace (`--quarantine-list`).
pub fn quarantine_list(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    pinned: &BTreeSet<String>,
) -> Result<QuarantineListReport> {
    let ws_key = workspace_key(host, workspace_root);
    let now_ms = host.clock.wall_ms();
    let mut ledger = load_ledger_readonly(host, home, &ws_key)?
        .unwrap_or_else(|| FlakeLedger::empty(ws_key.clone()));
    let _ = ledger.expire_ttl(now_ms);
    let mut views = Vec::new();
    for suite_id in pinned {
        if let Some(entry) = ledger.entries.get(suite_id) {
            let flake_count = match entry.state {
                SuiteQuarantineState::Clean => 0,
                SuiteQuarantineState::Suspected { flake_count, .. }
                | SuiteQuarantineState::Quarantined { flake_count, .. } => flake_count,
            };
            views.push(QuarantineEntryView {
                suite_id: suite_id.clone(),
                state: "quarantined".to_string(),
                pinned: true,
                flake_count,
                quarantined_at_ms: None,
                expires_at_ms: None,
                last_seen_ms: entry.last_seen_ms,
                reason: Some("workspace_pinned".to_string()),
                history: entry.history.clone(),
            });
        } else {
            views.push(QuarantineEntryView {
                suite_id: suite_id.clone(),
                state: "quarantined".to_string(),
                pinned: true,
                flake_count: 0,
                quarantined_at_ms: None,
                expires_at_ms: None,
                last_seen_ms: 0,
                reason: Some("workspace_pinned".to_string()),
                history: Vec::new(),
            });
        }
    }
    for (suite_id, entry) in &ledger.entries {
        if pinned.contains(suite_id) {
            continue;
        }
        match &entry.state {
            SuiteQuarantineState::Clean => {}
            SuiteQuarantineState::Suspected { flake_count, .. } => {
                views.push(QuarantineEntryView {
                    suite_id: suite_id.clone(),
                    state: "suspected".to_string(),
                    pinned: false,
                    flake_count: *flake_count,
                    quarantined_at_ms: None,
                    expires_at_ms: None,
                    last_seen_ms: entry.last_seen_ms,
                    reason: Some("flaky_suspected".to_string()),
                    history: entry.history.clone(),
                });
            }
            SuiteQuarantineState::Quarantined {
                flake_count,
                quarantined_at_ms,
                expires_at_ms,
                reason,
            } => {
                views.push(QuarantineEntryView {
                    suite_id: suite_id.clone(),
                    state: "quarantined".to_string(),
                    pinned: false,
                    flake_count: *flake_count,
                    quarantined_at_ms: Some(*quarantined_at_ms),
                    expires_at_ms: *expires_at_ms,
                    last_seen_ms: entry.last_seen_ms,
                    reason: Some(reason.clone()),
                    history: entry.history.clone(),
                });
            }
        }
    }
    views.sort_by(|a, b| a.suite_id.cmp(&b.suite_id));
    Ok(QuarantineListReport {
        workspace_key: ws_key,
        entries: views,
    })
}

/// Clear dynamic quarantine state for `target` (`<SUITE_ID>` or `"all"`).
pub fn quarantine_clear(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    pinned: &BTreeSet<String>,
    target: &str,
) -> Result<QuarantineClearReport> {
    if target != "all" && pinned.contains(target) {
        return Err(Error::usage(
            "test.quarantine_pinned",
            format!(
                "suite `{target}` is pinned in xqua.toml [test].quarantine and cannot be cleared via CLI"
            ),
        ));
    }
    let ws_key = workspace_key(host, workspace_root);
    let path = ledger_path(home, &ws_key);
    let pinned_unchanged: Vec<String> = if target == "all" {
        pinned.iter().cloned().collect()
    } else {
        Vec::new()
    };
    if host.fs.metadata(&path).is_err() {
        return Ok(QuarantineClearReport {
            workspace_key: ws_key,
            target: target.to_string(),
            cleared: Vec::new(),
            pinned_unchanged,
        });
    }
    let mut cleared = Vec::new();
    update_ledger(host, home, &ws_key, |ledger| {
        let had_entries = !ledger.entries.is_empty();
        cleared = ledger.clear_target(target);
        Ok(!cleared.is_empty() || (target == "all" && had_entries))
    })?;
    Ok(QuarantineClearReport {
        workspace_key: ws_key,
        target: target.to_string(),
        cleared,
        pinned_unchanged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flake_ledger_state_machine_and_ttl() {
        let ws_key = "a".repeat(64);
        let mut ledger = FlakeLedger::empty(ws_key.clone());
        let pinned = BTreeSet::from(["app::test:pinned".to_string()]);
        assert!(ledger.is_quarantined("app::test:pinned", &pinned, 100));
        assert!(!ledger.is_quarantined("app::lib", &pinned, 100));

        // 1st flaky pass -> Suspected (threshold = 2)
        ledger.record_flaky_pass(
            "app::lib",
            &"1".repeat(64),
            &["tests::flaky".to_string()],
            1_000,
            FlakeDetectMode::Quarantine,
            2,
            10,
        );
        assert!(ledger.is_suspected("app::lib"));
        assert!(!ledger.is_quarantined("app::lib", &pinned, 1_000));

        // 2nd flaky pass -> Quarantined with TTL
        ledger.record_flaky_pass(
            "app::lib",
            &"2".repeat(64),
            &["tests::flaky".to_string()],
            2_000,
            FlakeDetectMode::Quarantine,
            2,
            10,
        );
        assert!(ledger.is_quarantined("app::lib", &pinned, 2_000));
        assert!(ledger.is_quarantined("app::lib", &pinned, 11_999));
        assert!(!ledger.is_quarantined("app::lib", &pinned, 12_000));

        // TTL expires dynamic quarantine; pinned never expires
        assert!(ledger.expire_ttl(12_000));
        assert!(matches!(
            ledger.entries["app::lib"].state,
            SuiteQuarantineState::Clean
        ));
        assert!(ledger.is_quarantined("app::test:pinned", &pinned, u64::MAX));

        // Graduate on --rerun-flaky clean pass
        ledger.record_flaky_pass(
            "app::bin:cli",
            &"3".repeat(64),
            &[],
            20_000,
            FlakeDetectMode::Quarantine,
            1,
            0,
        );
        assert!(ledger.is_quarantined("app::bin:cli", &pinned, 999_999));
        assert!(ledger.record_rerun_flaky_clean_pass("app::bin:cli", &"4".repeat(64), 30_000));
        assert!(!ledger.is_quarantined("app::bin:cli", &pinned, 30_000));
    }

    #[test]
    fn test_flake_ledger_caps_and_corrupt_check() {
        let ws_key = "b".repeat(64);
        let mut ledger = FlakeLedger::empty(ws_key.clone());
        let many_failing: Vec<String> = (0..30).map(|i| format!("t_{i}")).collect();
        for i in 0..25u64 {
            ledger.record_flaky_pass(
                "app::lib",
                &"1".repeat(64),
                &many_failing,
                100 + i,
                FlakeDetectMode::On,
                2,
                60,
            );
        }
        assert_eq!(
            ledger.entries["app::lib"].history.len(),
            MAX_FLAKE_HISTORY_PER_SUITE
        );
        assert_eq!(
            ledger.entries["app::lib"].history[0].failing_tests.len(),
            MAX_FAILING_NAMES
        );

        for idx in 0..600usize {
            let id = format!("pkg{idx:04}::lib");
            ledger.record_flaky_pass(
                &id,
                &"2".repeat(64),
                &[],
                1_000 + idx as u64,
                FlakeDetectMode::Quarantine,
                if idx < 10 { 1 } else { 5 },
                60,
            );
        }
        assert_eq!(ledger.entries.len(), MAX_QUARANTINE_ENTRIES_PER_WORKSPACE);

        let err = FlakeLedger::parse_and_validate(b"{not json", &ws_key).unwrap_err();
        assert_eq!(err.code, "test.quarantine_corrupt");
        assert_eq!(err.exit, 4);

        let wrong_ws =
            FlakeLedger::parse_and_validate(&keys::canon(&ledger), &"c".repeat(64)).unwrap_err();
        assert_eq!(wrong_ws.code, "test.quarantine_corrupt");
        assert_eq!(wrong_ws.exit, 4);
    }

    #[test]
    fn test_quarantine_list_and_clear_roundtrip() {
        let home_dir = xqua_test_support::scratch("quarantine-rt");
        let ws_dir = home_dir.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let host = Host::real();
        let home = Home::resolve(
            &xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref()),
            &host,
        )
        .unwrap();
        home.ensure(&host).unwrap();

        let pinned = BTreeSet::from(["app::test:pinned".to_string()]);
        let err = quarantine_clear(&host, &home, &ws_dir, &pinned, "app::test:pinned").unwrap_err();
        assert_eq!(err.code, "test.quarantine_pinned");
        assert_eq!(err.exit, 1);

        let now_ms = host.clock.wall_ms();
        let ws_key = workspace_key(&host, &ws_dir);
        update_ledger(&host, &home, &ws_key, |ledger| {
            ledger.record_flaky_pass(
                "app::lib",
                &"a".repeat(64),
                &["t1".to_string()],
                now_ms,
                FlakeDetectMode::Quarantine,
                1,
                3600,
            );
            Ok(true)
        })
        .unwrap();

        let list = quarantine_list(&host, &home, &ws_dir, &pinned).unwrap();
        assert_eq!(list.entries.len(), 2);
        assert_eq!(list.entries[0].suite_id, "app::lib");
        assert!(!list.entries[0].pinned);
        assert_eq!(list.entries[1].suite_id, "app::test:pinned");
        assert!(list.entries[1].pinned);

        let cleared = quarantine_clear(&host, &home, &ws_dir, &pinned, "app::lib").unwrap();
        assert_eq!(cleared.cleared, vec!["app::lib"]);
        let list_after = quarantine_list(&host, &home, &ws_dir, &pinned).unwrap();
        assert_eq!(list_after.entries.len(), 1);
        assert_eq!(list_after.entries[0].suite_id, "app::test:pinned");
    }
}
