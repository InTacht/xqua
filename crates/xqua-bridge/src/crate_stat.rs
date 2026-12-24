//! The dev-run stat cache of crate directories.
//!
//! ```text
//! <home>/build/vendor/statcache/c-<vendor_id>.json   one per lock set
//! ```
//!
//! One record per crate: the tuples of every file and directory below the
//! crate directory from just before its last full check, and the clock of
//! that check. A dev run accepts the crate when every tuple is the same and at
//! least 1 s older than that clock, as in [`crate::vendor_stat`]. Records name
//! crates, not locks, so a new lock set starts from those of the set that was
//! used last. A missing or torn file only costs a full check.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use xqua_home::Home;

use crate::{
    crate_dir::{self, CrateDir},
    vendor_stat::{self, Clock, Cursor, MARGIN_NS, Tuple, entry_line, parse_entry, trusted},
};

const VERSION: u32 = 1;
const MAX_SETTLE_ATTEMPTS: usize = 4;
const SETTLE_SLACK_NS: i128 = 15_000_000;

/// Every file and directory below one crate directory, sorted by path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrateStats {
    dev: u64,
    files: Vec<(String, Tuple)>,
    dirs: Vec<(String, Tuple)>,
}

impl CrateStats {
    pub(crate) fn files(&self) -> &[(String, Tuple)] {
        &self.files
    }

    pub(crate) fn dirs(&self) -> &[(String, Tuple)] {
        &self.dirs
    }

    fn tuples(&self) -> impl Iterator<Item = &Tuple> {
        self.files.iter().chain(&self.dirs).map(|(_, tuple)| tuple)
    }

    /// True when a later edit gives every changed file or directory another
    /// change time. Only the change time counts: nobody can set it back.
    pub(crate) fn settled(&self, clock: &Clock) -> bool {
        self.dev == clock.dev
            && self
                .tuples()
                .all(|tuple| tuple.2 < clock.mtime_ns - MARGIN_NS)
    }

    /// True when every time is outside the window of `clock`, so a stat record
    /// may replace the next full check.
    pub(crate) fn trusted(&self, clock: &Clock) -> bool {
        self.dev == clock.dev && self.tuples().all(|tuple| trusted(tuple, clock.mtime_ns))
    }
}

/// One crate as it was at its last full check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    hashed_at_ns: i128,
    stats: CrateStats,
}

impl Record {
    pub(crate) fn new(stats: CrateStats, clock: &Clock) -> Self {
        Record {
            hashed_at_ns: clock.mtime_ns,
            stats,
        }
    }

    /// The live tuples of `top` when they are the recorded ones.
    pub(crate) fn matches(&self, top: &Path) -> Option<CrateStats> {
        let live = walk(top)?;
        let same =
            live == self.stats && live.tuples().all(|tuple| trusted(tuple, self.hashed_at_ns));
        same.then_some(live)
    }
}

/// Records by crate id.
pub(crate) type Records = BTreeMap<String, Record>;

/// Walk one crate directory. `None` when it is missing, or holds anything but
/// regular files and directories of one device.
pub(crate) fn walk(top: &Path) -> Option<CrateStats> {
    let stats = vendor_stat::walk_all(top)?;
    Some(CrateStats {
        dev: stats.dev,
        files: stats.files.into_iter().collect(),
        dirs: stats.dirs.into_iter().collect(),
    })
}

pub(crate) fn file_count(top: &Path) -> usize {
    walk(top).map_or(0, |stats| stats.files.len())
}

/// Wait until the change time of every file of `crates` is outside the clock
/// window,
/// once for all of them, and return the clock. Bounded: a file from the future, a clock that
/// stands still, or another device only leaves tuples untrusted.
pub(crate) fn settle(home: &Home, crates: &[&CrateDir]) -> Option<Clock> {
    let newest = crate_dir::pooled(crates, |krate| {
        walk(krate.top()).and_then(|stats| stats.tuples().map(|tuple| tuple.2).max())
    })?
    .into_iter()
    .flatten()
    .max();
    let mut clock = vendor_stat::touch_clock(home)?;
    let Some(newest) = newest else {
        return Some(clock);
    };
    for _ in 0..MAX_SETTLE_ATTEMPTS {
        let remaining = newest.saturating_add(MARGIN_NS) - clock.mtime_ns;
        if !(0..=2 * MARGIN_NS).contains(&remaining) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_nanos(
            (remaining + SETTLE_SLACK_NS) as u64,
        ));
        clock = vendor_stat::touch_clock(home)?;
    }
    Some(clock)
}

pub(crate) fn path(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/statcache")
        .join(format!("c-{vendor_id}.json"))
}

/// The records of one lock set; empty when there are none.
pub(crate) fn load(home: &Home, vendor_id: &str) -> Records {
    std::fs::read(path(home, vendor_id))
        .ok()
        .and_then(|bytes| decode(&bytes, vendor_id))
        .unwrap_or_default()
}

/// The records of the most recently used other lock set that has some.
pub(crate) fn load_latest_other(home: &Home, vendor_id: &str) -> Records {
    let Ok(entries) = std::fs::read_dir(home.path("build/vendor/used")) else {
        return Records::new();
    };
    let mut others: Vec<(std::time::SystemTime, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let id = entry.file_name().into_string().ok()?;
            let other = id != vendor_id && crate_dir::is_id(&id);
            other.then_some((entry.metadata().ok()?.modified().ok()?, id))
        })
        .collect();
    others.sort();
    others
        .iter()
        .rev()
        .map(|(_, id)| load(home, id))
        .find(|records| !records.is_empty())
        .unwrap_or_default()
}

/// Replace the file of one lock set, without fsync.
pub(crate) fn store(home: &Home, vendor_id: &str, records: &Records) {
    let path = path(home, vendor_id);
    let Some(dir) = path.parent() else { return };
    let temp = dir.join(format!(
        "c-{}.tmp",
        xqua_os::random_16_hex().unwrap_or_default()
    ));
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&temp, encode(vendor_id, records)))
        .and_then(|()| xqua_os::replace_file(&temp, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

/// ```text
/// xqua-crate-stat <v> <vendor_id> <crate_count>
/// c <crate_id> <dev> <hashed_at_ns> <file_count> <dir_count>
/// f <len>:<path> <size> <mtime> <ctime> <ino> <mode>
/// d <len>:<path> <size> <mtime> <ctime> <ino> <mode>
/// ```
fn encode(vendor_id: &str, records: &Records) -> Vec<u8> {
    let mut out = format!("xqua-crate-stat {VERSION} {vendor_id} {}\n", records.len());
    for (id, record) in records {
        let stats = &record.stats;
        out.push_str(&format!(
            "c {id} {} {} {} {}\n",
            stats.dev,
            record.hashed_at_ns,
            stats.files.len(),
            stats.dirs.len()
        ));
        for (kind, list) in [("f", &stats.files), ("d", &stats.dirs)] {
            for (rel, tuple) in list {
                out.push_str(&entry_line(kind, rel, tuple));
            }
        }
    }
    out.into_bytes()
}

fn decode(bytes: &[u8], vendor_id: &str) -> Option<Records> {
    let mut cur = Cursor::new(bytes);
    if cur.word()? != "xqua-crate-stat"
        || cur.word()?.parse::<u32>().ok()? != VERSION
        || cur.word()? != vendor_id
    {
        return None;
    }
    let count: usize = cur.last()?.parse().ok()?;
    let mut records = Records::new();
    for _ in 0..count {
        if cur.word()? != "c" {
            return None;
        }
        let id = cur.word()?.to_string();
        let dev = cur.word()?.parse().ok()?;
        let hashed_at_ns = cur.word()?.parse().ok()?;
        let files: usize = cur.word()?.parse().ok()?;
        let dirs: usize = cur.last()?.parse().ok()?;
        let mut list = |kind: &str, count: usize| -> Option<Vec<(String, Tuple)>> {
            (0..count)
                .map(|_| {
                    let (found, rel, tuple) = parse_entry(&mut cur)?;
                    (found == kind).then_some((rel, tuple))
                })
                .collect()
        };
        let stats = CrateStats {
            dev,
            files: list("f", files)?,
            dirs: list("d", dirs)?,
        };
        records.insert(
            id,
            Record {
                hashed_at_ns,
                stats,
            },
        );
    }
    cur.at_end().then_some(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crate_stat_encoding() {
        let tuple: Tuple = (3, 10, 11, 12, 0o644);
        let stats = CrateStats {
            dev: 7,
            files: vec![("a-1.0.0/f g.rs".into(), tuple)],
            dirs: vec![("a-1.0.0".into(), tuple)],
        };
        let records = Records::from([(
            "0".repeat(32),
            Record {
                hashed_at_ns: 99,
                stats,
            },
        )]);
        let bytes = encode("set", &records);
        assert_eq!(decode(&bytes, "set"), Some(records));
        assert_eq!(decode(&bytes, "other"), None);
        for cut in 0..bytes.len() {
            assert_eq!(decode(&bytes[..cut], "set"), None, "torn at {cut}");
        }
    }
}
