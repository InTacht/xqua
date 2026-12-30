//! The dev-run stat cache of crate directories.
//!
//! ```text
//! <home>/build/vendor/statcache/c3-<vendor_id>.json   one per lock set
//! <home>/build/vendor/statcache/c-<vendor_id>.json    of 0.11.0, never read
//! ```
//!
//! One record per crate: the tuples of every file and directory below the
//! crate directory from just before its last full check, and the clock of
//! that check. A dev run accepts the crate when every tuple is the same and at
//! least 1 s older than that clock, as in [`crate::vendor_stat`]. Records name
//! crates, not locks, so a new lock set starts from those of the set that was
//! used last. A missing or torn file only costs a full check.
//!
//! Crates are written without fsync, so a crash of the machine can lose any
//! part of one that was checked. The records of a file therefore count only in
//! the boot they were made in: see [`Validity`].
//!
//! `ceiling: a disk that fails to write back, or is lost and attached again,
//! within one boot is only noticed by a gate, and virtual machines started from
//! one memory snapshot share a boot id, revisit: if a kernel reports lost
//! writes of files that are closed`.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use xqua_build::CrateLook;
use xqua_home::Home;
use xqua_os::{BootId, FileStat, Result};

use crate::{
    crate_dir::{self, CrateDir},
    vendor::Durability,
    vendor_stat::{self, Clock, Cursor, MARGIN_NS, Tuple, parse_entry, trusted},
};

const VERSION: u32 = 3;
/// The margin of a crate with entries on another device than the clock, whose
/// times can be as coarse as 2 s.
const OTHER_DEVICE_MARGIN_NS: i128 = 3 * MARGIN_NS;
const MAX_SETTLE_ATTEMPTS: usize = 4;
const SETTLE_SLACK_NS: i128 = 15_000_000;
/// How long [`tick`] may take. The clock of a kernel moves every 1 to 10 ms.
const MAX_TICKS: usize = 100;
const TICK: Duration = Duration::from_millis(1);

/// How long the records of a full check hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Validity {
    /// In this boot: the crates may never have reached the disk.
    Boot(BootId),
    /// In every boot. Only for a system where all versions of xqua sync each
    /// crate that they write.
    Synced,
}

impl Validity {
    /// The validity in the boot `id`. `None` when no record may be read or
    /// written: the kernel names no boot, although crates of this home can be
    /// from a run that did not sync them.
    pub(crate) fn in_boot(id: Option<BootId>) -> Option<Self> {
        match id {
            Some(id) => Some(Validity::Boot(id)),
            None if cfg!(windows) => Some(Validity::Synced),
            None => None,
        }
    }

    /// The validity for this process. The boot id differs from one boot to the
    /// next, so inside a test suite it is not read. Every crate is then synced
    /// and compared, as without one.
    pub(crate) fn of_this_run() -> Option<Self> {
        let boot = if xqua_os::in_suite() {
            None
        } else {
            xqua_os::boot_id()
        };
        Validity::in_boot(boot)
    }

    /// How crates have to be written under `validity`.
    pub(crate) fn durability(validity: Option<Self>) -> Durability {
        match validity {
            Some(Validity::Boot(_)) => Durability::BootScoped,
            Some(Validity::Synced) | None => Durability::Synced,
        }
    }

    fn word(&self) -> String {
        match self {
            Validity::Boot(id) => format!("boot-{id}"),
            Validity::Synced => "synced".to_string(),
        }
    }
}

/// Every file and directory below one crate directory, sorted by path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CrateStats {
    dev: u64,
    /// The device of every entry that is not on `dev`.
    other_devs: Vec<(String, u64)>,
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
        self.settles_at(clock).is_none_or(|at| at < clock.mtime_ns)
    }

    /// The time that `clock` has to pass for [`CrateStats::settled`].
    fn settles_at(&self, clock: &Clock) -> Option<i128> {
        let newest = self.tuples().map(|tuple| tuple.2).max()?;
        Some(newest.saturating_add(self.margin(clock)))
    }

    /// The home is on a local filesystem, so the kernel that stamps the clock
    /// stamps every device of an overlay, too.
    fn margin(&self, clock: &Clock) -> i128 {
        if self.dev == clock.dev && self.other_devs.is_empty() {
            MARGIN_NS
        } else {
            OTHER_DEVICE_MARGIN_NS
        }
    }

    /// True when any later change gives an entry a change time that is not older
    /// than `clock`, provided that nobody can write to its files now.
    pub(crate) fn older_than(&self, clock: &Clock) -> bool {
        self.dev == clock.dev
            && self.other_devs.is_empty()
            && self.tuples().all(|tuple| tuple.2 < clock.oldest_ns())
    }

    /// The looks at the entries below `top`, which has the stat `top_stat`, by
    /// their path from the folder of all crates. All are on one device.
    pub(crate) fn looks(
        &self,
        top: &Path,
        top_stat: FileStat,
        mut blobs: BTreeMap<String, String>,
    ) -> Vec<(PathBuf, CrateLook)> {
        let id = PathBuf::from(top.file_name().unwrap_or_default());
        let mut looks = Vec::with_capacity(self.files.len() + self.dirs.len() + 1);
        for (list, is_dir) in [(&self.files, false), (&self.dirs, true)] {
            for (rel, tuple) in list {
                let (size, mtime_ns, ctime_ns, ino, mode) = *tuple;
                let stat = FileStat {
                    dev: self.dev,
                    ino,
                    size,
                    mtime_ns,
                    ctime_ns,
                    is_dir,
                    is_symlink: false,
                    mode,
                };
                let blob = blobs.remove(rel);
                looks.push((id.join(rel), CrateLook { stat, blob }));
            }
        }
        let look = CrateLook {
            stat: top_stat,
            blob: None,
        };
        looks.push((id, look));
        looks
    }

    /// True when every time is outside the window of `clock`, so a stat record
    /// may replace the next full check.
    pub(crate) fn trusted(&self, clock: &Clock) -> bool {
        let before = clock.mtime_ns - self.margin(clock);
        self.tuples()
            .all(|tuple| tuple.1 < before && tuple.2 < before)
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

/// The records of one lock set that hold under `validity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Records {
    validity: Validity,
    /// By crate id.
    pub(crate) crates: BTreeMap<String, Record>,
}

/// Walk one crate directory. `None` when it is missing, or holds anything but
/// regular files and directories.
pub(crate) fn walk(top: &Path) -> Option<CrateStats> {
    let stats = vendor_stat::walk_all(top)?;
    Some(CrateStats {
        dev: stats.dev,
        other_devs: stats.other_devs.into_iter().collect(),
        files: stats.files.into_iter().collect(),
        dirs: stats.dirs.into_iter().collect(),
    })
}

/// One crate directory as it was at one moment: its own stat, read first, and
/// everything below it.
#[derive(Clone, Debug)]
pub(crate) struct Listing {
    pub(crate) top: FileStat,
    pub(crate) stats: CrateStats,
}

impl Listing {
    /// `None` when the crate is missing, or as for [`walk`].
    pub(crate) fn of(krate: &CrateDir) -> Option<Self> {
        let top = xqua_os::file_stat(krate.top()).ok()??;
        let stats = walk(krate.top())?;
        Some(Listing { top, stats })
    }

    fn newest_change(&self) -> i128 {
        let below = self.stats.tuples().map(|tuple| tuple.2);
        below.fold(self.top.ctime_ns, i128::max)
    }
}

/// What [`list_all`] found for each crate.
pub(crate) type Listings = Vec<Option<Listing>>;

pub(crate) fn list_all(crates: &[&CrateDir]) -> Result<Listings> {
    crate_dir::pooled(crates, |krate| Listing::of(krate)).ok_or_else(crate_dir::worker_failed)
}

fn pause(time: Duration, waited: &mut Duration) {
    let started = Instant::now();
    std::thread::sleep(time);
    *waited += started.elapsed();
}

/// On ext4, write the clock file until it is newer than every change time of
/// `crates`, which normally takes one tick of the kernel. `None` elsewhere, and
/// when it does not get there. The listings are from after the clock. Adds the
/// time it slept to `waited`.
pub(crate) fn tick(
    home: &Home,
    crates: &[&CrateDir],
    waited: &mut Duration,
) -> Result<Option<(Clock, Listings)>> {
    let on_ext4 = xqua_os::open_read_nonblocking(&crate_dir::crates_root(home))
        .and_then(|root| xqua_os::quiet_dir(&root));
    if !matches!(on_ext4, Ok(Some(_))) {
        return Ok(None);
    }
    let Some(mut clock) = vendor_stat::touch_clock(home) else {
        return Ok(None);
    };
    let listings = list_all(crates)?;
    let newest = listings.iter().flatten().map(Listing::newest_change).max();
    let passed = |clock: &Clock| newest.is_none_or(|newest| newest < clock.oldest_ns());
    if passed(&clock) {
        return Ok(Some((clock, listings)));
    }
    for _ in 0..MAX_TICKS {
        pause(TICK, waited);
        clock = match vendor_stat::touch_clock(home) {
            Some(clock) => clock,
            None => return Ok(None),
        };
        if passed(&clock) {
            return Ok(Some((clock, list_all(crates)?)));
        }
    }
    Ok(None)
}

/// Wait until the change time of every file of `crates` is outside the clock
/// window, once for all of them. Returns the clock and listings that were made
/// after the wait. Bounded: a file from the future or a clock that stands still
/// only leaves tuples untrusted. Adds the time it slept to `waited`.
pub(crate) fn settle(
    home: &Home,
    crates: &[&CrateDir],
    waited: &mut Duration,
) -> Result<(Option<Clock>, Listings)> {
    let mut clock = vendor_stat::touch_clock(home);
    let listings = list_all(crates)?;
    let settles_at = clock.and_then(|clock| {
        let each = listings.iter().flatten();
        each.filter_map(|listing| listing.stats.settles_at(&clock))
            .max()
    });
    let mut slept = false;
    for _ in 0..MAX_SETTLE_ATTEMPTS {
        let (Some(now), Some(settles_at)) = (clock, settles_at) else {
            break;
        };
        let remaining = settles_at - now.mtime_ns;
        if !(0..=OTHER_DEVICE_MARGIN_NS + MARGIN_NS).contains(&remaining) {
            break;
        }
        pause(
            Duration::from_nanos((remaining + SETTLE_SLACK_NS) as u64),
            waited,
        );
        slept = true;
        clock = vendor_stat::touch_clock(home);
    }
    // Nothing was young, so whatever changed since the listing has a newer time.
    let listings = if slept { list_all(crates)? } else { listings };
    Ok((clock, listings))
}

pub(crate) fn path(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/statcache")
        .join(format!("c3-{vendor_id}.json"))
}

/// The records of 0.11.0, which do not say in which boot they were made.
pub(crate) fn path_v2(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/statcache")
        .join(format!("c-{vendor_id}.json"))
}

/// The records of one lock set; empty when none hold under `validity`.
pub(crate) fn load(home: &Home, vendor_id: &str, validity: Validity) -> Records {
    let crates = xqua_os::MappedBytes::open(&path(home, vendor_id))
        .ok()
        .and_then(|bytes| decode(&bytes, vendor_id, validity))
        .unwrap_or_default();
    Records { validity, crates }
}

/// The records of the most recently used other lock set that has some.
pub(crate) fn load_latest_other(home: &Home, vendor_id: &str, validity: Validity) -> Records {
    let none = Records {
        validity,
        crates: BTreeMap::new(),
    };
    let Ok(entries) = std::fs::read_dir(home.path("build/vendor/used")) else {
        return none;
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
        .map(|(_, id)| load(home, id, validity))
        .find(|records| !records.crates.is_empty())
        .unwrap_or(none)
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
        .and_then(|()| std::fs::write(&temp, encode_slab_bytes(vendor_id, records)))
        .and_then(|()| xqua_os::replace_file(&temp, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
}

fn encode_slab_bytes(vendor_id: &str, records: &Records) -> Vec<u8> {
    let mut w = xqua_cas::slab::SlabWriter::with_capacity(records.crates.len() * 256 + 64);
    w.write_u32(VERSION);
    w.write_str(&records.validity.word());
    w.write_str(vendor_id);
    w.write_u32(records.crates.len() as u32);
    for (id, record) in &records.crates {
        let stats = &record.stats;
        w.write_str(id);
        w.write_u64(stats.dev);
        w.write_i128(record.hashed_at_ns);
        w.write_u32(stats.other_devs.len() as u32);
        for (rel, dev) in &stats.other_devs {
            w.write_str(rel);
            w.write_u64(*dev);
        }
        for list in [&stats.files, &stats.dirs] {
            w.write_u32(list.len() as u32);
            for (rel, (size, mtime_ns, ctime_ns, ino, mode)) in list {
                w.write_str(rel);
                w.write_u64(*size);
                w.write_i128(*mtime_ns);
                w.write_i128(*ctime_ns);
                w.write_u64(*ino);
                w.write_u32(*mode);
            }
        }
    }
    xqua_cas::slab::encode_slab(xqua_cas::slab::SlabKind::CrateStat, &w.into_bytes())
}

fn decode_slab_bytes(
    bytes: &[u8],
    vendor_id: &str,
    validity: Validity,
) -> Option<BTreeMap<String, Record>> {
    let body = xqua_cas::slab::decode_slab(bytes, xqua_cas::slab::SlabKind::CrateStat)?;
    let mut r = xqua_cas::slab::SlabReader::new(body);
    if r.read_u32()? != VERSION || r.read_str()? != validity.word() || r.read_str()? != vendor_id {
        return None;
    }
    let count = usize::try_from(r.read_u32()?).ok()?;
    let mut records = BTreeMap::new();
    for _ in 0..count {
        let id = r.read_str()?.to_string();
        let dev = r.read_u64()?;
        let hashed_at_ns = r.read_i128()?;
        let others = usize::try_from(r.read_u32()?).ok()?;
        let mut other_devs = Vec::with_capacity(others);
        for _ in 0..others {
            other_devs.push((r.read_str()?.to_string(), r.read_u64()?));
        }
        let read_list = |r: &mut xqua_cas::slab::SlabReader<'_>| -> Option<Vec<(String, Tuple)>> {
            let n = usize::try_from(r.read_u32()?).ok()?;
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                let rel = r.read_str()?.to_string();
                let tuple = (
                    r.read_u64()?,
                    r.read_i128()?,
                    r.read_i128()?,
                    r.read_u64()?,
                    r.read_u32()?,
                );
                out.push((rel, tuple));
            }
            Some(out)
        };
        let files = read_list(&mut r)?;
        let dirs = read_list(&mut r)?;
        records.insert(
            id,
            Record {
                hashed_at_ns,
                stats: CrateStats {
                    dev,
                    other_devs,
                    files,
                    dirs,
                },
            },
        );
    }
    r.is_empty().then_some(records)
}

/// ```text
/// xqua-crate-stat <v> <boot-<id>|synced> <vendor_id> <crate_count>
/// c <crate_id> <dev> <hashed_at_ns> <other_dev_count> <file_count> <dir_count>
/// o <len>:<path> <dev>
/// f <len>:<path> <size> <mtime> <ctime> <ino> <mode>
/// d <len>:<path> <size> <mtime> <ctime> <ino> <mode>
/// ```
#[cfg(test)]
pub(crate) fn encode(vendor_id: &str, records: &Records) -> Vec<u8> {
    use crate::vendor_stat::entry_line;
    let mut out = format!(
        "xqua-crate-stat {VERSION} {} {vendor_id} {}\n",
        records.validity.word(),
        records.crates.len()
    );
    for (id, record) in &records.crates {
        let stats = &record.stats;
        out.push_str(&format!(
            "c {id} {} {} {} {} {}\n",
            stats.dev,
            record.hashed_at_ns,
            stats.other_devs.len(),
            stats.files.len(),
            stats.dirs.len()
        ));
        for (rel, dev) in &stats.other_devs {
            out.push_str(&format!("o {}:{rel} {dev}\n", rel.len()));
        }
        for (kind, list) in [("f", &stats.files), ("d", &stats.dirs)] {
            for (rel, tuple) in list {
                out.push_str(&entry_line(kind, rel, tuple));
            }
        }
    }
    out.into_bytes()
}

fn decode(bytes: &[u8], vendor_id: &str, validity: Validity) -> Option<BTreeMap<String, Record>> {
    if bytes.starts_with(&xqua_cas::slab::SLAB_MAGIC) {
        return decode_slab_bytes(bytes, vendor_id, validity);
    }
    let mut cur = Cursor::new(bytes);
    if cur.word()? != "xqua-crate-stat"
        || cur.word()?.parse::<u32>().ok()? != VERSION
        || cur.word()? != validity.word()
        || cur.word()? != vendor_id
    {
        return None;
    }
    let count: usize = cur.last()?.parse().ok()?;
    let mut records = BTreeMap::new();
    for _ in 0..count {
        if cur.word()? != "c" {
            return None;
        }
        let id = cur.word()?.to_string();
        let dev = cur.word()?.parse().ok()?;
        let hashed_at_ns = cur.word()?.parse().ok()?;
        let others: usize = cur.word()?.parse().ok()?;
        let files: usize = cur.word()?.parse().ok()?;
        let dirs: usize = cur.last()?.parse().ok()?;
        let other_devs = (0..others)
            .map(|_| {
                let known = cur.word()? == "o";
                let entry = (cur.path()?, cur.last()?.parse().ok()?);
                known.then_some(entry)
            })
            .collect::<Option<Vec<_>>>()?;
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
            other_devs,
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

    /// Times on another device than the clock can be coarser, so they need
    /// more distance.
    #[test]
    fn test_crate_settles_later_on_other_device() {
        let tuple: Tuple = (3, 0, 0, 12, 0o644);
        let mut stats = CrateStats {
            dev: 7,
            other_devs: Vec::new(),
            files: vec![("a-1.0.0/f".into(), tuple)],
            dirs: Vec::new(),
        };
        let at = |dev: u64, margins: i128| Clock {
            dev,
            mtime_ns: margins * MARGIN_NS + 1,
            ctime_ns: margins * MARGIN_NS + 1,
        };
        let verdict = |stats: &CrateStats, clock: Clock| {
            assert_eq!(stats.settled(&clock), stats.trusted(&clock));
            stats.settled(&clock)
        };
        assert!(!verdict(&stats, at(7, 0)));
        assert!(verdict(&stats, at(7, 1)));
        assert!(!verdict(&stats, at(8, 2)), "all on another device");
        assert!(verdict(&stats, at(8, 3)));
        stats.other_devs.push(("a-1.0.0/f".into(), 8));
        assert!(!verdict(&stats, at(7, 2)), "one file on another device");
        assert!(verdict(&stats, at(7, 3)));
    }

    #[test]
    fn test_crate_stat_encoding() {
        let tuple: Tuple = (3, 10, 11, 12, 0o644);
        let stats = CrateStats {
            dev: 7,
            other_devs: vec![("a-1.0.0".into(), 8)],
            files: vec![("a-1.0.0/f g.rs".into(), tuple)],
            dirs: vec![("a-1.0.0".into(), tuple)],
        };
        let boot = |text: &str| Validity::Boot(BootId::parse(text).expect("id"));
        let here = boot("11111111-1111-1111-1111-111111111111");
        let other = boot("11111111-1111-1111-1111-111111111112");
        let crates = BTreeMap::from([(
            "0".repeat(32),
            Record {
                hashed_at_ns: 99,
                stats,
            },
        )]);
        for (validity, wrong) in [
            (here, [other, Validity::Synced]),
            (Validity::Synced, [here, other]),
        ] {
            let records = Records {
                validity,
                crates: crates.clone(),
            };
            let bytes = encode("set", &records);
            assert_eq!(decode(&bytes, "set", validity), Some(crates.clone()));
            assert_eq!(decode(&bytes, "other", validity), None);
            for wrong in wrong {
                assert_eq!(decode(&bytes, "set", wrong), None, "{validity:?}");
            }
            for cut in 0..bytes.len() {
                assert_eq!(decode(&bytes[..cut], "set", validity), None, "at {cut}");
            }
            let slab = encode_slab_bytes("set", &records);
            assert!(slab.starts_with(&xqua_cas::slab::SLAB_MAGIC));
            assert_eq!(decode(&slab, "set", validity), Some(crates.clone()));
            assert_eq!(decode(&slab, "other", validity), None);
            let mut corrupt = slab.clone();
            let last = corrupt.len() - 1;
            corrupt[last] ^= 0x01;
            assert_eq!(decode(&corrupt, "set", validity), None);
        }
    }
}
