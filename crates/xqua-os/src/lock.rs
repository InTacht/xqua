//! File locks. Blocking acquisitions carry a monotonic deadline; `try_lock`
//! never waits. A returned `File` (or seam handle) must outlive the critical
//! section.
//!
//! Every seam acquisition passes through a per-thread rank tracker. The global
//! lock order is enforced at runtime: acquiring rank `r` while
//! this thread still holds any rank `>= r` fails with `lock.order` instead of
//! risking a deadlock. Ranks are derived from the lock path, so there is no
//! second table to drift from the one the code uses.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    fs::File,
    path::Path,
    time::Duration,
};

use crate::{
    Error, Result,
    seam::{Clock, Fs, LockHandle, LockMode},
};

/// Default blocking lock wait, matching `--lock-timeout`.
pub const DEFAULT_LOCK_TIMEOUT_NS: u64 = 120 * 1_000_000_000;

const POLL_INTERVAL: Duration = Duration::from_millis(2);

thread_local! {
    /// `(rank, exclusive)` pairs this thread holds, innermost last.
    static HELD_RANKS: RefCell<Vec<(u8, bool)>> = const { RefCell::new(Vec::new()) };
    /// The lowest rank this thread may take (0: no floor).
    static RANK_FLOOR: Cell<u8> = const { Cell::new(0) };
    /// Every rank taken while a floor is set.
    static TAKEN_RANKS: RefCell<BTreeSet<u8>> = const { RefCell::new(BTreeSet::new()) };
}

/// A per-thread rank floor: while it lives, this thread's acquisitions of any
/// rank below `floor` fail with `lock.order`, even with nothing held, and
/// every rank the thread takes is recorded. Engine workers set 28, so a
/// worker can never take a lock the coordinator holds below its actions.
pub struct RankFloor {
    previous: u8,
}

/// Set this thread's rank floor until the returned guard drops.
pub fn rank_floor(floor: u8) -> RankFloor {
    let previous = RANK_FLOOR.with(|cell| cell.replace(floor));
    TAKEN_RANKS.with(|taken| taken.borrow_mut().clear());
    RankFloor { previous }
}

/// Ranks held by this thread, in acquisition order. Unranked locks never
/// appear. A native task checks this before it starts its child, because the
/// child takes its own locks.
pub fn held_ranks() -> Vec<u8> {
    HELD_RANKS.with(|held| held.borrow().iter().map(|&(rank, _)| rank).collect())
}

impl RankFloor {
    /// Every rank this thread took since the floor was set, ascending.
    pub fn taken(&self) -> Vec<u8> {
        TAKEN_RANKS.with(|taken| taken.borrow().iter().copied().collect())
    }
}

impl Drop for RankFloor {
    fn drop(&mut self) {
        RANK_FLOOR.with(|cell| cell.set(self.previous));
    }
}

fn is_named_lock_in(path: &Path, name: &str, dir: &str) -> bool {
    name.strip_suffix(".lock").is_some_and(|s| !s.is_empty())
        && path.parent().is_some_and(|parent| parent.ends_with(dir))
}

/// The rank of a lock path, or `None` for a path outside
/// the table (for example a test's own scratch lock or `run/doctor.lock`).
fn lock_rank(path: &Path) -> Option<u8> {
    let name = path.file_name()?.to_str()?;
    if name == ".migrate.lock" {
        return Some(10);
    }
    if path.ends_with("build/shared/turnstile.lock") {
        return Some(19);
    }
    if path.ends_with("state/roots.lock") {
        return Some(20);
    }
    if path.ends_with("state/roots-publish.lock") {
        return Some(29);
    }
    if path.ends_with("build/shared/store.lock") {
        return Some(23);
    }
    if path.ends_with("state/xqua-lock.lock") {
        return Some(22);
    }
    // rank 24: registry/locks/index/<host>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("registry/locks/index"))
    {
        return Some(24);
    }
    // rank 15: registry/locks/crate/<name>-<version>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("registry/locks/crate"))
    {
        return Some(15);
    }
    // rank 16: build/vendor/crates.lock
    if path.ends_with("build/vendor/crates.lock") {
        return Some(16);
    }
    // rank 17: bridge-workspaces/locks/<ws_key>.lock
    if is_named_lock_in(path, name, "bridge-workspaces/locks") {
        return Some(17);
    }
    // rank 18: prove/locks/<ws_key>.lock
    if name.strip_suffix(".lock").is_some_and(|s| !s.is_empty())
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("prove/locks"))
    {
        return Some(18);
    }
    // rank 21: build/vendor/locks/<vendor_id>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("build/vendor/locks"))
    {
        return Some(21);
    }
    // rank 21: build/js/nm/locks/<key>.lock
    if is_named_lock_in(path, name, "build/js/nm/locks") {
        return Some(21);
    }
    // rank 21: build/py/envs/locks/<env_key>.lock
    if is_named_lock_in(path, name, "build/py/envs/locks") {
        return Some(21);
    }
    // rank 21: build/go/modcache/locks/<modcache_key>.lock
    if is_named_lock_in(path, name, "build/go/modcache/locks") {
        return Some(21);
    }
    // rank 23: build/js/store/locks/<key>.lock
    if is_named_lock_in(path, name, "build/js/store/locks") {
        return Some(23);
    }
    // rank 23: build/py/store/locks/<pkg_key>.lock
    if is_named_lock_in(path, name, "build/py/store/locks") {
        return Some(23);
    }
    // rank 23: build/go/store/locks/<pkg_key>.lock
    if is_named_lock_in(path, name, "build/go/store/locks") {
        return Some(23);
    }
    if path.ends_with("state/registry.lock") {
        return Some(25);
    }
    // rank 26: build/engine/locks/<enginekey>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("build/engine/locks"))
    {
        return Some(26);
    }
    // rank 26: build/js/locks/<key>.lock
    if is_named_lock_in(path, name, "build/js/locks") {
        return Some(26);
    }
    // rank 26: build/py/locks/<buildkey>.lock
    if is_named_lock_in(path, name, "build/py/locks") {
        return Some(26);
    }
    // rank 26: build/go/locks/<buildkey>.lock
    if is_named_lock_in(path, name, "build/go/locks") {
        return Some(26);
    }
    // rank 27: build/cargo/locks/<buildkey>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("build/cargo/locks"))
    {
        return Some(27);
    }
    if path.ends_with("cas/gc.lock") {
        return Some(30);
    }
    if path.ends_with("intel/locks/gc.lock") {
        return Some(31);
    }
    // rank 32: intel/locks/<2 lowercase hex>.lock
    if let Some(stem) = name.strip_suffix(".lock")
        && stem.len() == 2
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("intel/locks"))
    {
        return Some(32);
    }
    if path.ends_with("loops/locks/store.lock") {
        return Some(33);
    }
    // rank 34: loops/locks/<2 lowercase hex>.lock
    if let Some(stem) = name.strip_suffix(".lock")
        && stem.len() == 2
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("loops/locks"))
    {
        return Some(34);
    }
    if path.ends_with("evidence/log.lock") {
        return Some(80);
    }
    if path.ends_with("events/log.lock") {
        return Some(90);
    }
    // rank 28: build/actions/<key>/lock
    if name == "lock"
        && path
            .parent()
            .and_then(Path::parent)
            .is_some_and(|grand| grand.ends_with("build/actions"))
    {
        return Some(28);
    }
    // rank 35: run/slots/<n>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("run/slots"))
    {
        return Some(35);
    }
    // rank 37: state/test-quarantine/<ws_key>.lock
    if name.strip_suffix(".lock").is_some_and(|s| !s.is_empty())
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("state/test-quarantine"))
    {
        return Some(37);
    }
    // rank 38: state/shim.lock
    if path.ends_with("state/shim.lock") {
        return Some(38);
    }
    // rank 40: registry/locks/root/<name>.lock
    if path
        .parent()
        .is_some_and(|parent| parent.ends_with("registry/locks/root"))
    {
        return Some(40);
    }
    // rank 50: cas/locks/<k[0..2]>/<k>
    if let Some(parent) = path.parent()
        && let Some(grand) = parent.parent()
        && grand.ends_with("cas/locks")
    {
        return Some(50);
    }
    // rank 60: cas/packs/<pack_id>.lock
    if name.ends_with(".lock")
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("cas/packs"))
    {
        return Some(60);
    }
    // rank 70: sessions/<id>/.lock
    if name == ".lock"
        && path
            .parent()
            .and_then(Path::parent)
            .is_some_and(|grand| grand.ends_with("sessions"))
    {
        return Some(70);
    }
    // rank 74: state/leases/queue-multi.lock
    if path.ends_with("state/leases/queue-multi.lock") {
        return Some(74);
    }
    // rank 75: state/leases/<repo_id>.lock (32 lowercase hex)
    if let Some(stem) = name.strip_suffix(".lock")
        && stem.len() == 32
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && path
            .parent()
            .is_some_and(|parent| parent.ends_with("state/leases"))
    {
        return Some(75);
    }
    None
}

/// Refuse a non-ascending acquisition before any lock is attempted. Equal
/// ranks are allowed only for a second shared lock: shared holders cannot
/// deadlock each other, while any exclusive holder at an equal or higher rank
/// would.
fn enter_rank(path: &Path, mode: LockMode) -> Result<Option<u8>> {
    let Some(rank) = lock_rank(path) else {
        return Ok(None);
    };
    let exclusive = mode.is_exclusive();
    let floor = RANK_FLOOR.with(Cell::get);
    if rank < floor {
        return Err(Error::invariant(
            "lock.order",
            format!(
                "lock rank {rank} for {} is below this thread's floor {floor}",
                path.display()
            ),
        ));
    }
    HELD_RANKS.with(|held| {
        let held = held.borrow();
        let Some(&(last, _)) = held.last() else {
            return Ok(Some(rank));
        };
        let equal_conflict = rank == last
            && (exclusive
                || held
                    .iter()
                    .any(|(rank, exclusive)| *rank == last && *exclusive));
        if rank < last || equal_conflict {
            return Err(Error::invariant(
                "lock.order",
                format!(
                    "lock rank {rank} for {} does not ascend after held rank {last}",
                    path.display()
                ),
            ));
        }
        Ok(Some(rank))
    })
}

fn push_rank(rank: u8, exclusive: bool) {
    HELD_RANKS.with(|held| held.borrow_mut().push((rank, exclusive)));
    if RANK_FLOOR.with(Cell::get) > 0 {
        TAKEN_RANKS.with(|taken| taken.borrow_mut().insert(rank));
    }
}

fn pop_rank(rank: u8, exclusive: bool) {
    HELD_RANKS.with(|held| {
        let mut held = held.borrow_mut();
        if let Some(position) = held.iter().rposition(|entry| *entry == (rank, exclusive)) {
            held.remove(position);
        }
    });
}

/// A seam handle that pops its rank from the thread tracker when released.
struct TrackedHandle {
    inner: Box<dyn LockHandle>,
    rank: u8,
    exclusive: bool,
}

impl LockHandle for TrackedHandle {
    fn try_acquire(&mut self, mode: LockMode) -> std::io::Result<bool> {
        self.inner.try_acquire(mode)
    }

    fn release(&mut self) -> std::io::Result<()> {
        let result = self.inner.release();
        if result.is_ok() {
            pop_rank(self.rank, self.exclusive);
        }
        result
    }
}

impl Drop for TrackedHandle {
    fn drop(&mut self) {
        let _ = self.inner.release();
        pop_rank(self.rank, self.exclusive);
    }
}

fn track(handle: Box<dyn LockHandle>, rank: Option<u8>, mode: LockMode) -> Box<dyn LockHandle> {
    match rank {
        Some(rank) => {
            push_rank(rank, mode.is_exclusive());
            Box::new(TrackedHandle {
                inner: handle,
                rank,
                exclusive: mode.is_exclusive(),
            })
        }
        None => handle,
    }
}

/// Blocking lock over the real filesystem. Returns the held `File`; dropping it
/// releases the lock.
pub fn lock(
    path: &Path,
    mode: LockMode,
    deadline_mono_ns: Option<u64>,
    clock: &dyn Clock,
) -> Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::from_io("lock.open", e))?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Error::from_io("lock.open", e))?;
    let deadline =
        deadline_mono_ns.unwrap_or_else(|| clock.mono_ns().saturating_add(DEFAULT_LOCK_TIMEOUT_NS));
    loop {
        match crate::sys::try_flock(&file, mode.is_exclusive()) {
            Ok(true) => return Ok(file),
            Ok(false) if clock.mono_ns() >= deadline => {
                return Err(Error::operational(
                    "lock.timeout",
                    format!("timed out waiting for {}", path.display()),
                ));
            }
            Ok(false) => std::thread::sleep(POLL_INTERVAL),
            Err(e) => return Err(Error::from_io("lock.failure", e)),
        }
    }
}

/// Non-blocking lock over the real filesystem. `None` means busy.
pub fn try_lock(path: &Path, mode: LockMode) -> Result<Option<File>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::from_io("lock.open", e))?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Error::from_io("lock.open", e))?;
    match crate::sys::try_flock(&file, mode.is_exclusive()) {
        Ok(true) => Ok(Some(file)),
        Ok(false) => Ok(None),
        Err(e) => Err(Error::from_io("lock.failure", e)),
    }
}

/// A blocking or non-blocking OS file lock that registers its rank in the
/// thread tracker. The action lock's descriptor must be inherited by the child
/// process, and the seam's `LockHandle` exposes no descriptor, so this variant
/// keeps the `File` while still taking part in the lock order.
pub struct RankedFile {
    file: Option<File>,
    rank: Option<u8>,
    exclusive: bool,
}

impl RankedFile {
    /// The held lock descriptor.
    pub fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("a RankedFile always holds a file")
    }
}

impl Drop for RankedFile {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = crate::sys::unlock(&file);
        }
        if let Some(rank) = self.rank {
            pop_rank(rank, self.exclusive);
        }
    }
}

fn open_lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::from_io("lock.open", e))?;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Error::from_io("lock.open", e))
}

impl RankedFile {
    fn finish(file: File, rank: Option<u8>, mode: LockMode) -> Self {
        if let Some(rank) = rank {
            push_rank(rank, mode.is_exclusive());
        }
        Self {
            file: Some(file),
            rank,
            exclusive: mode.is_exclusive(),
        }
    }
}

/// Blocking OS file lock that also registers its rank. Returns a handle whose
/// drop releases the lock; use [`RankedFile::file`] when the descriptor must
/// be inherited by a child process.
pub fn lock_file(
    path: &Path,
    mode: LockMode,
    deadline_mono_ns: Option<u64>,
    clock: &dyn Clock,
) -> Result<RankedFile> {
    let rank = enter_rank(path, mode)?;
    let file = open_lock_file(path)?;
    let deadline =
        deadline_mono_ns.unwrap_or_else(|| clock.mono_ns().saturating_add(DEFAULT_LOCK_TIMEOUT_NS));
    loop {
        match crate::sys::try_flock(&file, mode.is_exclusive()) {
            Ok(true) => return Ok(RankedFile::finish(file, rank, mode)),
            Ok(false) if clock.mono_ns() >= deadline => {
                return Err(Error::operational(
                    "lock.timeout",
                    format!("timed out waiting for {}", path.display()),
                ));
            }
            Ok(false) => std::thread::sleep(POLL_INTERVAL),
            Err(e) => return Err(Error::from_io("lock.failure", e)),
        }
    }
}

/// Non-blocking OS file lock that also registers its rank. `None` means busy.
pub fn try_lock_file(path: &Path, mode: LockMode) -> Result<Option<RankedFile>> {
    let rank = enter_rank(path, mode)?;
    let file = open_lock_file(path)?;
    match crate::sys::try_flock(&file, mode.is_exclusive()) {
        Ok(true) => Ok(Some(RankedFile::finish(file, rank, mode))),
        Ok(false) => Ok(None),
        Err(e) => Err(Error::from_io("lock.failure", e)),
    }
}

/// True when an exclusive OS lock on `path` actually excludes a second
/// descriptor of this process: the first takes it, the second's try must
/// fail with `EWOULDBLOCK`. False on a filesystem where `flock` is a no-op
/// (some network or FUSE mounts), whose locks protect nothing.
pub fn flock_excludes(path: &Path) -> Result<bool> {
    let first = open_lock_file(path)?;
    let second = open_lock_file(path)?;
    match crate::sys::try_flock(&first, true) {
        Ok(true) => {}
        // Someone else holds it: a lock that blocked another holder excludes.
        Ok(false) => return Ok(true),
        Err(e) => return Err(Error::from_io("lock.failure", e)),
    }
    let excluded = match crate::sys::try_flock(&second, true) {
        Ok(true) => false,
        Ok(false) => true,
        Err(e) => return Err(Error::from_io("lock.failure", e)),
    };
    let _ = crate::sys::unlock(&second);
    let _ = crate::sys::unlock(&first);
    Ok(excluded)
}

/// Blocking lock through the `Fs` seam, so simulated filesystems never touch
/// the real disk.
pub fn lock_with(
    fs: &dyn Fs,
    path: &Path,
    mode: LockMode,
    deadline_mono_ns: Option<u64>,
    clock: &dyn Clock,
) -> Result<Box<dyn LockHandle>> {
    lock_with_stop(fs, path, mode, deadline_mono_ns, clock, &|| false)
}

/// [`lock_with`] that ends with `lock.stopped` once `stop` returns true.
pub fn lock_with_stop(
    fs: &dyn Fs,
    path: &Path,
    mode: LockMode,
    deadline_mono_ns: Option<u64>,
    clock: &dyn Clock,
    stop: &dyn Fn() -> bool,
) -> Result<Box<dyn LockHandle>> {
    let rank = enter_rank(path, mode)?;
    let mut handle = fs
        .open_lock(path)
        .map_err(|e| Error::from_io("lock.open", e))?;
    let deadline =
        deadline_mono_ns.unwrap_or_else(|| clock.mono_ns().saturating_add(DEFAULT_LOCK_TIMEOUT_NS));
    loop {
        if handle
            .try_acquire(mode)
            .map_err(|e| Error::from_io("lock.failure", e))?
        {
            return Ok(track(handle, rank, mode));
        }
        if stop() {
            let _ = handle.release();
            return Err(Error::operational(
                "lock.stopped",
                format!("stopped waiting for {}", path.display()),
            ));
        }
        if clock.mono_ns() >= deadline {
            let _ = handle.release();
            return Err(Error::operational(
                "lock.timeout",
                format!("timed out waiting for {}", path.display()),
            ));
        }
        // A kernel-blocked wait in slices, so the deadline is still checked
        // on the seam's clock between them.
        if handle
            .acquire_within(mode, POLL_INTERVAL)
            .map_err(|e| Error::from_io("lock.failure", e))?
        {
            return Ok(track(handle, rank, mode));
        }
    }
}

/// Non-blocking lock through the `Fs` seam. `None` means busy.
pub fn try_lock_with(
    fs: &dyn Fs,
    path: &Path,
    mode: LockMode,
) -> Result<Option<Box<dyn LockHandle>>> {
    let rank = enter_rank(path, mode)?;
    let mut handle = fs
        .open_lock(path)
        .map_err(|e| Error::from_io("lock.open", e))?;
    if handle
        .try_acquire(mode)
        .map_err(|e| Error::from_io("lock.failure", e))?
    {
        Ok(Some(track(handle, rank, mode)))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::lock_rank;

    #[test]
    fn test_lock_rank_mapping_lockfile_and_registry() {
        assert_eq!(lock_rank(Path::new("/x/state/xqua-lock.lock")), Some(22));
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/index/index.crates.io.lock")),
            Some(24)
        );
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/crate/serde-1.0.229.lock")),
            Some(15)
        );
        // The inherited ranks still map.
        assert_eq!(lock_rank(Path::new("/x/state/roots.lock")), Some(20));
        assert_eq!(lock_rank(Path::new("/x/state/registry.lock")), Some(25));
        assert_eq!(lock_rank(Path::new("/x/cas/locks/ab/abcdef")), Some(50));
        assert_eq!(lock_rank(Path::new("/x/cas/packs/p0.lock")), Some(60));
        // A path outside the table has no rank.
        assert_eq!(lock_rank(Path::new("/x/run/doctor.lock")), None);
    }

    #[test]
    fn test_lock_rank_mapping_bridge() {
        let vendor = "/x/build/vendor/locks/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(vendor)), Some(21));
        let build = "/x/build/cargo/locks/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(build)), Some(27));
        assert_eq!(
            lock_rank(Path::new("/x/build/vendor/crates.lock")),
            Some(16)
        );
        assert_eq!(lock_rank(Path::new("/x/build/crates.lock")), None);
        // Neither pattern leaks into a neighbour directory.
        assert_eq!(lock_rank(Path::new("/x/build/vendor/used/abc")), None);
        assert_eq!(lock_rank(Path::new("/x/build/cargo/owners/a.lock")), None);
        // The lockfile and registry mappings are unchanged.
        assert_eq!(lock_rank(Path::new("/x/state/xqua-lock.lock")), Some(22));
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/index/index.crates.io.lock")),
            Some(24)
        );
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/crate/serde-1.0.229.lock")),
            Some(15)
        );
        assert_eq!(lock_rank(Path::new("/x/state/roots.lock")), Some(20));
        assert_eq!(lock_rank(Path::new("/x/state/registry.lock")), Some(25));
        assert_eq!(lock_rank(Path::new("/x/build/actions/abc/lock")), Some(28));
        assert_eq!(lock_rank(Path::new("/x/run/slots/0.lock")), Some(35));
    }

    #[test]
    fn test_lock_rank_mapping_shared_store() {
        assert_eq!(
            lock_rank(Path::new("/x/build/shared/turnstile.lock")),
            Some(19)
        );
        assert_eq!(lock_rank(Path::new("/x/build/shared/store.lock")), Some(23));
        // Claims are unranked: try-only and inherited by the supervisor.
        let claim = "/x/build/shared/claims/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(claim)), None);
        // Neither name maps outside build/shared.
        assert_eq!(lock_rank(Path::new("/x/build/store.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/shared/turnstile.lock")), None);
        // Earlier mappings are unchanged.
        assert_eq!(lock_rank(Path::new("/x/state/roots.lock")), Some(20));
        let vendor = "/x/build/vendor/locks/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(vendor)), Some(21));
        assert_eq!(lock_rank(Path::new("/x/state/xqua-lock.lock")), Some(22));
        assert_eq!(
            lock_rank(Path::new("/x/build/engine/locks/0123456789abcdef.lock")),
            Some(26)
        );
        assert_eq!(lock_rank(Path::new("/x/build/actions/abc/lock")), Some(28));
        assert_eq!(lock_rank(Path::new("/x/run/slots/0.lock")), Some(35));
    }

    #[test]
    fn test_flock_excludes_on_this_filesystem() {
        let dir = xqua_test_support::scratch("flock-probe");
        let probe = dir.join("flock.probe");
        assert!(super::flock_excludes(&probe).expect("probe"));
        // The probe leaves the lock free.
        let held = super::try_lock(&probe, crate::seam::LockMode::Exclusive).expect("try");
        assert!(held.is_some());
        drop(held);
    }

    #[test]
    fn test_lock_rank_mapping_engine() {
        let engine = "/x/build/engine/locks/0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(engine)), Some(26));
        // Neither neighbour directory maps.
        assert_eq!(lock_rank(Path::new("/x/build/engine/owners/a.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/build/engine/dirs/a.lock")), None);
        // The lockfile, registry, and bridge mappings are unchanged.
        let vendor = "/x/build/vendor/locks/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(vendor)), Some(21));
        let build = "/x/build/cargo/locks/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(build)), Some(27));
        assert_eq!(lock_rank(Path::new("/x/state/xqua-lock.lock")), Some(22));
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/index/index.crates.io.lock")),
            Some(24)
        );
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/crate/serde-1.0.229.lock")),
            Some(15)
        );
        assert_eq!(lock_rank(Path::new("/x/state/roots.lock")), Some(20));
        assert_eq!(lock_rank(Path::new("/x/state/registry.lock")), Some(25));
        assert_eq!(lock_rank(Path::new("/x/build/actions/abc/lock")), Some(28));
        assert_eq!(lock_rank(Path::new("/x/run/slots/0.lock")), Some(35));
    }

    #[test]
    fn test_lock_rank_mapping_intel() {
        assert_eq!(lock_rank(Path::new("/x/intel/locks/gc.lock")), Some(31));
        assert_eq!(lock_rank(Path::new("/x/intel/locks/00.lock")), Some(32));
        assert_eq!(lock_rank(Path::new("/x/intel/locks/0a.lock")), Some(32));
        assert_eq!(lock_rank(Path::new("/x/intel/locks/ff.lock")), Some(32));
        // Non-hex, uppercase, wrong length, or neighbour directories must not map.
        assert_eq!(lock_rank(Path::new("/x/intel/locks/0A.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/locks/0.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/locks/0ab.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/locks/other.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/locks/0a")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/commits/0a.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/intel/used/gc.lock")), None);
    }

    #[test]
    fn test_lock_rank_order_intel_gc_and_shard() {
        let dir = xqua_test_support::scratch("intel-lock-order");
        let gc = dir.join("intel/locks/gc.lock");
        let shard = dir.join("intel/locks/0a.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 31 -> 32 succeeds.
        let g31 = super::lock_with(&fs, &gc, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 31");
        let g32 = super::try_lock_with(&fs, &shard, crate::seam::LockMode::Exclusive)
            .expect("rank 32 after 31")
            .expect("uncontended");
        drop(g32);
        drop(g31);

        // Descending 32 -> 31 fails with lock.order (exit 4).
        let g32 = super::lock_with(&fs, &shard, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 32");
        let err = super::try_lock_with(&fs, &gc, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 31 after 32 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g32);
    }

    #[test]
    fn test_lock_rank_mapping_loops() {
        assert_eq!(lock_rank(Path::new("/x/loops/locks/store.lock")), Some(33));
        assert_eq!(lock_rank(Path::new("/x/loops/locks/00.lock")), Some(34));
        assert_eq!(lock_rank(Path::new("/x/loops/locks/0a.lock")), Some(34));
        assert_eq!(lock_rank(Path::new("/x/loops/locks/ff.lock")), Some(34));
        // Non-hex, uppercase, wrong length, or neighbour directories must not map.
        assert_eq!(lock_rank(Path::new("/x/loops/locks/0A.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/locks/0.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/locks/0ab.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/locks/other.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/locks/0a")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/packs/0a.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/loops/staging/store.lock")), None);
    }

    #[test]
    fn test_lock_rank_order_loops_store_and_shard() {
        let dir = xqua_test_support::scratch("loops-lock-order");
        let store = dir.join("loops/locks/store.lock");
        let shard = dir.join("loops/locks/0a.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 33 -> 34 succeeds.
        let g33 = super::lock_with(&fs, &store, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 33");
        let g34 = super::try_lock_with(&fs, &shard, crate::seam::LockMode::Exclusive)
            .expect("rank 34 after 33")
            .expect("uncontended");
        drop(g34);
        drop(g33);

        // Descending 34 -> 33 fails with lock.order (exit 4).
        let g34 = super::lock_with(&fs, &shard, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 34");
        let err = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 33 after 34 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g34);
    }

    #[test]
    fn test_lock_rank_mapping_fetch_publish() {
        assert_eq!(
            lock_rank(Path::new("/x/state/roots-publish.lock")),
            Some(29)
        );
        assert_eq!(
            lock_rank(Path::new(
                "/x/registry/locks/root/fetch-0123456789abcdef.lock"
            )),
            Some(40)
        );
        // Neighbours and bare directory paths must not map.
        assert_eq!(
            lock_rank(Path::new("/x/state/roots-publish-extra.lock")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/roots-publish.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/registry/locks/root")), None);
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/other/fetch-0123.lock")),
            None
        );
    }

    #[test]
    fn test_lock_rank_mapping_and_order_test_quarantine() {
        assert_eq!(
            lock_rank(Path::new("/x/state/test-quarantine/0123456789abcdef.lock")),
            Some(37)
        );
        assert_eq!(
            lock_rank(Path::new("/x/state/test-quarantine/0123456789abcdef.json")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/state/test-quarantine/.lock")), None);
        assert_eq!(
            lock_rank(Path::new("/x/other/test-quarantine/abc.lock")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/state/test-quarantine")), None);

        let dir = xqua_test_support::scratch("quarantine-lock-order");
        let slot = dir.join("run/slots/0.lock");
        let quarantine = dir.join("state/test-quarantine/ws01.lock");
        let root_lock = dir.join("registry/locks/root/fetch.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 35 -> 37 -> 40 succeeds.
        let g35 = super::lock_with(&fs, &slot, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 35");
        let g37 = super::try_lock_with(&fs, &quarantine, crate::seam::LockMode::Exclusive)
            .expect("rank 37 after 35")
            .expect("uncontended");
        let g40 = super::try_lock_with(&fs, &root_lock, crate::seam::LockMode::Exclusive)
            .expect("rank 40 after 37")
            .expect("uncontended");
        drop(g40);
        drop(g37);
        drop(g35);

        // Descending 37 -> 35 fails with lock.order.
        let g37 = super::lock_with(
            &fs,
            &quarantine,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 37");
        let err = super::try_lock_with(&fs, &slot, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 35 after 37 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g37);

        // Descending 40 -> 37 fails with lock.order.
        let g40 = super::lock_with(
            &fs,
            &root_lock,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 40");
        let err = super::try_lock_with(&fs, &quarantine, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 37 after 40 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g40);
    }

    #[test]
    fn test_lock_rank_mapping_and_order_prove() {
        assert_eq!(
            lock_rank(Path::new("/x/prove/locks/0123456789abcdef.lock")),
            Some(18)
        );
        assert_eq!(
            lock_rank(Path::new("/x/prove/locks/0123456789abcdef.json")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/prove/locks/.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/other/locks/abc.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/prove/locks")), None);

        let dir = xqua_test_support::scratch("prove-lock-order");
        let krate = dir.join("registry/locks/crate/serde-1.0.0.lock");
        let prove = dir.join("prove/locks/ws01.lock");
        let turnstile = dir.join("build/shared/turnstile.lock");
        let roots = dir.join("state/roots.lock");
        let cas_obj = dir.join("cas/locks/ab/abcdef");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 15 -> 18 -> 19 -> 20 succeeds.
        let g15 = super::lock_with(&fs, &krate, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 15");
        let g18 = super::try_lock_with(&fs, &prove, crate::seam::LockMode::Exclusive)
            .expect("rank 18 after 15")
            .expect("uncontended");
        let g19 = super::try_lock_with(&fs, &turnstile, crate::seam::LockMode::Shared)
            .expect("rank 19 after 18")
            .expect("uncontended");
        let g20 = super::try_lock_with(&fs, &roots, crate::seam::LockMode::Exclusive)
            .expect("rank 20 after 19")
            .expect("uncontended");
        drop(g20);
        drop(g19);
        drop(g18);
        drop(g15);

        // Corpus/formal commit chain: 18 -> 50 (drop 50) -> 20 (drop 20) -> drop 18.
        let g18 = super::lock_with(&fs, &prove, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 18");
        let g50 = super::try_lock_with(&fs, &cas_obj, crate::seam::LockMode::Exclusive)
            .expect("rank 50 after 18")
            .expect("uncontended");
        drop(g50);
        let g20 = super::try_lock_with(&fs, &roots, crate::seam::LockMode::Exclusive)
            .expect("rank 20 after 18")
            .expect("uncontended");
        drop(g20);
        drop(g18);

        // Descending 18 -> 15 fails with lock.order (exit 4).
        let g18 = super::lock_with(&fs, &prove, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 18");
        let err = super::try_lock_with(&fs, &krate, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 15 after 18 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g18);

        // Descending 19 -> 18 fails with lock.order (exit 4).
        let g19 = super::lock_with(&fs, &turnstile, crate::seam::LockMode::Shared, None, &clock)
            .expect("rank 19");
        let err = super::try_lock_with(&fs, &prove, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 18 after 19 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g19);

        // Descending 20 -> 18 fails with lock.order (exit 4).
        let g20 = super::lock_with(&fs, &roots, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 20");
        let err = super::try_lock_with(&fs, &prove, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 18 after 20 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g20);
    }

    #[test]
    fn test_lock_rank_mapping_and_order_shim() {
        assert_eq!(lock_rank(Path::new("/x/state/shim.lock")), Some(38));
        assert_eq!(lock_rank(Path::new("/x/state/shim.json")), None);
        assert_eq!(lock_rank(Path::new("/x/state/shim-extra.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/other/shim.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/shim.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/state/shim")), None);

        let dir = xqua_test_support::scratch("shim-lock-order");
        let quarantine = dir.join("state/test-quarantine/ws01.lock");
        let shim = dir.join("state/shim.lock");
        let root_lock = dir.join("registry/locks/root/fetch.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 37 -> 38 -> 40 succeeds.
        let g37 = super::lock_with(
            &fs,
            &quarantine,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 37");
        let g38 = super::try_lock_with(&fs, &shim, crate::seam::LockMode::Exclusive)
            .expect("rank 38 after 37")
            .expect("uncontended");
        let g40 = super::try_lock_with(&fs, &root_lock, crate::seam::LockMode::Exclusive)
            .expect("rank 40 after 38")
            .expect("uncontended");
        drop(g40);
        drop(g38);
        drop(g37);

        // Descending 38 -> 37 fails with lock.order (exit 4).
        let g38 = super::lock_with(&fs, &shim, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 38");
        let err = super::try_lock_with(&fs, &quarantine, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 37 after 38 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g38);

        // Descending 40 -> 38 fails with lock.order (exit 4).
        let g40 = super::lock_with(
            &fs,
            &root_lock,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 40");
        let err = super::try_lock_with(&fs, &shim, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 38 after 40 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g40);
    }

    #[test]
    fn test_lock_rank_mapping_and_order_js() {
        assert_eq!(
            lock_rank(Path::new("/x/build/js/nm/locks/0123456789abcdef.lock")),
            Some(21)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/js/store/locks/0123456789abcdef.lock")),
            Some(23)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/js/locks/0123456789abcdef.lock")),
            Some(26)
        );

        // Neighbours, missing/empty stems, and wrong extensions must not map.
        for unranked in [
            "/x/build/js/nm/locks/.lock",
            "/x/build/js/nm/locks/abc.json",
            "/x/build/js/nm/locks",
            "/x/build/js/nm/abc.lock",
            "/x/build/js/store/locks/.lock",
            "/x/build/js/store/locks/abc.json",
            "/x/build/js/store/abc.lock",
            "/x/build/js/locks/.lock",
            "/x/build/js/locks/abc.json",
            "/x/build/js/locks",
            "/x/build/js/dirs/abc.lock",
            "/x/build/js/owners/abc.lock",
            "/x/build/js/tmp/abc.lock",
        ] {
            assert_eq!(lock_rank(Path::new(unranked)), None, "{unranked}");
        }

        // Existing registry and lockfile ranks remain unchanged.
        assert_eq!(
            lock_rank(Path::new(
                "/x/registry/locks/crate/npm-0123456789abcdef.lock"
            )),
            Some(15)
        );
        assert_eq!(lock_rank(Path::new("/x/state/xqua-lock.lock")), Some(22));
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/index/registry.npmjs.org.lock")),
            Some(24)
        );
        assert_eq!(
            lock_rank(Path::new("/x/registry/locks/root/fetch-npm-0123.lock")),
            Some(40)
        );

        let dir = xqua_test_support::scratch("js-lock-order");
        let nm = dir.join("build/js/nm/locks/nm01.lock");
        let xqua_lock = dir.join("state/xqua-lock.lock");
        let store = dir.join("build/js/store/locks/pkg01.lock");
        let index = dir.join("registry/locks/index/registry.npmjs.org.lock");
        let js_build = dir.join("build/js/locks/ws01.lock");
        let action = dir.join("build/actions/act01/lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 21 -> 23 -> 26 -> 28 succeeds.
        let g21 = super::lock_with(&fs, &nm, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 21");
        let g23 = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .expect("rank 23 after 21")
            .expect("uncontended");
        let g26 = super::try_lock_with(&fs, &js_build, crate::seam::LockMode::Exclusive)
            .expect("rank 26 after 23")
            .expect("uncontended");
        let g28 = super::try_lock_with(&fs, &action, crate::seam::LockMode::Exclusive)
            .expect("rank 28 after 26")
            .expect("uncontended");
        drop(g28);
        drop(g26);
        drop(g23);
        drop(g21);

        // Ascending across neighbors 21 -> 22 -> 23 -> 24 -> 26 succeeds.
        let g21 = super::lock_with(&fs, &nm, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 21");
        let g22 = super::try_lock_with(&fs, &xqua_lock, crate::seam::LockMode::Exclusive)
            .expect("rank 22 after 21")
            .expect("uncontended");
        let g23 = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .expect("rank 23 after 22")
            .expect("uncontended");
        let g24 = super::try_lock_with(&fs, &index, crate::seam::LockMode::Exclusive)
            .expect("rank 24 after 23")
            .expect("uncontended");
        let g26 = super::try_lock_with(&fs, &js_build, crate::seam::LockMode::Exclusive)
            .expect("rank 26 after 24")
            .expect("uncontended");
        drop(g26);
        drop(g24);
        drop(g23);
        drop(g22);
        drop(g21);

        // Descending 23 -> 21 fails with lock.order (exit 4).
        let g23 = super::lock_with(&fs, &store, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 23");
        let err = super::try_lock_with(&fs, &nm, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 21 after 23 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g23);

        // Descending 26 -> 23 fails with lock.order (exit 4).
        let g26 = super::lock_with(
            &fs,
            &js_build,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 26");
        let err = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 23 after 26 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g26);

        // Descending 24 -> 23 fails with lock.order (exit 4).
        let g24 = super::lock_with(&fs, &index, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 24");
        let err = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 23 after 24 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g24);
    }

    #[test]
    fn test_lock_rank_mapping_py() {
        assert_eq!(
            lock_rank(Path::new("/x/build/py/envs/locks/0123456789abcdef.lock")),
            Some(21)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/py/store/locks/0123456789abcdef.lock")),
            Some(23)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/py/locks/0123456789abcdef.lock")),
            Some(26)
        );
        for unranked in [
            "/x/build/py/envs/locks/.lock",
            "/x/build/py/envs/locks/abc.json",
            "/x/build/py/store/locks/.lock",
            "/x/build/py/locks/.lock",
            "/x/build/py/locks",
            "/x/build/py/dirs/abc.lock",
            "/x/build/py/envs/abc.lock",
            "/x/build/py/store/abc.lock",
        ] {
            assert_eq!(lock_rank(Path::new(unranked)), None, "{unranked}");
        }

        let dir = xqua_test_support::scratch("py-lock-order");
        let env = dir.join("build/py/envs/locks/env01.lock");
        let store = dir.join("build/py/store/locks/pkg01.lock");
        let py_build = dir.join("build/py/locks/ws01.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        let g21 = super::lock_with(&fs, &env, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 21");
        let g23 = super::try_lock_with(&fs, &store, crate::seam::LockMode::Exclusive)
            .expect("rank 23 after 21")
            .expect("uncontended");
        let g26 = super::try_lock_with(&fs, &py_build, crate::seam::LockMode::Exclusive)
            .expect("rank 26 after 23")
            .expect("uncontended");
        drop(g26);
        drop(g23);
        drop(g21);

        let g26 = super::lock_with(
            &fs,
            &py_build,
            crate::seam::LockMode::Exclusive,
            None,
            &clock,
        )
        .expect("rank 26");
        let err = super::try_lock_with(&fs, &env, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 21 after 26 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g26);
    }

    #[test]
    fn test_lock_rank_mapping_go() {
        assert_eq!(
            lock_rank(Path::new(
                "/x/build/go/modcache/locks/0123456789abcdef.lock"
            )),
            Some(21)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/go/store/locks/0123456789abcdef.lock")),
            Some(23)
        );
        assert_eq!(
            lock_rank(Path::new("/x/build/go/locks/0123456789abcdef.lock")),
            Some(26)
        );
        for unranked in [
            "/x/build/go/modcache/locks/.lock",
            "/x/build/go/store/locks/.lock",
            "/x/build/go/locks/.lock",
            "/x/build/go/dirs/abc.lock",
            "/x/build/go/modcache/abc.lock",
            "/x/build/go/store/abc.lock",
        ] {
            assert_eq!(lock_rank(Path::new(unranked)), None, "{unranked}");
        }
    }

    #[test]
    fn test_lock_rank_mapping_leases() {
        let lease = "/x/state/leases/0123456789abcdef0123456789abcdef.lock";
        assert_eq!(lock_rank(Path::new(lease)), Some(75));
        // Uppercase, wrong length, wrong extension, or neighbour directories must not map.
        for unranked in [
            "/x/state/leases/0123456789ABCDEF0123456789abcdef.lock",
            "/x/state/leases/0123456789abcdef0123456789abcde.lock",
            "/x/state/leases/0123456789abcdef0123456789abcdef0.lock",
            "/x/state/leases/0123456789abcdef0123456789abcdef.json",
            "/x/state/leases/.lock",
            "/x/state/leases",
            "/x/other/leases/0123456789abcdef0123456789abcdef.lock",
            "/x/leases/0123456789abcdef0123456789abcdef.lock",
        ] {
            assert_eq!(lock_rank(Path::new(unranked)), None, "{unranked}");
        }
        // The session lock keeps rank 70.
        assert_eq!(
            lock_rank(Path::new("/x/sessions/0123456789abcdef/.lock")),
            Some(70)
        );
    }

    #[test]
    fn test_queue_multi_lock_rank_74() {
        assert_eq!(
            lock_rank(Path::new("/x/state/leases/queue-multi.lock")),
            Some(74)
        );
        for unranked in [
            "/x/state/leases/queue-multi.json",
            "/x/other/leases/queue-multi.lock",
            "/x/leases/queue-multi.lock",
            "/x/state/leases/foo.lock",
        ] {
            assert_eq!(lock_rank(Path::new(unranked)), None, "{unranked}");
        }
        assert_eq!(
            lock_rank(Path::new(
                "/x/state/leases/0123456789abcdef0123456789abcdef.lock"
            )),
            Some(75)
        );
    }

    #[test]
    fn test_bridge_workspace_lock_rank_17() {
        assert_eq!(
            lock_rank(Path::new(
                "/x/bridge-workspaces/locks/0123456789abcdef.lock"
            )),
            Some(17)
        );
        assert_eq!(
            lock_rank(Path::new("/x/bridge-workspaces/locks/.lock")),
            None
        );
        assert_eq!(
            lock_rank(Path::new("/x/bridge-workspaces/locks/abc.json")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/bridge-workspaces/abc.lock")), None);
        assert_eq!(
            lock_rank(Path::new("/x/bridge-workspaces/work/abc.lock")),
            None
        );
        assert_eq!(lock_rank(Path::new("/x/other/locks/abc.lock")), None);
        assert_eq!(lock_rank(Path::new("/x/bridge-workspaces/locks")), None);
        // Rank 18 stays on prove locks and still sorts after 17.
        assert_eq!(
            lock_rank(Path::new("/x/prove/locks/0123456789abcdef.lock")),
            Some(18)
        );

        let dir = xqua_test_support::scratch("bridge-ws-lock-order");
        let krate = dir.join("registry/locks/crate/serde-1.0.0.lock");
        let bridge = dir.join("bridge-workspaces/locks/ws01.lock");
        let prove = dir.join("prove/locks/ws01.lock");
        let roots = dir.join("state/roots.lock");
        let fs = crate::RealFs;
        let clock = crate::RealClock;

        // Ascending 15 -> 17 -> 18 -> 20 succeeds.
        let g15 = super::lock_with(&fs, &krate, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 15");
        let g17 = super::try_lock_with(&fs, &bridge, crate::seam::LockMode::Exclusive)
            .expect("rank 17 after 15")
            .expect("uncontended");
        let g18 = super::try_lock_with(&fs, &prove, crate::seam::LockMode::Exclusive)
            .expect("rank 18 after 17")
            .expect("uncontended");
        let g20 = super::try_lock_with(&fs, &roots, crate::seam::LockMode::Exclusive)
            .expect("rank 20 after 18")
            .expect("uncontended");
        drop(g20);
        drop(g18);
        drop(g17);
        drop(g15);

        // Corpus chain from a bridge workspace: 17 -> 20.
        let g17 = super::lock_with(&fs, &bridge, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 17");
        let g20 = super::try_lock_with(&fs, &roots, crate::seam::LockMode::Exclusive)
            .expect("rank 20 after 17")
            .expect("uncontended");
        drop(g20);
        drop(g17);

        // Descending 18 -> 17 fails with lock.order (exit 4).
        let g18 = super::lock_with(&fs, &prove, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 18");
        let err = super::try_lock_with(&fs, &bridge, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 17 after 18 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g18);

        // Descending 17 -> 15 fails with lock.order (exit 4).
        let g17 = super::lock_with(&fs, &bridge, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 17");
        let err = super::try_lock_with(&fs, &krate, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 15 after 17 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g17);

        // Descending 20 -> 17 fails with lock.order (exit 4).
        let g20 = super::lock_with(&fs, &roots, crate::seam::LockMode::Exclusive, None, &clock)
            .expect("rank 20");
        let err = super::try_lock_with(&fs, &bridge, crate::seam::LockMode::Exclusive)
            .err()
            .expect("rank 17 after 20 must fail");
        assert_eq!(err.code, "lock.order");
        assert_eq!(err.exit, crate::EXIT_INVARIANT);
        drop(g20);
    }
}
