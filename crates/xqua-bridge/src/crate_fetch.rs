//! `xqua fetch` writes the crate directories, so the first build after it finds
//! them, and mostly also their stat records.
//!
//! It does so as its last step. The directories need about as much space as the
//! sources in the CAS, and they are optional: written between the downloads, they
//! could take the space that another download still needs.

use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Error, Host, Result};

use crate::{
    Note,
    crate_dir::{CheckAs, CrateSet, crates_root, hold_repairing},
    crate_stat::Validity,
    gc::free_bytes,
};

/// Protect all crates of the lock with these bytes, write the missing ones, and
/// compare those that are old enough with the CAS. It waits for no other crate:
/// the next build finds those older and compares them. The calling thread holds
/// no lock.
pub fn write_crates(
    host: &Host<'_>,
    home: &Home,
    lock_bytes: &[u8],
    trees: &[LockedTree],
) -> (Vec<Note>, Result<()>) {
    write_crates_in(host, home, lock_bytes, trees, Validity::of_this_run())
}

pub(crate) fn write_crates_in(
    host: &Host<'_>,
    home: &Home,
    lock_bytes: &[u8],
    trees: &[LockedTree],
    validity: Option<Validity>,
) -> (Vec<Note>, Result<()>) {
    let vendor_id = crate::vendor_id(lock_bytes);
    let mut notes = Vec::new();
    let held = CrateSet::new(crates_root(home), trees).and_then(|set| {
        check_space(host, home, &set)?;
        hold_repairing(
            host,
            home,
            &Cas::new(home, host),
            (&vendor_id, trees, &set),
            (CheckAs::Fetch, validity),
            &mut notes,
        )
    });
    (notes, held.map(drop))
}

/// Refuse to write crates on a disk that is so full that a build would first
/// evict something. The rest of the space is for what the user does next.
///
/// ceiling: the size of the missing crates is not known here, so a large set can
/// still fill the disk, revisit: when a package record is read with its size
fn check_space(host: &Host<'_>, home: &Home, set: &CrateSet) -> Result<()> {
    let low = home.config(host)?.build_low_disk_bytes;
    let missing = || {
        set.iter()
            .any(|krate| host.fs.metadata(krate.top()).is_err())
    };
    match free_bytes(home) {
        Some(free) if free < low && missing() => Err(Error::operational(
            "build.disk_full",
            format!("{free} bytes free is under build.low_disk_bytes = {low}"),
        )),
        _ => Ok(()),
    }
}
