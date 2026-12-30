#![forbid(unsafe_code)]
//! The xqua content-addressed store.
//!
//! One hash function and one canonical JSON encoder produce every id. Blobs and
//! trees publish through a lock-held temp-and-rename protocol; small records
//! live in packs; roots protect keys from GC.

pub mod hash;

mod cas;
pub mod journal;
mod keys;
pub mod slab;

pub use cas::{
    Cas, Confirmed, GcReport, Notice, PACK_HEADER_BYTES, RootConfirm, RootsGuard, VerifyReport,
    validate_crate_entry_path, validate_tree_entry_path, validate_tree_manifest,
};
pub use hash::canonical_json;
pub use journal::Journal;
pub use keys::{BlobKey, PackId, RootId, TreeHash};
