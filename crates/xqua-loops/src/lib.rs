#![forbid(unsafe_code)]
//! Deterministic, pure-Rust, content-addressed loop pack store (`<home>/loops/`)
//! and workspace agent-projection engine (`xqua loops`, `xqua agents sync`).
//!
//! ceiling: local path install only and no automatic pack eviction,
//! revisit: when remote loop registries and loops prune ship.

pub mod budget;
pub mod frontmatter;
pub mod model;
pub mod pack;
pub mod store;
pub mod sync;
pub mod workspace_cfg;

pub use model::{
    AgentsMdMode, BudgetBytes, BudgetCategory, BudgetOverrides, BudgetViolation, ByteBudgets,
    DriftEntry, DriftKind, FileManifestEntry, IndexPackEntry, InstallCounts, InstallReport,
    ListPackItem, ListReport, LoopsIndex, MAX_CONFIGURABLE_BUDGET, MAX_DIR_DEPTH, MAX_INDEX_BYTES,
    MAX_PACK_FILES, MAX_SINGLE_FILE_BYTES, PACK_HASH_DOMAIN, PackHash, PackManifest, PackName,
    ProjectionTarget, RelPosixPath, RuleTrigger, SyncReport, ToolsProfile, VerifyPackResult,
    VerifyReport,
};
pub use store::{InstallRequest, VerifyRequest, install, list, verify};
pub use sync::{SyncRequest, sync_agents};
