//! Short hashed store paths: `<home>/<kind>/<hex[0..2]>/<hex[2..4]>/<hex>`.

use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Build a short, sharded path for a hex key.
pub fn short_path(home: &Path, kind: &str, hex: &str) -> Result<PathBuf> {
    if hex.len() < 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::usage(
            "os.short_path",
            "short path needs at least four hex digits",
        ));
    }
    Ok(home.join(kind).join(&hex[0..2]).join(&hex[2..4]).join(hex))
}
