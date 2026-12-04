//! Directory links (symlink on Unix, symlink or junction on Windows).

use std::{io, path::Path};

use crate::sharing::DirLink;

/// Create a directory link at `dst` pointing at `src`, returning the realized
/// kind.
pub fn dir_link(src: &Path, dst: &Path) -> io::Result<DirLink> {
    crate::sys::dir_link(src, dst)?;
    if cfg!(windows) {
        Ok(DirLink::Junction)
    } else {
        Ok(DirLink::Symlink)
    }
}
