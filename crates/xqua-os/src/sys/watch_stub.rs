//! Unsupported-platform watcher stub and non-Unix/non-Windows fallbacks.

use std::{io, path::Path, time::Duration};

use crate::{
    Error, Result,
    watch::{RescanReason, WatchEvent, WatchEventQueue, WatchOptions, WatchRootId},
};

pub fn backend_name() -> &'static str {
    "unsupported"
}

pub fn file_nlink(_path: &Path) -> io::Result<Option<u64>> {
    Ok(None)
}

pub fn reflink_new(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink_new is unsupported on this platform",
    ))
}

pub struct OsWatchBackend {
    events: WatchEventQueue,
}

impl OsWatchBackend {
    pub fn new() -> Self {
        Self {
            events: WatchEventQueue::new(),
        }
    }

    pub fn add_root(&self, id: WatchRootId, _root: &Path, _opts: &WatchOptions) -> Result<()> {
        self.events.push(WatchEvent::Rescan {
            root: id,
            reason: RescanReason::Unsupported,
        });
        Err(Error::operational(
            RescanReason::Unsupported.error_code(),
            "native file watching is unsupported on this platform",
        ))
    }

    pub fn remove_root(&self, _id: WatchRootId) {}

    pub fn drain_events(&self) -> Vec<WatchEvent> {
        self.events.drain()
    }

    pub fn wait_events(&self, timeout: Duration) -> Vec<WatchEvent> {
        self.events.wait(timeout)
    }

    pub fn notify_shutdown(&self) {
        self.events.notify_shutdown();
    }

    pub fn join(&self) {}
}
