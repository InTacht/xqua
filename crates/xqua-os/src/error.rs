//! One error type for every xqua library, carrying a stable code and exit code.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, ErrorKind},
};

/// Success exit code.
pub const EXIT_OK: i32 = 0;
/// Usage or user error.
pub const EXIT_USAGE: i32 = 1;
/// Operational failure (I/O, lock timeout, failed command).
pub const EXIT_OPERATIONAL: i32 = 2;
/// Home refusal (unresolved, relative, temp, network filesystem, version ahead).
pub const EXIT_HOME: i32 = 3;
/// Invariant violation (corruption, self approval, chain break, partial landing).
pub const EXIT_INVARIANT: i32 = 4;

/// A stable failure code plus a human message and the exit code it maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Stable dotted code, for example `home.network_fs`.
    pub code: String,
    /// Human readable message. Never parsed by callers.
    pub message: String,
    /// Process exit code this failure maps to.
    pub exit: i32,
    /// Structured lists for JSON `error.detail`. Empty stays `{}`.
    pub detail: BTreeMap<String, Vec<String>>,
}

impl Error {
    /// Build an error with an explicit exit code.
    pub fn new(code: impl Into<String>, exit: i32, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            exit,
            detail: BTreeMap::new(),
        }
    }

    /// Attach one string list under `error.detail.<key>`.
    pub fn with_detail_list(mut self, key: impl Into<String>, values: Vec<String>) -> Self {
        self.detail.insert(key.into(), values);
        self
    }

    /// Usage or user error, exit 1.
    pub fn usage(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, EXIT_USAGE, message)
    }

    /// Operational failure, exit 2.
    pub fn operational(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, EXIT_OPERATIONAL, message)
    }

    /// Home refusal, exit 3.
    pub fn home(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, EXIT_HOME, message)
    }

    /// Invariant violation, exit 4.
    pub fn invariant(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, EXIT_INVARIANT, message)
    }

    /// Wrap an I/O failure as an operational failure with a stable code.
    pub fn from_io(code: impl Into<String>, error: io::Error) -> Self {
        Self::operational(code, error.to_string())
    }

    /// Map a failpoint fault to the error the operation returns.
    pub fn from_fault(fault: crate::seam::Fault) -> Self {
        match fault {
            crate::seam::Fault::Crash => {
                Self::invariant("os.failpoint_crash", "failpoint requested a crash")
            }
            crate::seam::Fault::Io(kind) => {
                Self::operational("os.failpoint_io", io::Error::from(kind).to_string())
            }
        }
    }

    /// Return true when this error is a lock timeout.
    pub fn is_lock_timeout(&self) -> bool {
        self.code == "lock.timeout"
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        let code = match value.kind() {
            ErrorKind::NotFound => "io.not_found",
            ErrorKind::PermissionDenied => "io.permission_denied",
            _ => "io.failure",
        };
        Self::from_io(code, value)
    }
}

/// Result alias used by every xqua library.
pub type Result<T> = std::result::Result<T, Error>;
