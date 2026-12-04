use std::{
    fmt,
    io::{self, ErrorKind},
};

/// Linux errno newtype. `InvalidInput` and `InvalidData` both collapse to `EINVAL`.
/// The reverse map sends `EINVAL` to `ErrorKind::InvalidInput` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimErrno(pub i32);

impl SimErrno {
    pub const EPERM: Self = Self(1);
    pub const ENOENT: Self = Self(2);
    pub const EINTR: Self = Self(4);
    pub const EIO: Self = Self(5);
    pub const EBADF: Self = Self(9);
    pub const EAGAIN: Self = Self(11);
    pub const ENOMEM: Self = Self(12);
    pub const EACCES: Self = Self(13);
    pub const EEXIST: Self = Self(17);
    pub const ENOTDIR: Self = Self(20);
    pub const EISDIR: Self = Self(21);
    pub const EINVAL: Self = Self(22);
    pub const EMFILE: Self = Self(24);
    pub const ENOSPC: Self = Self(28);
    pub const EPIPE: Self = Self(32);
    pub const EADDRINUSE: Self = Self(98);
    pub const EADDRNOTAVAIL: Self = Self(99);
    pub const ENETUNREACH: Self = Self(101);
    pub const ECONNABORTED: Self = Self(103);
    pub const ECONNRESET: Self = Self(104);
    pub const ENOBUFS: Self = Self(105);
    pub const EISCONN: Self = Self(106);
    pub const ENOTCONN: Self = Self(107);
    pub const ETIMEDOUT: Self = Self(110);
    pub const ECONNREFUSED: Self = Self(111);
    pub const EHOSTUNREACH: Self = Self(113);
    pub const ECANCELED: Self = Self(125);

    fn name(self) -> &'static str {
        match self.0 {
            1 => "EPERM",
            2 => "ENOENT",
            4 => "EINTR",
            5 => "EIO",
            9 => "EBADF",
            11 => "EAGAIN",
            12 => "ENOMEM",
            13 => "EACCES",
            17 => "EEXIST",
            20 => "ENOTDIR",
            21 => "EISDIR",
            22 => "EINVAL",
            24 => "EMFILE",
            28 => "ENOSPC",
            32 => "EPIPE",
            98 => "EADDRINUSE",
            99 => "EADDRNOTAVAIL",
            101 => "ENETUNREACH",
            103 => "ECONNABORTED",
            104 => "ECONNRESET",
            105 => "ENOBUFS",
            106 => "EISCONN",
            107 => "ENOTCONN",
            110 => "ETIMEDOUT",
            111 => "ECONNREFUSED",
            113 => "EHOSTUNREACH",
            125 => "ECANCELED",
            _ => "ERRNO",
        }
    }
}

impl fmt::Display for SimErrno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.0)
    }
}

impl std::error::Error for SimErrno {}

impl From<io::Error> for SimErrno {
    fn from(err: io::Error) -> Self {
        if err.kind() == ErrorKind::Other && err.to_string().contains("node quota exceeded") {
            return Self::ENOSPC;
        }
        match err.kind() {
            ErrorKind::NotFound => Self::ENOENT,
            ErrorKind::PermissionDenied => Self::EACCES,
            ErrorKind::AlreadyExists => Self::EEXIST,
            ErrorKind::WouldBlock => Self::EAGAIN,
            ErrorKind::InvalidInput | ErrorKind::InvalidData => Self::EINVAL,
            ErrorKind::TimedOut => Self::ETIMEDOUT,
            ErrorKind::Interrupted => Self::EINTR,
            ErrorKind::BrokenPipe => Self::EPIPE,
            ErrorKind::ConnectionRefused => Self::ECONNREFUSED,
            ErrorKind::ConnectionReset => Self::ECONNRESET,
            ErrorKind::ConnectionAborted => Self::ECONNABORTED,
            ErrorKind::NotConnected => Self::ENOTCONN,
            ErrorKind::AddrInUse => Self::EADDRINUSE,
            ErrorKind::AddrNotAvailable => Self::EADDRNOTAVAIL,
            ErrorKind::HostUnreachable => Self::EHOSTUNREACH,
            ErrorKind::NetworkUnreachable => Self::ENETUNREACH,
            ErrorKind::OutOfMemory => Self::ENOMEM,
            ErrorKind::IsADirectory => Self::EISDIR,
            ErrorKind::NotADirectory => Self::ENOTDIR,
            _ => Self::EIO,
        }
    }
}

impl From<SimErrno> for io::Error {
    fn from(err: SimErrno) -> Self {
        let kind = match err {
            SimErrno::ENOENT => ErrorKind::NotFound,
            SimErrno::EACCES | SimErrno::EPERM => ErrorKind::PermissionDenied,
            SimErrno::EEXIST => ErrorKind::AlreadyExists,
            SimErrno::EAGAIN => ErrorKind::WouldBlock,
            SimErrno::EINVAL => ErrorKind::InvalidInput,
            SimErrno::ETIMEDOUT => ErrorKind::TimedOut,
            SimErrno::EINTR => ErrorKind::Interrupted,
            SimErrno::EPIPE => ErrorKind::BrokenPipe,
            SimErrno::ECONNREFUSED => ErrorKind::ConnectionRefused,
            SimErrno::ECONNRESET => ErrorKind::ConnectionReset,
            SimErrno::ECONNABORTED => ErrorKind::ConnectionAborted,
            SimErrno::ENOTCONN => ErrorKind::NotConnected,
            SimErrno::EADDRINUSE => ErrorKind::AddrInUse,
            SimErrno::EADDRNOTAVAIL => ErrorKind::AddrNotAvailable,
            SimErrno::EHOSTUNREACH => ErrorKind::HostUnreachable,
            SimErrno::ENETUNREACH => ErrorKind::NetworkUnreachable,
            SimErrno::ENOMEM => ErrorKind::OutOfMemory,
            SimErrno::EISDIR => ErrorKind::IsADirectory,
            SimErrno::ENOTDIR => ErrorKind::NotADirectory,
            SimErrno::ENOSPC => ErrorKind::Other,
            _ => ErrorKind::Other,
        };
        let message = if err == SimErrno::ENOSPC {
            "node quota exceeded"
        } else {
            err.name()
        };
        io::Error::new(kind, message)
    }
}
