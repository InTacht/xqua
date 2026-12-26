//! The identity of the running boot. What the kernel holds in memory is only
//! lost by a crash of the machine, and that starts another boot.

use std::fmt;

/// One boot of the machine, as its kernel names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootId(u128);

impl BootId {
    /// Read a UUID, with at most one newline after it. `None` for any other
    /// text and for the UUID of zeros, which names no boot.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.strip_suffix('\n').unwrap_or(text).as_bytes();
        if text.len() != 36 {
            return None;
        }
        let mut id = 0u128;
        for (at, byte) in text.iter().enumerate() {
            if !matches!(at, 8 | 13 | 18 | 23) {
                id = id << 4 | u128::from(char::from(*byte).to_digit(16)?);
            } else if *byte != b'-' {
                return None;
            }
        }
        (id != 0).then_some(BootId(id))
    }
}

/// 32 lowercase hex.
impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

/// The boot this process runs in. `None` on Windows and where the kernel does
/// not tell.
pub fn boot_id() -> Option<BootId> {
    BootId::parse(&kernel_text()?)
}

#[cfg(target_os = "linux")]
fn kernel_text() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()
}

#[cfg(target_os = "macos")]
fn kernel_text() -> Option<String> {
    crate::sys::boot_session_uuid()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn kernel_text() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boot_id_parse() {
        let linux = BootId::parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n").expect("Linux");
        assert_eq!(linux.to_string(), "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let macos = BootId::parse("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0");
        assert_eq!(macos, Some(linux));
        for bad in [
            "",
            "\n",
            "00000000-0000-0000-0000-000000000000\n",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f\n",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0a",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n\n",
            " 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "0f1e2d3c4-b5a-6978-8796-a5b4c3d2e1f0",
            "0f1e2d3g-4b5a-6978-8796-a5b4c3d2e1f0",
            "+f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1\u{e9}",
        ] {
            assert_eq!(BootId::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn test_boot_id_is_stable() {
        assert_eq!(boot_id(), boot_id());
        #[cfg(target_os = "macos")]
        assert!(boot_id().is_some());
        #[cfg(target_os = "windows")]
        assert!(boot_id().is_none());
    }
}
