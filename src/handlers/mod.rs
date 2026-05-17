//! Per-syscall handlers — wire Phase 2 extractors to Phase 3 policy matcher.
//!
//! Each handler extracts syscall arguments from a [`SeccompNotif`], builds a
//! [`SyscallEvent`], evaluates it against the loaded policy, and returns the
//! resulting [`Action`].

pub mod bind;
pub mod connect;
pub mod dangerous;
pub mod execve;
pub mod execveat;
pub mod fchmodat;
pub mod listen;
pub mod monitored;
pub mod mount;
pub mod openat;
pub mod ptrace;
pub mod setsockopt;
pub mod socket;

use crate::inspect::sockaddr::SockAddr;
use std::fmt;

/// Error type for handler operations.
#[derive(Debug)]
pub enum HandlerError {
    /// Memory read failed (process exited, unmapped address, etc.).
    MemoryRead(std::io::Error),
    /// Sockaddr extraction failed (truncated, invalid family, etc.).
    SockaddrExtract(std::io::Error),
    /// NULL or invalid pointer where a valid one was required.
    NullPointer(&'static str),
    /// Path resolution failed (readlink, cwd, dirfd).
    PathResolution(String),
}

impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemoryRead(e) => write!(f, "memory read failed: {e}"),
            Self::SockaddrExtract(e) => write!(f, "sockaddr extraction failed: {e}"),
            Self::NullPointer(field) => write!(f, "NULL pointer for {field}"),
            Self::PathResolution(msg) => write!(f, "path resolution failed: {msg}"),
        }
    }
}

impl std::error::Error for HandlerError {}

/// Normalize a filesystem path by collapsing `.` and `..` components.
///
/// Uses pure path manipulation (no filesystem access) — necessary because
/// the sentinel does not share the tracee's filesystem. Prevents path
/// traversal bypasses where `../` segments could fool policy glob/exact matching.
pub fn normalize_path(path: &str) -> String {
    use std::path::{Component, PathBuf};
    let mut components = Vec::new();
    for component in std::path::Path::new(path).components() {
        match component {
            Component::ParentDir => {
                // Never pop the root directory component
                if components.last() != Some(&Component::RootDir) {
                    components.pop();
                }
            }
            Component::CurDir => {}
            other => components.push(other),
        }
    }
    PathBuf::from_iter(components)
        .to_string_lossy()
        .into_owned()
}

/// Result type for handler operations.
///
/// Returns both the policy match (verdict + action) and the extracted
/// syscall event, so that callers (supervisor, logging) can inspect
/// what was matched and what sentinel decided to do.
pub type HandlerResult = Result<
    (
        crate::policy::matcher::PolicyMatch,
        crate::policy::matcher::SyscallEvent,
    ),
    HandlerError,
>;

/// Unpack a parsed sockaddr into port and address components for policy matching.
pub fn unpack_sockaddr(sockaddr: &SockAddr) -> (Option<u16>, Option<SockAddr>) {
    match sockaddr {
        SockAddr::V4(_, p) | SockAddr::V6(_, p) => (Some(*p), Some(sockaddr.clone())),
        SockAddr::Unix(_) | SockAddr::Unknown(_) => (None, Some(sockaddr.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_collapses_parent_dir() {
        assert_eq!(
            normalize_path("/home/user/../../../etc/passwd"),
            "/etc/passwd"
        );
    }

    #[test]
    fn normalize_collapses_curdir_and_parent() {
        assert_eq!(
            normalize_path("/home/user/./docs/../file.txt"),
            "/home/user/file.txt"
        );
    }

    #[test]
    fn normalize_preserves_relative_path() {
        assert_eq!(normalize_path("relative/path"), "relative/path");
    }

    #[test]
    fn normalize_preserves_clean_absolute_path() {
        assert_eq!(normalize_path("/already/clean/path"), "/already/clean/path");
    }

    #[test]
    fn normalize_clamps_above_root() {
        assert_eq!(normalize_path("/../escape"), "/escape");
    }

    #[test]
    fn normalize_handles_trailing_dotdot() {
        assert_eq!(normalize_path("/home/user/.."), "/home");
    }
}
