//! openat() syscall handler.
//!
//! Extracts the file path from process memory, resolving relative paths
//! using dirfd when not `AT_FDCWD`. Inspects open flags and evaluates
//! against the loaded policy.

use super::{HandlerError, HandlerResult};
use crate::inspect::strings::{extract_string, MAX_STRING_LEN};
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// `AT_FDCWD` constant — indicates pathname is relative to cwd.
const AT_FDCWD: i32 = libc::AT_FDCWD;

/// Handle an intercepted `openat()` syscall.
///
/// Reads the pathname from `args[1]`, resolving relative paths against
/// `args[0]` (dirfd) when it is not `AT_FDCWD`. When `dirfd` is `AT_FDCWD`
/// and the pathname is relative, the path is resolved against the process's
/// working directory via `/proc/{pid}/cwd` readlink. Evaluates the resolved
/// path against the policy.
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` for NULL pathnames or when dirfd/cwd resolution fails.
pub fn handle_openat(
    notif: &SeccompNotif,
    reader: &dyn MemoryReader,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let dirfd = notif.data.args[0] as i32;
    let pathname_ptr = notif.data.args[1];
    let _flags = notif.data.args[2] as i32;
    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);

    // NULL pathname → fail-closed deny
    if pathname_ptr == 0 {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("openat"),
        ));
    }

    let pathname = extract_string(reader, pid, pathname_ptr, MAX_STRING_LEN)
        .map_err(HandlerError::MemoryRead)?;

    // Empty pathname → fail-closed deny
    if pathname.is_empty() {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("openat"),
        ));
    }

    // Resolve relative paths using dirfd or cwd
    let resolved = if pathname.starts_with('/') {
        super::normalize_path(&pathname)
    } else if dirfd == AT_FDCWD {
        match resolve_procfs_link(notif.pid, &format!("/proc/{}/cwd", notif.pid), &pathname) {
            Ok(path) => path,
            Err(_) => {
                return Ok((
                    PolicyMatch::sentinel_decision(Action::Deny),
                    SyscallEvent::new("openat"),
                ))
            }
        }
    } else {
        match resolve_procfs_link(
            notif.pid,
            &format!("/proc/{}/fd/{}", notif.pid, dirfd),
            &pathname,
        ) {
            Ok(path) => path,
            Err(_) => {
                return Ok((
                    PolicyMatch::sentinel_decision(Action::Deny),
                    SyscallEvent::new("openat"),
                ))
            }
        }
    };

    let mut event = SyscallEvent::new("openat");
    event.path = Some(resolved);

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}

/// Resolve a relative path by reading a procfs symlink and joining the relative component.
///
/// Used for both cwd (`/proc/{pid}/cwd`) and dirfd (`/proc/{pid}/fd/{dirfd}`) resolution.
/// The result is normalized via [`super::normalize_path`] to collapse `.` and `..` segments.
///
/// On non-Linux platforms (macOS tests), this always fails because `/proc` does not exist.
fn resolve_procfs_link(
    _pid: u32,
    link_path: &str,
    relative_path: &str,
) -> Result<String, HandlerError> {
    match std::fs::read_link(link_path) {
        Ok(dir) => {
            let resolved = dir.join(relative_path);
            Ok(super::normalize_path(&resolved.to_string_lossy()))
        }
        Err(_) => Err(HandlerError::PathResolution(format!(
            "readlink {link_path} failed"
        ))),
    }
}
