//! execveat() syscall handler.
//!
//! Handles `execveat(dirfd, pathname, argv, envp, flags)` — the fd-relative
//! and fileless execution variant of execve. Reuses the same policy matching
//! as execve (binary path matching) but handles AT_EMPTY_PATH and dirfd
//! resolution.

use super::{HandlerError, HandlerResult};
use crate::inspect::strings::{extract_string, MAX_STRING_LEN};
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// `AT_FDCWD` — use current working directory for relative paths.
const AT_FDCWD: i64 = -100;

/// `AT_EMPTY_PATH` — execute the file referred to by dirfd itself.
const AT_EMPTY_PATH: u64 = 0x1000;

/// Handle an intercepted `execveat()` syscall.
///
/// Arguments:
/// - `args[0]` — dirfd (file descriptor or AT_FDCWD)
/// - `args[1]` — pathname pointer
/// - `args[2]` — argv pointer
/// - `args[3]` — envp pointer
/// - `args[4]` — flags (may include AT_EMPTY_PATH)
///
/// When `AT_EMPTY_PATH` is set, the pathname is ignored and execution
/// happens from the fd itself (fileless execution via memfd_create).
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` for unresolvable fds, NULL pointers, or memory
/// read failures — never allows an execveat it cannot fully inspect.
pub fn handle_execveat(
    notif: &SeccompNotif,
    reader: &dyn MemoryReader,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let dirfd = notif.data.args[0] as i64;
    let pathname_ptr = notif.data.args[1];
    let flags = notif.data.args[4];
    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);

    let binary_path = if pathname_ptr == 0 {
        // NULL pathname → fail-closed deny
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("execveat"),
        ));
    } else {
        // Read pathname from process memory
        let pathname = extract_string(reader, pid, pathname_ptr, MAX_STRING_LEN)
            .map_err(HandlerError::MemoryRead)?;

        if pathname.is_empty() {
            if flags & AT_EMPTY_PATH != 0 {
                // Fileless execution: pathname is empty AND AT_EMPTY_PATH is set.
                // Execute the file referred to by dirfd itself (e.g. memfd_create fd).
                resolve_fd_path(notif.pid, dirfd)?
            } else {
                // Empty pathname without AT_EMPTY_PATH → fail-closed deny
                return Ok((
                    PolicyMatch::sentinel_decision(Action::Deny),
                    SyscallEvent::new("execveat"),
                ));
            }
        } else if !pathname.starts_with('/') && dirfd != AT_FDCWD {
            // Non-empty relative pathname: resolve against dirfd.
            // Per execveat(2), AT_EMPTY_PATH is ignored when pathname is non-empty.
            let dir = resolve_fd_path(notif.pid, dirfd)?;
            format!("{dir}/{pathname}")
        } else {
            pathname
        }
    };

    // Normalize path to collapse . and .. traversal segments
    let normalized = super::normalize_path(&binary_path);

    // Resolve symlinks where possible (same logic as execve handler)
    let resolved = resolve_binary_path(&normalized);

    // Try resolved path first, fall back to normalized if different
    let mut event = SyscallEvent::new("execveat");
    event.binary = Some(resolved.clone());
    let pm = match_event(policy, &event, mode);

    if pm.action != Action::Allow && resolved != normalized {
        event.binary = Some(normalized);
        let fallback_pm = match_event(policy, &event, mode);
        return Ok((fallback_pm, event));
    }

    Ok((pm, event))
}

/// Resolve a file descriptor to its filesystem path via /proc.
///
/// Reads `/proc/{pid}/fd/{fd}` symlink. Returns the resolved path
/// or a deny-triggering error if the fd cannot be resolved.
fn resolve_fd_path(pid: u32, fd: i64) -> Result<String, HandlerError> {
    let link = format!("/proc/{pid}/fd/{fd}");
    std::fs::read_link(&link)
        .map_err(|e| HandlerError::PathResolution(format!("cannot resolve {link}: {e}")))?
        .to_str()
        .map(String::from)
        .ok_or_else(|| HandlerError::PathResolution(format!("{link}: non-UTF8 path")))
}

/// Attempt to resolve symlinks in a binary pathname.
///
/// **Namespace assumption:** Resolves in the supervisor's mount namespace,
/// not the tracee's. Correct for libkrun VMs (shared mount namespace).
/// See `execve::resolve_binary_path` for full documentation.
fn resolve_binary_path(pathname: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        std::fs::canonicalize(pathname)
            .ok()
            .and_then(|p| p.to_str().map(String::from))
            .unwrap_or_else(|| pathname.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        pathname.to_string()
    }
}
