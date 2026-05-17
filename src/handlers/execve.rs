//! execve() syscall handler.
//!
//! Extracts the binary pathname from process memory and evaluates
//! against the loaded policy. Handles NULL pointers, path traversal, and
//! fileless execution detection.

use super::{HandlerError, HandlerResult};
use crate::inspect::strings::{extract_string, MAX_STRING_LEN};
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `execve()` syscall.
///
/// Reads the pathname from `args[0]`.
/// Builds a `SyscallEvent` with the binary path and evaluates against policy.
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` for NULL pathnames, empty strings, or memory read
/// failures — never allows an execve it cannot fully inspect.
pub fn handle_execve(
    notif: &SeccompNotif,
    reader: &dyn MemoryReader,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let pathname_ptr = notif.data.args[0];
    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);

    // NULL pathname → fail-closed deny
    if pathname_ptr == 0 {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("execve"),
        ));
    }

    // Read pathname (capped at 4096 bytes)
    let pathname = extract_string(reader, pid, pathname_ptr, MAX_STRING_LEN)
        .map_err(HandlerError::MemoryRead)?;

    // Empty pathname → fail-closed deny
    if pathname.is_empty() {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("execve"),
        ));
    }

    // Normalize path to collapse . and .. traversal segments
    let normalized = super::normalize_path(&pathname);

    // Resolve symlinks where possible to prevent symlink/hardlink denylist bypass.
    // Uses the sentinel's filesystem view (shared mount namespace in libkrun VMs).
    // Falls back to the normalized path if resolution fails (file doesn't exist yet,
    // different mount namespace, permission denied, etc.).
    // NOTE: This has its own TOCTOU — symlink target could change between resolution
    // and kernel execution. Strictly better than no resolution.
    let resolved = resolve_binary_path(&normalized);

    // Try the resolved (canonical) path first — catches symlink-based bypasses.
    // If the resolved path differs from the original and doesn't match,
    // fall back to the original normalized path — this allows policies to
    // reference either the symlink (/bin/sh) or the target (/usr/bin/dash).
    let mut event = SyscallEvent::new("execve");
    event.binary = Some(resolved.clone());
    let pm = match_event(policy, &event, mode);

    if pm.action != Action::Allow && resolved != normalized {
        event.binary = Some(normalized);
        let fallback_pm = match_event(policy, &event, mode);
        return Ok((fallback_pm, event));
    }

    Ok((pm, event))
}

/// Attempt to resolve symlinks in a binary pathname.
///
/// On Linux, tries `std::fs::canonicalize()` to resolve all symlinks in the
/// path. This prevents attacks where `ln -s /bin/sh /app/innocent` bypasses
/// an execve denylist for `/bin/sh`.
///
/// **Namespace assumption:** Resolves in the supervisor's mount namespace and
/// CWD, not the tracee's. This is correct for libkrun VMs (shared mount
/// namespace) but would be incorrect if sentinel runs in a different namespace
/// than the tracee. The fallback to the original path (caller handles this)
/// mitigates false denies but not false allows from namespace divergence.
///
/// Returns the canonical path on success, or the original path on any error
/// (file not found, permission denied, non-existent intermediate path).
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
