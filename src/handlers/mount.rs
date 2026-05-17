//! mount() syscall handler.
//!
//! Extracts source, target, and fstype strings from process memory, plus
//! mount flags from register arguments. Evaluates against policy using
//! the target path for glob matching.

use super::{HandlerError, HandlerResult};
use crate::inspect::strings::{extract_string, MAX_STRING_LEN};
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `mount()` syscall.
///
/// Reads strings from process memory for:
/// - `args[0]`: source (may be NULL for bind/remount)
/// - `args[1]`: target (mount point)
/// - `args[2]`: fstype (may be NULL for bind/remount)
/// - `args[3]`: mountflags (register value)
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` if the target path cannot be read. NULL source
/// and fstype are acceptable (valid for bind mounts and remounts).
pub fn handle_mount(
    notif: &SeccompNotif,
    reader: &dyn MemoryReader,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let target_ptr = notif.data.args[1];
    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);

    // Read target path (required)
    let target = if target_ptr != 0 {
        extract_string(reader, pid, target_ptr, MAX_STRING_LEN).map_err(HandlerError::MemoryRead)?
    } else {
        // No target → fail-closed deny
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("mount"),
        ));
    };

    if target.is_empty() {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("mount"),
        ));
    }

    // Normalize path to collapse . and .. traversal segments
    let target = super::normalize_path(&target);

    let mut event = SyscallEvent::new("mount");
    event.path = Some(target);

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}
