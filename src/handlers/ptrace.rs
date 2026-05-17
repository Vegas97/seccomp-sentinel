//! ptrace() syscall handler.
//!
//! Extracts the ptrace request type and target PID from register arguments.
//! Always denies ptrace targeting PID 1 (sentinel escape attempt).

use super::HandlerResult;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `ptrace()` syscall.
///
/// All arguments are register values — no process memory reads needed:
/// - `args[0]`: request (PTRACE_ATTACH, PTRACE_SEIZE, etc.)
/// - `args[1]`: target PID
///
/// # Critical security rule
///
/// If the target PID is 1, the syscall is **always denied** regardless of
/// policy, as this represents a sentinel escape attempt. The sentinel runs
/// as PID 1 inside the libkrun VM (see `supervisor::pid1`), making this
/// an architectural invariant.
pub fn handle_ptrace(notif: &SeccompNotif, policy: &Policy, mode: ExecutionMode) -> HandlerResult {
    let _request = notif.data.args[0];
    let target_pid = notif.data.args[1];

    // Critical: ptrace targeting PID 1 is always denied (sentinel escape attempt).
    // The sentinel runs as PID 1 inside the libkrun VM (see supervisor/pid1.rs),
    // so PID 1 == sentinel is an architectural invariant, not an assumption.
    if target_pid == 1 {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("ptrace"),
        ));
    }

    let event = SyscallEvent::new("ptrace");

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}
