//! bind() syscall handler.
//!
//! Extracts the bound address and port from process memory and evaluates
//! against the loaded policy. Prevents rogue listeners and unauthorized ports.

use super::{HandlerError, HandlerResult};
use crate::inspect::sockaddr::extract_sockaddr;
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `bind()` syscall.
///
/// Reads the `sockaddr` from `args[1]` with length `args[2]`, extracts the
/// bound address and port, and evaluates against the policy.
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` for NULL sockaddr pointers. Returns an error for
/// truncated or unreadable sockaddr structs.
pub fn handle_bind(
    notif: &SeccompNotif,
    reader: &dyn MemoryReader,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let addr_ptr = notif.data.args[1];
    let addrlen = notif.data.args[2] as u32;

    if addr_ptr == 0 {
        return Ok((
            PolicyMatch::sentinel_decision(Action::Deny),
            SyscallEvent::new("bind"),
        ));
    }

    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);
    let sockaddr =
        extract_sockaddr(reader, pid, addr_ptr, addrlen).map_err(HandlerError::SockaddrExtract)?;

    let (port, address) = super::unpack_sockaddr(&sockaddr);

    let mut event = SyscallEvent::new("bind");
    event.address = address;
    event.port = port;

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}
