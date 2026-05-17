//! connect() syscall handler.
//!
//! Extracts the destination socket address from process memory and evaluates
//! it against the loaded policy. Supports IPv4, IPv6, and Unix domain sockets.

use super::{HandlerError, HandlerResult};
use crate::inspect::sockaddr::{extract_sockaddr, SockAddr};
use crate::inspect::MemoryReader;
use crate::policy::matcher::{match_event, PolicyMatch, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::{Action, Policy};
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `connect()` syscall.
///
/// Reads the `sockaddr` from `args[1]` with length `args[2]`, extracts the
/// address and port, and evaluates against the policy.
///
/// # Fail-closed behavior
///
/// Returns `Action::Deny` for NULL sockaddr pointers. Returns an error for
/// truncated or unreadable sockaddr structs.
pub fn handle_connect(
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
            SyscallEvent::new("connect"),
        ));
    }

    let pid = nix::unistd::Pid::from_raw(notif.pid as i32);
    let sockaddr =
        extract_sockaddr(reader, pid, addr_ptr, addrlen).map_err(HandlerError::SockaddrExtract)?;

    let (port, address) = super::unpack_sockaddr(&sockaddr);

    let mut event = SyscallEvent::new("connect");
    // Populate event.path for Unix domain sockets so that policy rules using
    // path: matchers on connect syscall can match socket paths (e.g. docker.sock).
    if let SockAddr::Unix(ref path) = sockaddr {
        event.path = Some(path.clone());
    }
    event.address = address;
    event.port = port;

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}
