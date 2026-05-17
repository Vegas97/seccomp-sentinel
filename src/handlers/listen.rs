//! listen() syscall handler.
//!
//! Enforces that `listen()` is only allowed on sockets bound to
//! policy-declared ports. Uses the bound port (looked up from procfs
//! by the dispatcher) to match against policy rules.
//!
//! If the bound port cannot be determined, the event is still evaluated
//! against the policy with `port = None`. Catch-all rules (no port
//! constraint) will match; port-specific rules will not.

use super::HandlerResult;
use crate::policy::matcher::{match_event, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::Policy;
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `listen()` syscall.
///
/// Arguments:
/// - `args[0]`: sockfd
/// - `args[1]`: backlog
///
/// The `bound_port` parameter is the port the socket is bound to,
/// looked up from `/proc/{pid}/fd/{fd}` → `/proc/{pid}/net/tcp` by the
/// dispatcher before calling this handler.
///
/// # Policy evaluation
///
/// The event is always evaluated against the policy, even when
/// `bound_port` is `None` (fd lookup failed or procfs incomplete).
/// Catch-all listen rules (no port constraint) will match regardless.
/// Port-specific rules will only match when the port is known.
pub fn handle_listen(
    _notif: &SeccompNotif,
    bound_port: Option<u16>,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let mut event = SyscallEvent::new("listen");
    event.port = bound_port;
    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}
