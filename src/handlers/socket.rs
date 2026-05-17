//! socket() syscall handler.
//!
//! Extracts domain, type, and protocol from register arguments (no memory
//! read needed). Masks the type to strip `SOCK_NONBLOCK` and `SOCK_CLOEXEC`
//! flags before matching.

use super::HandlerResult;
use crate::policy::matcher::{match_event, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::Policy;
use crate::supervisor::response::SeccompNotif;

/// Mask to extract base socket type, stripping SOCK_NONBLOCK and SOCK_CLOEXEC.
const SOCK_TYPE_MASK: u64 = 0xF;

/// Handle an intercepted `socket()` syscall.
///
/// All arguments are register values — no process memory reads needed:
/// - `args[0]`: domain (AF_INET, AF_UNIX, etc.)
/// - `args[1]`: type (SOCK_STREAM, SOCK_DGRAM, etc.) potentially OR'd with flags
/// - `args[2]`: protocol
///
/// The type is masked with `0xF` to strip `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
pub fn handle_socket(notif: &SeccompNotif, policy: &Policy, mode: ExecutionMode) -> HandlerResult {
    let raw_domain = notif.data.args[0];
    let raw_type = notif.data.args[1];
    let base_type = raw_type & SOCK_TYPE_MASK;

    let domain_name = domain_to_string(raw_domain);
    let type_name = type_to_string(base_type);

    let mut event = SyscallEvent::new("socket");
    event.domain = Some(domain_name);
    event.socket_type = Some(type_name);

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}

/// Map socket domain integer to its string name.
fn domain_to_string(domain: u64) -> String {
    // AF_NETLINK(16) and AF_PACKET(17) are Linux-only
    #[cfg(target_os = "linux")]
    const AF_NETLINK: i32 = libc::AF_NETLINK;
    #[cfg(not(target_os = "linux"))]
    const AF_NETLINK: i32 = 16;

    #[cfg(target_os = "linux")]
    const AF_PACKET: i32 = libc::AF_PACKET;
    #[cfg(not(target_os = "linux"))]
    const AF_PACKET: i32 = 17;

    match domain as i32 {
        libc::AF_INET => "AF_INET".to_string(),
        libc::AF_INET6 => "AF_INET6".to_string(),
        libc::AF_UNIX => "AF_UNIX".to_string(),
        x if x == AF_NETLINK => "AF_NETLINK".to_string(),
        x if x == AF_PACKET => "AF_PACKET".to_string(),
        _ => format!("AF_UNKNOWN({})", domain),
    }
}

/// Map socket type integer to its string name.
fn type_to_string(sock_type: u64) -> String {
    match sock_type as i32 {
        libc::SOCK_STREAM => "SOCK_STREAM".to_string(),
        libc::SOCK_DGRAM => "SOCK_DGRAM".to_string(),
        libc::SOCK_RAW => "SOCK_RAW".to_string(),
        libc::SOCK_SEQPACKET => "SOCK_SEQPACKET".to_string(),
        _ => format!("SOCK_UNKNOWN({})", sock_type),
    }
}
