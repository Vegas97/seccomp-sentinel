//! setsockopt() syscall handler.
//!
//! Extracts the `level` and `optname` from register arguments (no memory
//! read needed) and evaluates against the policy. Primary use: deny
//! `SO_REUSEPORT` to prevent port-hijacking bypasses of `bind()` rules.

use super::HandlerResult;
use crate::policy::matcher::{match_event, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::Policy;
use crate::supervisor::response::SeccompNotif;

/// Handle an intercepted `setsockopt()` syscall.
///
/// All key arguments are register values — no process memory reads needed:
/// - `args[0]`: sockfd
/// - `args[1]`: level (e.g. SOL_SOCKET)
/// - `args[2]`: optname (e.g. SO_REUSEPORT)
/// - `args[3]`: optval pointer (not inspected)
/// - `args[4]`: optlen (not inspected)
pub fn handle_setsockopt(
    notif: &SeccompNotif,
    policy: &Policy,
    mode: ExecutionMode,
) -> HandlerResult {
    let raw_level = notif.data.args[1];
    let raw_optname = notif.data.args[2];

    let level_name = level_to_string(raw_level);
    let optname_name = optname_to_string(raw_level, raw_optname);

    let mut event = SyscallEvent::new("setsockopt");
    event.level = Some(level_name);
    event.optname = Some(optname_name);

    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}

/// Map socket option level integer to its string name.
fn level_to_string(level: u64) -> String {
    match level as i32 {
        libc::SOL_SOCKET => "SOL_SOCKET".to_string(),
        libc::IPPROTO_TCP => "IPPROTO_TCP".to_string(),
        libc::IPPROTO_IP => "IPPROTO_IP".to_string(),
        libc::IPPROTO_IPV6 => "IPPROTO_IPV6".to_string(),
        _ => format!("LEVEL_UNKNOWN({})", level),
    }
}

/// Map socket option name integer to its string name.
///
/// Option names are level-dependent, so both level and optname are needed
/// for correct mapping. Currently maps SOL_SOCKET and IPPROTO_TCP options.
fn optname_to_string(level: u64, optname: u64) -> String {
    if level as i32 == libc::SOL_SOCKET {
        return sol_socket_optname(optname);
    }
    if level as i32 == libc::IPPROTO_TCP {
        return tcp_optname(optname);
    }
    format!("OPT_UNKNOWN({})", optname)
}

/// Map SOL_SOCKET option names.
fn sol_socket_optname(optname: u64) -> String {
    match optname as i32 {
        libc::SO_REUSEPORT => "SO_REUSEPORT".to_string(),
        libc::SO_REUSEADDR => "SO_REUSEADDR".to_string(),
        libc::SO_KEEPALIVE => "SO_KEEPALIVE".to_string(),
        libc::SO_RCVBUF => "SO_RCVBUF".to_string(),
        libc::SO_SNDBUF => "SO_SNDBUF".to_string(),
        libc::SO_LINGER => "SO_LINGER".to_string(),
        libc::SO_RCVTIMEO => "SO_RCVTIMEO".to_string(),
        libc::SO_SNDTIMEO => "SO_SNDTIMEO".to_string(),
        _ => format!("SO_UNKNOWN({})", optname),
    }
}

/// Map IPPROTO_TCP option names.
fn tcp_optname(optname: u64) -> String {
    // TCP_KEEPIDLE is Linux-only; macOS uses TCP_KEEPALIVE for the same purpose
    #[cfg(target_os = "linux")]
    const TCP_KEEPIDLE_VAL: i32 = libc::TCP_KEEPIDLE;
    #[cfg(not(target_os = "linux"))]
    const TCP_KEEPIDLE_VAL: i32 = 4; // Linux value

    #[cfg(target_os = "linux")]
    const TCP_KEEPINTVL_VAL: i32 = libc::TCP_KEEPINTVL;
    #[cfg(not(target_os = "linux"))]
    const TCP_KEEPINTVL_VAL: i32 = 5; // Linux value

    #[cfg(target_os = "linux")]
    const TCP_KEEPCNT_VAL: i32 = libc::TCP_KEEPCNT;
    #[cfg(not(target_os = "linux"))]
    const TCP_KEEPCNT_VAL: i32 = 6; // Linux value

    match optname as i32 {
        libc::TCP_NODELAY => "TCP_NODELAY".to_string(),
        x if x == TCP_KEEPIDLE_VAL => "TCP_KEEPIDLE".to_string(),
        x if x == TCP_KEEPINTVL_VAL => "TCP_KEEPINTVL".to_string(),
        x if x == TCP_KEEPCNT_VAL => "TCP_KEEPCNT".to_string(),
        _ => format!("TCP_UNKNOWN({})", optname),
    }
}
