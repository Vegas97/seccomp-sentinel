//! Tests for socket() syscall handler (Phase 4 T005).

use sentinel::handlers::socket::handle_socket;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Build a synthetic SeccompNotif for socket(domain, type, protocol).
fn socket_notif(domain: u64, sock_type: u64, protocol: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 41, // SYS_socket on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [domain, sock_type, protocol, 0, 0, 0],
        },
    }
}

/// SOCK-001: AF_INET + SOCK_STREAM → Allow (production-strict)
#[test]
fn test_socket_allow_tcp() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-002: AF_INET + SOCK_DGRAM → Allow (production-strict)
#[test]
fn test_socket_allow_udp() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_INET as u64, libc::SOCK_DGRAM as u64, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-003: AF_UNIX + SOCK_STREAM → Allow (production-strict)
#[test]
fn test_socket_allow_unix() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-004: AF_INET + SOCK_RAW (ICMP) → Deny
#[test]
fn test_socket_deny_raw_icmp() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_INET as u64, libc::SOCK_RAW as u64, 1); // IPPROTO_ICMP
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-005: AF_PACKET + SOCK_RAW → Deny
#[test]
#[cfg(target_os = "linux")]
fn test_socket_deny_af_packet() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_PACKET as u64, libc::SOCK_RAW as u64, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-006: AF_NETLINK → Deny (no rule matches AF_NETLINK in production-strict)
#[test]
fn test_socket_deny_netlink_audit() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(16, libc::SOCK_DGRAM as u64, 9); // AF_NETLINK=16, NETLINK_AUDIT
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-007: SOCK_STREAM|SOCK_NONBLOCK → mask strips SOCK_NONBLOCK → Allow
#[test]
fn test_socket_type_mask_nonblock() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // SOCK_NONBLOCK = 0x800 on Linux, type = SOCK_STREAM(1) | SOCK_NONBLOCK(0x800) = 2049
    let notif = socket_notif(libc::AF_INET as u64, 2049, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    // Masked to SOCK_STREAM(1) → matches AF_INET + SOCK_STREAM → Allow
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-008: SOCK_STREAM|SOCK_CLOEXEC → mask strips SOCK_CLOEXEC → Allow
#[test]
fn test_socket_type_mask_cloexec() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // SOCK_CLOEXEC = 0x80000, type = SOCK_STREAM(1) | SOCK_CLOEXEC = 0x80001
    let notif = socket_notif(libc::AF_INET as u64, 0x80001, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-009: Unknown domain (999) → Deny
#[test]
fn test_socket_unknown_domain() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(999, libc::SOCK_STREAM as u64, 0);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// New tests: Phases 1-4
// ─────────────────────────────────────────────────────────────────────────────

/// SOCK-003: AF_INET6 + SOCK_STREAM → Allow (production-strict allows it)
#[test]
fn test_socket_allow_tcp_ipv6() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_INET6 as u64, libc::SOCK_STREAM as u64, 6); // IPPROTO_TCP
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SOCK-006: Raw socket with arbitrary protocol 255 → Deny
#[test]
fn test_socket_deny_raw_arbitrary() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(libc::AF_INET as u64, libc::SOCK_RAW as u64, 255);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-008: AF_PACKET(17) + SOCK_DGRAM + ARP protocol (2054) → Deny
#[test]
fn test_socket_deny_af_packet_arp() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(17, libc::SOCK_DGRAM as u64, 2054); // AF_PACKET=17, ETH_P_ARP
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-009: AF_NETLINK route (NETLINK_ROUTE, protocol=0) → Deny
#[test]
fn test_socket_deny_netlink_route() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(16, libc::SOCK_RAW as u64, 0); // AF_NETLINK=16, NETLINK_ROUTE=0
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-011: AF_BLUETOOTH(31) → Deny (anomalous in server)
#[test]
fn test_socket_deny_bluetooth() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(31, libc::SOCK_STREAM as u64, 0); // AF_BLUETOOTH=31
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-012: AF_VSOCK(40) → Deny (default deny, no matching allow)
#[test]
fn test_socket_deny_vsock() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = socket_notif(40, libc::SOCK_STREAM as u64, 0); // AF_VSOCK=40
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SOCK-016: Protocol mismatch — SOCK_STREAM + IPPROTO_UDP
#[test]
fn test_socket_protocol_mismatch() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // SOCK_STREAM(1) with IPPROTO_UDP(17) — unusual but the handler sees AF_INET + SOCK_STREAM
    let notif = socket_notif(libc::AF_INET as u64, libc::SOCK_STREAM as u64, 17);
    let (result, _event) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    // Matches AF_INET + SOCK_STREAM rule → Allow (protocol field not checked in policy)
    assert_eq!(result.action, Action::Allow);
}
