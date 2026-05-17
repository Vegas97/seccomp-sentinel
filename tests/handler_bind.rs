//! Tests for bind() syscall handler (Phase 4 T004).

use sentinel::handlers::bind::handle_bind;
use sentinel::inspect::{FailingMemReader, MockMemReader};
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Build a synthetic SeccompNotif for bind(fd, addr_ptr, addrlen).
fn bind_notif(addr_ptr: u64, addrlen: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 49, // SYS_bind on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [3, addr_ptr, addrlen, 0, 0, 0],
        },
    }
}

/// Build a sockaddr_in byte sequence for an IPv4 address.
fn make_sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let family = (libc::AF_INET as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    let mut sa = vec![0u8; 16];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = port_bytes[0];
    sa[3] = port_bytes[1];
    sa[4] = ip[0];
    sa[5] = ip[1];
    sa[6] = ip[2];
    sa[7] = ip[3];
    sa
}

/// Build a sockaddr_in6 byte sequence.
fn make_sockaddr_v6(ip: [u8; 16], port: u16) -> Vec<u8> {
    let family = (libc::AF_INET6 as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    let mut sa = vec![0u8; 28];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = port_bytes[0];
    sa[3] = port_bytes[1];
    sa[8..24].copy_from_slice(&ip);
    sa
}

/// Build a sockaddr_un byte sequence.
fn make_sockaddr_unix(path: &str) -> Vec<u8> {
    let family = (libc::AF_UNIX as u16).to_ne_bytes();
    let path_bytes = path.as_bytes();
    let mut sa = vec![0u8; 2 + path_bytes.len() + 1];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2..2 + path_bytes.len()].copy_from_slice(path_bytes);
    sa
}

/// BIND-001: bind port 3000 → allow (production-strict allows port 3000)
#[test]
fn test_bind_allow_app_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 3000);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// BIND-005: bind port 4444 → deny (backdoor port)
#[test]
fn test_bind_deny_backdoor_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 4444);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-003: bind port 0 (ephemeral) → deny (production-strict only allows 3000)
#[test]
fn test_bind_ephemeral_port_zero() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 0);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-014: bind port 53 (DNS) → deny
#[test]
fn test_bind_deny_dns_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 53);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-007: bind IPv6 [::] port 3000 → allow (allow-local-only allows port 3000)
#[test]
fn test_bind_ipv6_wildcard() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let sa = make_sockaddr_v6([0u8; 16], 3000);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// BIND-008: bind Unix socket — deny (production-strict only allows port 3000 for bind)
#[test]
fn test_bind_unix_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_unix("/var/run/app.sock");
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Unix socket has no port → port match fails → default deny
    assert_eq!(result.action, Action::Deny);
}

/// BIND-012: NULL addr → deny
#[test]
fn test_bind_null_addr() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = bind_notif(0, 16); // NULL addr_ptr
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-013: truncated sockaddr (addrlen=1) → error
#[test]
fn test_bind_truncated_sockaddr() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    reader.add_region(0x1000, vec![0u8; 1]);

    let notif = bind_notif(0x1000, 1); // addrlen too small
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err());
}

/// BIND-006: bind sentinel health port 19999 → deny
#[test]
fn test_bind_deny_sentinel_health_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 19999);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-010: AF_PACKET(17) → error (unknown address family results in Unknown variant)
#[test]
fn test_bind_deny_af_packet() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = 17u16.to_ne_bytes(); // AF_PACKET
    let mut sa = vec![0u8; 16];
    sa[0] = family[0];
    sa[1] = family[1];
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Unknown address family → no port/address extracted → default deny
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// New tests: Phases 2-4
// ─────────────────────────────────────────────────────────────────────────────

/// BIND-002: Localhost 127.0.0.1:3000 → allow (port 3000 allowed)
#[test]
fn test_bind_localhost_app_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 1], 3000);
    let addr: u64 = 0x2000;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// BIND-004: Privileged port 80 → deny
#[test]
fn test_bind_deny_privileged_port_80() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 80);
    let addr: u64 = 0x2100;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-004 variant: Privileged port 443 → deny
#[test]
fn test_bind_deny_privileged_port_443() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 443);
    let addr: u64 = 0x2200;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-009: Abstract Unix socket → deny
#[test]
fn test_bind_abstract_unix_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = (libc::AF_UNIX as u16).to_ne_bytes();
    let name = b"app-internal";
    let mut sa = vec![0u8; 2 + 1 + name.len()];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = 0; // abstract namespace
    sa[3..3 + name.len()].copy_from_slice(name);
    let addr: u64 = 0x2300;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// BIND-011: AF_NETLINK(16) → deny
#[test]
fn test_bind_deny_af_netlink() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = 16u16.to_ne_bytes(); // AF_NETLINK
    let mut sa = vec![0u8; 12];
    sa[0] = family[0];
    sa[1] = family[1];
    let addr: u64 = 0x2400;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = bind_notif(addr, sa.len() as u64);
    let (result, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ── Phase 15 T002: FailingMemReader error path tests ────────────────

/// BIND-ERR-001: EIO during sockaddr read → handler returns error
#[test]
fn bind_memory_read_eio() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error");
}

/// BIND-ERR-002: ESRCH (process exited) → handler error
#[test]
fn bind_memory_read_esrch() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "ESRCH should cause handler error");
}

/// BIND-ERR-003: Partial read (1 byte) → sockaddr too short for sa_family → error
#[test]
fn bind_partial_read() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::partial(1);
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(
        result.is_err(),
        "1-byte sockaddr must cause SockaddrExtract error"
    );
}

/// BIND-ERR-004: EACCES on sockaddr read → handler error
#[test]
fn bind_permission_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EACCES should cause handler error");
}

/// BIND-ERR-005: EIO in dry-run mode → still returns error
#[test]
fn bind_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::DryRun);
    assert!(result.is_err(), "EIO should cause error even in dry-run");
}

/// BIND-ERR-006: Partial read returning exactly 2 bytes (family only) → Unknown(0) sockaddr
#[test]
fn bind_partial_read_family_only() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = bind_notif(0x1000, 16);
    let result = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce);
    // Family 0 = AF_UNSPEC → SockAddr::Unknown(0) → deny under strict policy
    let (action, _) = result.unwrap();
    assert_eq!(action.action, Action::Deny);
}

// =====================================================================
// Allow-path tests: verify the matcher returns Action::Allow
// for bind calls that explicitly match allow rules.
// =====================================================================

/// BIND-ALLOW-001: Bind to 0.0.0.0:3000 matches port 3000 allow rule
#[test]
fn test_bind_allow_matching_port() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([0, 0, 0, 0], 3000);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (action, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "bind to port 3000 must match port 3000 allow rule"
    );
}

/// BIND-ALLOW-002: Bind to 0.0.0.0:8080 does NOT match → deny
#[test]
fn test_bind_deny_wrong_port() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([0, 0, 0, 0], 8080);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (action, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "bind to port 8080 must NOT match and fall to default deny"
    );
}

/// BIND-ALLOW-003: Bind to 0.0.0.0:9090 matches address+port combo rule
#[test]
fn test_bind_allow_address_and_port_combo() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([0, 0, 0, 0], 9090);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = bind_notif(addr, sa.len() as u64);
    let (action, _event) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "bind to 0.0.0.0:9090 must match address+port combo rule"
    );
}
