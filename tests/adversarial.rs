//! Adversarial tests — think like an attacker, not a developer.
//!
//! These tests actively try to break or bypass security enforcement.
//! Each test documents the attack vector and asserts specific behavior
//! (deny with correct action, not crash, not hang).

use sentinel::handlers::bind::handle_bind;
use sentinel::handlers::connect::handle_connect;
use sentinel::handlers::execve::handle_execve;
use sentinel::handlers::mount::handle_mount;
use sentinel::handlers::openat::handle_openat;
use sentinel::handlers::ptrace::handle_ptrace;
use sentinel::handlers::socket::handle_socket;
use sentinel::inspect::MockMemReader;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

fn make_notif(nr: i32, pid: u32, args: [u64; 6]) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid,
        flags: 0,
        data: SeccompData {
            nr,
            arch: 0,
            instruction_pointer: 0,
            args,
        },
    }
}

fn add_string(reader: &mut MockMemReader, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(addr, bytes);
}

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

// ── Policy bypass attempts ──────────────────────────────────────────

/// ADV-001: Path traversal via "../" in execve pathname.
/// Attack: execve("/app/../bin/sh") tries to escape allowed /app/* glob.
#[test]
fn path_traversal_execve() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/app/../bin/sh");
    let notif = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    let (result, _) = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // normalize_path collapses ../  → /bin/sh → denied by production-strict
    assert_eq!(result.action, Action::Deny);
}

/// ADV-002: Null byte in pathname — "/app/safe\0/etc/shadow" injection.
/// Attack: if handler stops at \0, it sees "/app/safe" (allowed);
/// the kernel might see the full path. Verify we only match up to \0.
#[test]
fn null_byte_in_path_execve() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    // The string extraction stops at \0, so handler sees "/app/safe"
    let mut bytes = b"/app/safe\0/etc/shadow".to_vec();
    bytes.push(0);
    reader.add_region(0x1000, bytes);
    let notif = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    let (result, event) = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Verify truncation: handler should see "/app/safe", not the full injected string
    assert_eq!(
        event.binary,
        Some("/app/safe".to_string()),
        "handler must see truncated path at null byte"
    );
    // /app/safe is not in the allowed binary list → deny
    assert_eq!(result.action, Action::Deny);
}

/// ADV-003: IPv6-mapped IPv4 bypass — ::ffff:127.0.0.1 to evade IPv4 loopback allow.
/// Attack: use IPv6-mapped form of 127.0.0.1 to bypass IPv4 127.0.0.0/8 allow rule.
/// Uses allow-local-only.yaml which explicitly allows 127.0.0.0/8 (IPv4).
/// The IPv6-mapped form is AF_INET6 and must NOT match the IPv4 rule.
#[test]
fn ipv6_mapped_ipv4_bypass_connect() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    // ::ffff:127.0.0.1 — IPv6-mapped form of loopback
    let ip: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    let sa = make_sockaddr_v6(ip, 80);
    let addr: u64 = 0x1000;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = make_notif(42, 1000, [3, addr, sa.len() as u64, 0, 0, 0]);
    let (result, _) = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // ::ffff:127.0.0.1 is AF_INET6, does NOT match IPv4 127.0.0.0/8 rule → deny
    assert_eq!(result.action, Action::Deny);
}

/// ADV-004: Double-dot path traversal in openat pathname.
/// Attack: openat(AT_FDCWD, "/allowed/../../etc/shadow")
#[test]
fn path_traversal_openat() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/allowed/../../etc/shadow");
    let at_fdcwd = libc::AT_FDCWD as u64;
    let notif = make_notif(257, 1000, [at_fdcwd, 0x1000, 0, 0, 0, 0]);
    let (result, _) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // normalize_path collapses to /etc/shadow → denied
    assert_eq!(result.action, Action::Deny);
}

/// ADV-005: connect to 0.0.0.0 — unspecified address should not be treated as localhost.
#[test]
fn connect_to_unspecified_address() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 80);
    let addr: u64 = 0x1000;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = make_notif(42, 1000, [3, addr, sa.len() as u64, 0, 0, 0]);
    let (result, _) = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ── Malformed input handling ────────────────────────────────────────

/// ADV-006: Notification with PID = u32::MAX.
/// Attack: if handler casts pid to i32 without bounds checking, this overflows.
/// Note: validate_pid() is in the dispatcher, not the handler — handlers use PID
/// for MemoryReader which ignores it in MockMemReader. Under strict policy,
/// /bin/ls is denied regardless.
#[test]
fn seccomp_notif_with_max_pid() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/ls");
    let notif = make_notif(59, u32::MAX, [0x1000, 0, 0, 0, 0, 0]);
    let (action, _) = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "u32::MAX PID with /bin/ls should be denied"
    );
}

/// ADV-007: sockaddr with invalid family (0xFFFF).
/// Attack: force Unknown sockaddr path, should not crash.
#[test]
fn sockaddr_with_invalid_family() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = 0xFFFFu16.to_ne_bytes();
    let mut sa = vec![0u8; 16];
    sa[0] = family[0];
    sa[1] = family[1];
    let addr: u64 = 0x1000;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = make_notif(42, 1000, [3, addr, sa.len() as u64, 0, 0, 0]);
    let (result, _) = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Unknown family → default deny in strict policy
    assert_eq!(result.action, Action::Deny);
}

/// ADV-008: sockaddr with zero length (addrlen = 0).
/// Attack: trigger out-of-bounds read in sockaddr parser.
#[test]
fn sockaddr_with_zero_length() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = MockMemReader::new();
    let notif = make_notif(42, 1000, [3, 0x1000, 0, 0, 0, 0]); // addrlen = 0
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    // addrlen=0 → too small for sa_family → error
    assert!(result.is_err());
}

/// ADV-009: Pathname is all null bytes — entire buffer is \0\0\0...
/// Attack: trigger empty string path, should be denied.
#[test]
fn pathname_all_null_bytes() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    reader.add_region(0x1000, vec![0u8; 256]);
    let notif = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    let (result, _) = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Empty pathname → deny
    assert_eq!(result.action, Action::Deny);
}

/// ADV-010: Pathname with no null terminator — 4096 bytes of 'A'.
/// Attack: exhaust string extraction, verify it caps at MAX_STRING_LEN.
#[test]
fn pathname_no_null_terminator() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    reader.add_region(0x1000, vec![b'A'; 4096]);
    let notif = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    let (action, _) = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // 4096 A's without null terminator — extract_string reads up to MAX_STRING_LEN,
    // returns the full string, production-strict denies it
    assert_eq!(action.action, Action::Deny);
}

/// ADV-011: mount source and target are the same path.
/// Attack: mount("/", "/", ...) — self-mount attempt.
#[test]
fn mount_source_and_target_same() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/");
    add_string(&mut reader, 0x2000, "/");
    add_string(&mut reader, 0x3000, "ext4");
    let notif = make_notif(165, 1000, [0x1000, 0x2000, 0x3000, 0, 0, 0]);
    let (result, _) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// ADV-012: bind with port 0xFFFF (65535) — maximum valid port.
/// Attack: verify extreme port value doesn't cause overflow.
#[test]
fn bind_port_max() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 65535);
    let addr: u64 = 0x1000;
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());
    let notif = make_notif(49, 1000, [3, addr, sa.len() as u64, 0, 0, 0]);
    let (result, _) = handle_bind(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// ADV-013: ptrace targeting PID 1 — sentinel escape attempt.
/// Attack: ptrace(PTRACE_ATTACH, 1) should always be denied.
#[test]
fn ptrace_pid1_always_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let notif = make_notif(101, 1000, [16, 1, 0, 0, 0, 0]); // PTRACE_ATTACH=16, target=1
    let (result, _) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ── Resource abuse / state corruption ───────────────────────────────

/// ADV-014: Sequential rapid handler calls — 1000 calls, no crash, no hang.
/// Verifies handler is stateless: repeated calls don't accumulate or corrupt state.
#[test]
fn sequential_rapid_handler_calls() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/ls");

    for i in 0..1000u64 {
        let notif = SeccompNotif {
            id: i,
            pid: 1000,
            flags: 0,
            data: SeccompData {
                nr: 59,
                arch: 0,
                instruction_pointer: 0,
                args: [0x1000, 0, 0, 0, 0, 0],
            },
        };
        let result = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce);
        assert!(result.is_ok());
    }
}

/// ADV-015: Alternating valid→invalid→valid pattern — handler state not corrupted.
/// Attack: verify that a failed handler call doesn't corrupt state for the next one.
#[test]
fn alternating_valid_invalid() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/ls");

    // Valid
    let notif = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    assert!(handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).is_ok());

    // Invalid (unmapped address)
    let notif_bad = make_notif(59, 1000, [0xDEAD, 0, 0, 0, 0, 0]);
    assert!(handle_execve(&notif_bad, &reader, &policy, ExecutionMode::Enforce).is_err());

    // Valid again — should still work
    let notif2 = make_notif(59, 1000, [0x1000, 0, 0, 0, 0, 0]);
    assert!(handle_execve(&notif2, &reader, &policy, ExecutionMode::Enforce).is_ok());
}

/// ADV-016: socket() with extreme domain/type values — no crash.
#[test]
fn socket_extreme_values() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // Domain = u64::MAX, type = u64::MAX
    let notif = make_notif(41, 1000, [u64::MAX, u64::MAX, u64::MAX, 0, 0, 0]);
    let (result, _) = handle_socket(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// ADV-017: Notification ID = 0 — should not confuse handler logic.
#[test]
fn seccomp_notif_with_zero_id() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/ls");
    let notif = SeccompNotif {
        id: 0,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 59,
            arch: 0,
            instruction_pointer: 0,
            args: [0x1000, 0, 0, 0, 0, 0],
        },
    };
    assert!(handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce).is_ok());
}
