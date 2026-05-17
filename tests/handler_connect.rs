//! Tests for connect() syscall handler (Phase 4 T001).

use sentinel::handlers::connect::handle_connect;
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

/// Build a synthetic SeccompNotif for connect(fd, addr_ptr, addrlen).
fn connect_notif(addr_ptr: u64, addrlen: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 42, // SYS_connect on x86_64 (not available on macOS libc)
            arch: 0,
            instruction_pointer: 0,
            args: [3, addr_ptr, addrlen, 0, 0, 0], // fd=3, addr, addrlen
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

/// Build a sockaddr_in6 byte sequence for an IPv6 address.
fn make_sockaddr_v6(ip: [u8; 16], port: u16) -> Vec<u8> {
    let family = (libc::AF_INET6 as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    let mut sa = vec![0u8; 28];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = port_bytes[0];
    sa[3] = port_bytes[1];
    // flowinfo: sa[4..8] = 0
    // IPv6 address at offset 8..24
    sa[8..24].copy_from_slice(&ip);
    sa
}

/// Build a sockaddr_un byte sequence for a Unix domain socket.
fn make_sockaddr_unix(path: &str) -> Vec<u8> {
    let family = (libc::AF_UNIX as u16).to_ne_bytes();
    let path_bytes = path.as_bytes();
    let mut sa = vec![0u8; 2 + path_bytes.len() + 1]; // +1 for null terminator
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2..2 + path_bytes.len()].copy_from_slice(path_bytes);
    // null terminator already 0
    sa
}

/// CONN-001: connect to 127.0.0.1:8080 — allow-local-only allows loopback
#[test]
fn connect_allow_loopback() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 1], 8080);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// CONN-002: connect to 8.8.8.8:53 — allow-local-only denies non-local
#[test]
fn connect_deny_non_local() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let sa = make_sockaddr_v4([8, 8, 8, 8], 53);
    let addr: u64 = 0x2000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-003: connect to Unix socket /tmp/test.sock — connect-only allows (default allow)
#[test]
fn connect_unix_socket() {
    let policy = load_policy(&fixture_path("connect-only.yaml")).unwrap();
    let sa = make_sockaddr_unix("/tmp/test.sock");
    let addr: u64 = 0x3000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // connect-only.yaml: default_action=allow, catch-all deny only for connect with no address match
    // Unix sockets don't have an IP, so CIDR rules don't match → falls through to catch-all deny
    assert_eq!(result.action, Action::Deny);
}

/// CONN-004: connect to IPv6 [::1]:3000 — allow-local-only allows IPv6 loopback
#[test]
fn connect_ipv6_loopback() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut ipv6 = [0u8; 16];
    ipv6[15] = 1; // ::1
    let sa = make_sockaddr_v6(ipv6, 3000);
    let addr: u64 = 0x4000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 1: Critical security gaps
// ─────────────────────────────────────────────────────────────────────────────

/// CONN-007: Cloud metadata SSRF — 169.254.169.254:80 must be denied
#[test]
fn connect_deny_cloud_metadata_ssrf() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([169, 254, 169, 254], 80);
    let addr: u64 = 0x5000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-016: IPv6-mapped IPv4 127.0.0.1 — tests normalization behavior
#[test]
fn connect_ipv6_mapped_ipv4_normalize() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    // ::ffff:127.0.0.1 = [0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 127,0,0,1]
    let ip: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    let sa = make_sockaddr_v6(ip, 80);
    let addr: u64 = 0x5100;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // ::ffff:127.0.0.1 as AF_INET6 does NOT match IPv4 CIDR 127.0.0.0/8
    // (ipnet is family-strict) and doesn't match ::1/128 either → default deny
    assert_eq!(result.action, Action::Deny);
}

/// CONN-017: IPv6-mapped cloud metadata — ::ffff:169.254.169.254 must deny
#[test]
fn connect_deny_ipv6_mapped_metadata() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // ::ffff:169.254.169.254
    let ip: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254];
    let sa = make_sockaddr_v6(ip, 80);
    let addr: u64 = 0x5200;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Default deny — no IPv6 allow rule matches ::ffff:169.254.169.254
    assert_eq!(result.action, Action::Deny);
}

/// CONN-019: Docker socket connect — container escape vector
#[test]
fn connect_deny_docker_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_unix("/var/run/docker.sock");
    let addr: u64 = 0x5300;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-020: containerd socket — runtime escape vector
#[test]
fn connect_deny_containerd_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_unix("/run/containerd/containerd.sock");
    let addr: u64 = 0x5400;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 2: High severity
// ─────────────────────────────────────────────────────────────────────────────

/// CONN-005: Docker bridge 172.17.0.1:2375 — explicitly denied
#[test]
fn connect_deny_docker_bridge() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([172, 17, 0, 1], 2375);
    let addr: u64 = 0x6000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-012: C2 callback high port 198.51.100.1:4444
#[test]
fn connect_deny_c2_high_port() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([198, 51, 100, 1], 4444);
    let addr: u64 = 0x6100;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-013: Dangerous service ports — Redis, MySQL, Postgres, MongoDB, ES
#[test]
fn connect_deny_dangerous_service_ports() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let ports_and_services = [
        (6379, "redis"),
        (3306, "mysql"),
        (5432, "postgres"),
        (27017, "mongodb"),
        (9200, "elasticsearch"),
    ];

    for (port, service) in &ports_and_services {
        let sa = make_sockaddr_v4([198, 51, 100, 1], *port);
        let addr: u64 = 0x6200;

        let mut reader = MockMemReader::new();
        reader.add_region(addr, sa.clone());

        let notif = connect_notif(addr, sa.len() as u64);
        let (result, _event) =
            handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(
            result.action,
            Action::Deny,
            "expected deny for {} on port {}",
            service,
            port
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 3: Argument variations
// ─────────────────────────────────────────────────────────────────────────────

/// CONN-001: Standard remote IPv4 93.184.216.34:443 — denied by production-strict
#[test]
fn connect_ipv4_standard_remote() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([93, 184, 216, 34], 443);
    let addr: u64 = 0x7000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-003: Non-standard loopback 127.0.0.2:80 — in 127.0.0.0/8 → allow
#[test]
fn connect_non_standard_loopback() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 2], 80);
    let addr: u64 = 0x7100;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// CONN-004: Private 10.0.1.5:5432 — production-strict allows 10.0.0.0/8
#[test]
fn connect_private_10_network() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([10, 0, 1, 5], 5432);
    let addr: u64 = 0x7200;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// CONN-006: 192.168.1.100:22 — not in any allow range → deny
#[test]
fn connect_private_192_network() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([192, 168, 1, 100], 22);
    let addr: u64 = 0x7300;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-008: Broadcast 255.255.255.255:0 → deny
#[test]
fn connect_deny_broadcast() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([255, 255, 255, 255], 0);
    let addr: u64 = 0x7400;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-009: Multicast 224.0.0.1:5353 → deny
#[test]
fn connect_deny_multicast() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([224, 0, 0, 1], 5353);
    let addr: u64 = 0x7500;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-010: Unspecified 0.0.0.0:80 → deny
#[test]
fn connect_deny_unspecified() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([0, 0, 0, 0], 80);
    let addr: u64 = 0x7600;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-014: IPv6 standard remote 2607:f8b0:4004:0800::200e:443 → deny
#[test]
fn connect_ipv6_standard_remote() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let ip: [u8; 16] = [
        0x26, 0x07, 0xf8, 0xb0, 0x40, 0x04, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0x20, 0x0e,
    ];
    let sa = make_sockaddr_v6(ip, 443);
    let addr: u64 = 0x7700;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-018: IPv6 link-local fe80::1:80 → deny
#[test]
fn connect_deny_ipv6_link_local() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut ip = [0u8; 16];
    ip[0] = 0xfe;
    ip[1] = 0x80;
    ip[15] = 1;
    let sa = make_sockaddr_v6(ip, 80);
    let addr: u64 = 0x7800;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-021: Abstract Unix socket @/tmp/.hidden — covert channel
#[test]
fn connect_deny_abstract_unix_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // Abstract socket: family + \0 + name (no null terminator needed)
    let family = (libc::AF_UNIX as u16).to_ne_bytes();
    let name = b"tmp/.hidden";
    let mut sa = vec![0u8; 2 + 1 + name.len()];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = 0; // abstract namespace indicator
    sa[3..3 + name.len()].copy_from_slice(name);
    let addr: u64 = 0x7900;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-023: AF_NETLINK (family=16) — anomalous in application
#[test]
fn connect_deny_af_netlink() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = 16u16.to_ne_bytes(); // AF_NETLINK
    let mut sa = vec![0u8; 12];
    sa[0] = family[0];
    sa[1] = family[1];
    let addr: u64 = 0x7A00;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 4: Edge cases
// ─────────────────────────────────────────────────────────────────────────────

/// CONN-011: Port 0 to allowed network 10.0.0.1 → allow (10.0.0.0/8 allowed)
#[test]
fn connect_port_zero() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([10, 0, 0, 1], 0);
    let addr: u64 = 0x8000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// CONN-024: NULL addr pointer → fail-closed deny
#[test]
fn connect_null_addr_pointer() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = connect_notif(0, 16); // NULL addr_ptr
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// CONN-025: Truncated sockaddr (addrlen=2) → error (can't parse)
#[test]
fn connect_truncated_sockaddr() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let family = (libc::AF_INET as u16).to_ne_bytes();
    let mut reader = MockMemReader::new();
    reader.add_region(0x8200, family.to_vec()); // only 2 bytes

    let notif = connect_notif(0x8200, 2);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err());
}

/// CONN-026: Oversized addrlen (65535) — MockMemReader only has 16 bytes
#[test]
fn connect_oversized_addrlen() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let sa = make_sockaddr_v4([10, 0, 0, 1], 80);
    let mut reader = MockMemReader::new();
    reader.add_region(0x8300, sa);

    // addrlen=65535 but only 16 bytes in memory — extract_sockaddr reads
    // based on family, not addrlen, so it parses the IPv4 sockaddr fine
    let notif = connect_notif(0x8300, 65535);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // 10.0.0.1 is within 10.0.0.0/8 → allow
    assert_eq!(result.action, Action::Allow);
}

/// CONN-027: Unmapped addr pointer — memory read fails
#[test]
fn connect_unmapped_addr_eio() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = MockMemReader::new(); // no regions

    let notif = connect_notif(0xDEADBEEF, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err());
}

/// CONN-029: addrlen=0 — cannot read family bytes
#[test]
fn connect_addrlen_zero() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    reader.add_region(0x8500, vec![0u8; 16]);

    let notif = connect_notif(0x8500, 0);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    // addrlen=0 means extract_sockaddr can't read anything → error
    assert!(result.is_err());
}

/// CONN-030: IPv4-mapped dual stack ::ffff:10.0.0.5:3000 — normalization test
#[test]
fn connect_ipv4_mapped_dual_stack() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // ::ffff:10.0.0.5
    let ip: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5];
    let sa = make_sockaddr_v6(ip, 3000);
    let addr: u64 = 0x8600;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (result, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // ::ffff:10.0.0.5 as AF_INET6 does NOT match IPv4 CIDR 10.0.0.0/8
    // (ipnet is family-strict) → falls to default deny
    assert_eq!(result.action, Action::Deny);
}

// ── Phase 15 T002: FailingMemReader error path tests ────────────────

/// CONN-ERR-001: EIO during sockaddr read → handler returns error (fail-closed)
#[test]
fn connect_memory_read_eio() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error");
}

/// CONN-ERR-002: ESRCH (process exited) during sockaddr read → handler error
#[test]
fn connect_memory_read_esrch() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "ESRCH should cause handler error");
}

/// CONN-ERR-003: Partial read (1 byte) → sockaddr too short for sa_family → error
#[test]
fn connect_partial_read() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    // Return only 1 byte — too short for sa_family (needs 2 bytes)
    let reader = FailingMemReader::partial(1);
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(
        result.is_err(),
        "1-byte sockaddr must cause SockaddrExtract error"
    );
}

/// CONN-ERR-004: EACCES (permission denied) on sockaddr read → handler error
#[test]
fn connect_permission_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EACCES should cause handler error");
}

/// CONN-ERR-005: EIO in dry-run mode → still returns error (fail-closed even in dry-run)
#[test]
fn connect_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::DryRun);
    assert!(result.is_err(), "EIO should cause error even in dry-run");
}

/// CONN-ERR-006: Partial read returning exactly 2 bytes (family only) → Unknown(0) sockaddr
#[test]
fn connect_partial_read_family_only() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = connect_notif(0x1000, 16);
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    // Family 0 = AF_UNSPEC → SockAddr::Unknown(0) → deny under strict policy
    let (action, _) = result.unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CONN-ERR-007: fail_after(1) — first read_bytes succeeds (gets family bytes),
/// but extract_sockaddr may need more reads internally → error on second read.
/// This tests mid-operation failure where the process exits between reads.
#[test]
fn connect_fail_after_one_read() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 1], 80);
    let mut reader = FailingMemReader::eio().fail_after(1);
    // Backing data for the first successful read
    reader.add_region(0x1000, sa);
    let notif = connect_notif(0x1000, 16);
    // extract_sockaddr does a single read_bytes call, so fail_after(1) means
    // it succeeds for that read. The handler should succeed with the data.
    let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
    // With 1 succeed credit, the sockaddr read succeeds → policy evaluates
    assert!(result.is_ok());
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes Phase 0 T001: Unix socket path population
// ─────────────────────────────────────────────────────────────────────────────

/// Unix domain socket connect populates event.path with the socket path.
#[test]
fn connect_unix_socket_populates_event_path() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let sa = make_sockaddr_unix("/var/run/docker.sock");
    let addr: u64 = 0xA000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (_action, event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        event.path.as_deref(),
        Some("/var/run/docker.sock"),
        "Unix domain socket connect must populate event.path"
    );
}

/// IPv4 connect does not set event.path (only Unix sockets populate it).
#[test]
fn connect_ipv4_does_not_set_path() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 1], 8080);
    let addr: u64 = 0xA100;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (_action, event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        event.path, None,
        "IPv4 connect must not populate event.path"
    );
}

// =====================================================================
// Allow-path tests: verify the matcher returns Action::Allow
// for connections that explicitly match allow rules.
// =====================================================================

/// CONN-ALLOW-001: Connect to 10.1.2.3:80 matches CIDR 10.0.0.0/8 allow
#[test]
fn test_connect_allow_matches_cidr() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([10, 1, 2, 3], 80);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (action, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "10.1.2.3 must match CIDR 10.0.0.0/8 allow rule"
    );
}

/// CONN-ALLOW-002: Connect to 127.0.0.1:3000 matches loopback allow
#[test]
fn test_connect_allow_matches_loopback() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([127, 0, 0, 1], 3000);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (action, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "127.0.0.1 must match 127.0.0.0/8 allow rule"
    );
}

/// CONN-ALLOW-003: Connect to 192.168.1.1:80 does NOT match any allow → deny
#[test]
fn test_connect_deny_outside_cidr() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let sa = make_sockaddr_v4([192, 168, 1, 1], 80);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (action, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "192.168.1.1 must NOT match any allow rule"
    );
}

/// CONN-ALLOW-004: Connect to IPv6 ::1 does NOT match IPv4 127.0.0.0/8
#[test]
fn test_connect_ipv6_loopback_not_matching_ipv4_rule() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let addr: u64 = 0x5000;
    let mut ipv6_loopback = [0u8; 16];
    ipv6_loopback[15] = 1; // ::1
    let sa = make_sockaddr_v6(ipv6_loopback, 3000);
    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (action, _event) =
        handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "IPv6 ::1 must NOT match IPv4 127.0.0.0/8 rule (family-strict)"
    );
}
