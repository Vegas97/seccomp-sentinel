//! Tests for mount() syscall handler (Phase 4 T005).

use sentinel::handlers::mount::handle_mount;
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

/// Build a synthetic SeccompNotif for mount(source, target, fstype, flags, data).
fn mount_notif(source_ptr: u64, target_ptr: u64, fstype_ptr: u64, flags: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 165, // SYS_mount on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [source_ptr, target_ptr, fstype_ptr, flags, 0, 0],
        },
    }
}

/// Helper: add a null-terminated string to the mock reader.
fn add_string(reader: &mut MockMemReader, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(addr, bytes);
}

/// MNT-001: mount fstype="proc" → Deny (production-strict denies all mount)
#[test]
fn test_mount_deny_proc() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "proc");
    add_string(&mut reader, 0x2000, "/proc");
    add_string(&mut reader, 0x3000, "proc");

    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-003: mount fstype="cgroup2" → Deny (CVE-2022-0492)
#[test]
fn test_mount_deny_cgroup() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "cgroup2");
    add_string(&mut reader, 0x2000, "/sys/fs/cgroup");
    add_string(&mut reader, 0x3000, "cgroup2");

    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-008: MS_BIND flag → Deny
#[test]
fn test_mount_deny_bind_mount() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/src");
    add_string(&mut reader, 0x2000, "/dst");

    // MS_BIND = 4096
    let notif = mount_notif(0x1000, 0x2000, 0, 4096);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-009: MS_REMOUNT without MS_RDONLY → Deny
#[test]
fn test_mount_deny_remount_rw() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x2000, "/");

    // MS_REMOUNT = 32
    let notif = mount_notif(0, 0x2000, 0, 32);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-004: fstype="debugfs" → Deny
#[test]
fn test_mount_deny_debugfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x2000, "/sys/kernel/debug");
    add_string(&mut reader, 0x3000, "debugfs");

    let notif = mount_notif(0, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-011: source="/dev/sda1" → Deny (block device)
#[test]
fn test_mount_deny_block_device() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/dev/sda1");
    add_string(&mut reader, 0x2000, "/mnt");
    add_string(&mut reader, 0x3000, "ext4");

    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-015: NULL source pointer → still Deny (mount denied by policy)
#[test]
fn test_mount_null_source() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x2000, "/proc");
    add_string(&mut reader, 0x3000, "proc");

    let notif = mount_notif(0, 0x2000, 0x3000, 0); // NULL source
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-016: NULL fstype with MS_BIND flag → Deny
#[test]
fn test_mount_null_fstype() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/src");
    add_string(&mut reader, 0x2000, "/dst");

    // MS_BIND = 4096, NULL fstype
    let notif = mount_notif(0x1000, 0x2000, 0, 4096);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// New tests: Phases 2-4
// ─────────────────────────────────────────────────────────────────────────────

/// MNT-002: Mount sysfs → Deny
#[test]
fn test_mount_deny_sysfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "sysfs");
    add_string(&mut reader, 0x2000, "/sys");
    add_string(&mut reader, 0x3000, "sysfs");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-005: Mount tracefs → Deny
#[test]
fn test_mount_deny_tracefs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x2000, "/sys/kernel/tracing");
    add_string(&mut reader, 0x3000, "tracefs");
    let notif = mount_notif(0, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-006: Mount bpf → Deny
#[test]
fn test_mount_deny_bpf() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x2000, "/sys/fs/bpf");
    add_string(&mut reader, 0x3000, "bpf");
    let notif = mount_notif(0, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-007: Mount tmpfs → Deny
#[test]
fn test_mount_deny_tmpfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "tmpfs");
    add_string(&mut reader, 0x2000, "/tmp");
    add_string(&mut reader, 0x3000, "tmpfs");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-010: MS_MOVE mount → Deny
#[test]
fn test_mount_deny_move() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/old");
    add_string(&mut reader, 0x2000, "/new");
    // MS_MOVE = 8192
    let notif = mount_notif(0x1000, 0x2000, 0, 8192);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-012: NFS mount → Deny
#[test]
fn test_mount_deny_nfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "10.0.0.1:/exports");
    add_string(&mut reader, 0x2000, "/mnt/nfs");
    add_string(&mut reader, 0x3000, "nfs");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-013: Overlay filesystem → Deny
#[test]
fn test_mount_deny_overlayfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "overlay");
    add_string(&mut reader, 0x2000, "/merged");
    add_string(&mut reader, 0x3000, "overlay");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-014: Mount securityfs → Deny
#[test]
fn test_mount_deny_securityfs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "securityfs");
    add_string(&mut reader, 0x2000, "/sys/kernel/security");
    add_string(&mut reader, 0x3000, "securityfs");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-017: NULL target → fail-closed deny
#[test]
fn test_mount_null_target() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "tmpfs");
    add_string(&mut reader, 0x3000, "tmpfs");
    let notif = mount_notif(0x1000, 0, 0x3000, 0); // NULL target
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// MNT-018: Mount without security flags (no MS_NOSUID, no MS_NOEXEC) → Deny
#[test]
fn test_mount_missing_security_flags() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/dev/sda1");
    add_string(&mut reader, 0x2000, "/mnt");
    add_string(&mut reader, 0x3000, "ext4");
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0); // flags=0, no safety flags
    let (result, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ── Phase 15 T002: FailingMemReader error path tests ────────────────

/// MNT-ERR-001: EIO during target path read → handler returns error
#[test]
fn mount_memory_read_eio() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let result = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error");
}

/// MNT-ERR-002: ESRCH (process exited) during target path read → handler error
#[test]
fn mount_memory_read_esrch() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let result = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "ESRCH should cause handler error");
}

/// MNT-ERR-003: Partial read (zero bytes target) → empty target → deny
#[test]
fn mount_partial_read() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (action, _) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// MNT-ERR-004: EACCES on target path read → handler error
#[test]
fn mount_permission_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let result = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EACCES should cause handler error");
}

/// MNT-ERR-005: EIO in dry-run mode → still returns error
#[test]
fn mount_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let result = handle_mount(&notif, &reader, &policy, ExecutionMode::DryRun);
    assert!(result.is_err(), "EIO should cause error even in dry-run");
}

/// MNT-ERR-006: fail_after(0) on mount target read → immediate error
#[test]
fn mount_fail_after_zero() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio().fail_after(0);
    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let result = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "fail_after(0) should fail on first read");
}

// =====================================================================
// Allow-path tests: verify the matcher returns Action::Allow
// for mount calls matching explicit allow rules.
// =====================================================================

/// MNT-ALLOW-001: mount target /tmp/overlay matches exact path allow rule
#[test]
fn test_mount_allow_matching_path() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "tmpfs");
    add_string(&mut reader, 0x2000, "/tmp/overlay");
    add_string(&mut reader, 0x3000, "tmpfs");

    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (action, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "mount at /tmp/overlay must match allow rule"
    );
}

/// MNT-ALLOW-002: mount target /mnt/escape does NOT match → deny
#[test]
fn test_mount_deny_no_matching_rule() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "ext4");
    add_string(&mut reader, 0x2000, "/mnt/escape");
    add_string(&mut reader, 0x3000, "ext4");

    let notif = mount_notif(0x1000, 0x2000, 0x3000, 0);
    let (action, _event) = handle_mount(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "/mnt/escape must NOT match any allow rule"
    );
}
