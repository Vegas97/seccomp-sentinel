//! Tests for fchmodat() syscall handler.

use sentinel::handlers::fchmodat::handle_fchmodat;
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

/// AT_FDCWD constant.
const AT_FDCWD: u64 = libc::AT_FDCWD as u64;

/// Build a synthetic SeccompNotif for fchmodat(dirfd, pathname, mode, flags).
fn fchmodat_notif(dirfd: u64, pathname_ptr: u64, mode: u64, flags: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 268, // SYS_fchmodat on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [dirfd, pathname_ptr, mode, flags, 0, 0],
        },
    }
}

/// Helper: add a null-terminated string to the mock reader at `addr`.
fn add_string(reader: &mut MockMemReader, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(addr, bytes);
}

// ─────────────────────────────────────────────────────────────────────────────
// Blanket deny tests
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-001: Blanket deny — fchmodat with no match criteria → deny
#[test]
fn test_fchmodat_blanket_deny() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-002: Blanket deny — setuid mode (04755) → deny
#[test]
fn test_fchmodat_blanket_deny_setuid() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/sh");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o4755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-003: Blanket deny — setgid mode (02755) → deny
#[test]
fn test_fchmodat_blanket_deny_setgid() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/bin/crontab");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o2755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Path-based policy tests
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-004: Path-based allow — /tmp/test-file matches /tmp/* → allow
#[test]
fn test_fchmodat_path_allow_tmp() {
    let policy = load_policy(&fixture_path("fchmodat-path-policy.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Allow);
}

/// CHMOD-005: Path-based deny — /etc/shadow → deny
#[test]
fn test_fchmodat_path_deny_etc_shadow() {
    let policy = load_policy(&fixture_path("fchmodat-path-policy.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/etc/shadow");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o644, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-006: Path-based allow — /home/user/file (no specific rule, falls through to allow)
#[test]
fn test_fchmodat_path_fallthrough_allow() {
    let policy = load_policy(&fixture_path("fchmodat-path-policy.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/home/user/file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o644, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Allow);
}

// ─────────────────────────────────────────────────────────────────────────────
// Fail-closed edge cases
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-007: NULL pathname → fail-closed deny
#[test]
fn test_fchmodat_null_pathname() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = fchmodat_notif(AT_FDCWD, 0, 0o755, 0); // NULL pathname
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-008: Empty pathname → fail-closed deny
#[test]
fn test_fchmodat_empty_pathname() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, ""); // empty string

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-009: Relative path with AT_FDCWD — /proc doesn't exist on macOS → deny
#[test]
fn test_fchmodat_relative_path_deny() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "relative-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Relative path with AT_FDCWD → resolve_cwd fails on macOS → fail-closed deny
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-010: dirfd resolution — dirfd=5, relative path, /proc not available → deny
#[test]
fn test_fchmodat_dirfd_resolution_fails() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "secret.key");

    let notif = fchmodat_notif(5, 0x1000, 0o755, 0); // dirfd=5, not AT_FDCWD
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-011: Path traversal "../../../etc/shadow" → fail-closed deny
#[test]
fn test_fchmodat_path_traversal() {
    let policy = load_policy(&fixture_path("fchmodat-path-policy.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "../../../etc/shadow");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o4755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Relative path → resolve_cwd fails on macOS → deny
    assert_eq!(action.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// DryRun mode
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-012: DryRun mode — deny is downgraded to Log
#[test]
fn test_fchmodat_dry_run_downgrades_deny() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::DryRun).unwrap();
    assert_eq!(action.action, Action::Log);
}

// ─────────────────────────────────────────────────────────────────────────────
// SyscallEvent field verification
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-013: Event has correct syscall name
#[test]
fn test_fchmodat_event_syscall_name() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (_action, event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(event.syscall, "fchmodat");
}

/// CHMOD-014: Event has resolved path
#[test]
fn test_fchmodat_event_has_path() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/sh");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o4755, 0);
    let (_action, event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(event.path.as_deref(), Some("/bin/sh"));
}

// ─────────────────────────────────────────────────────────────────────────────
// FailingMemReader error path tests
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-ERR-001: EIO during pathname read → handler returns error
#[test]
fn fchmodat_memory_read_eio() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let result = handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error");
}

/// CHMOD-ERR-002: ESRCH (process exited) during pathname read → handler error
#[test]
fn fchmodat_memory_read_esrch() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let result = handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "ESRCH should cause handler error");
}

/// CHMOD-ERR-003: Partial read (zero bytes) → empty pathname → deny
#[test]
fn fchmodat_partial_read() {
    let policy = load_policy(&fixture_path("deny-fchmodat.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _) = handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// CHMOD-ERR-004: EACCES on pathname read → handler error
#[test]
fn fchmodat_permission_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let result = handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EACCES should cause handler error");
}

/// CHMOD-ERR-005: EIO in dry-run mode → still returns error
#[test]
fn fchmodat_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let result = handle_fchmodat(&notif, &reader, &policy, ExecutionMode::DryRun);
    assert!(result.is_err(), "EIO should cause error even in dry-run");
}

// ─────────────────────────────────────────────────────────────────────────────
// Production-strict policy tests (after updating production-strict.yaml)
// ─────────────────────────────────────────────────────────────────────────────

/// CHMOD-015: production-strict denies all fchmodat
#[test]
fn test_fchmodat_production_strict_deny() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = fchmodat_notif(AT_FDCWD, 0x1000, 0o755, 0);
    let (action, _event) =
        handle_fchmodat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}
