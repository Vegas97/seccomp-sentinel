//! Tests for execveat() syscall handler.
//!
//! execveat(dirfd, pathname, argv, envp, flags) is the fd-relative and fileless
//! execution variant of execve. It handles AT_EMPTY_PATH (fileless execution via
//! memfd_create) and dirfd-relative paths. This is the primary mechanism attackers
//! use for container escapes and memory-resident malware.
//!
//! Tier 1 (pure logic): MockMemReader, no fork — runs on macOS + Linux.

use sentinel::handlers::execveat::handle_execveat;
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

/// AT_FDCWD — use current working directory for relative paths.
const AT_FDCWD: u64 = (-100i64) as u64;
/// AT_EMPTY_PATH — execute the file referred to by dirfd itself.
const AT_EMPTY_PATH: u64 = 0x1000;

/// Build a synthetic SeccompNotif for execveat(dirfd, pathname, argv, envp, flags).
fn execveat_notif(dirfd: i64, pathname_ptr: u64, flags: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: u32::MAX - 1,
        flags: 0,
        data: SeccompData {
            nr: 281, // SYS_execveat on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [dirfd as u64, pathname_ptr, 0x2000, 0, flags, 0],
        },
    }
}

/// Helper: add a null-terminated string to the mock reader at `addr`.
fn add_string(reader: &mut MockMemReader, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(addr, bytes);
}

// ── Basic allow/deny ──────────────────────────────────────────────────────

/// EXECVEAT-001: execveat(AT_FDCWD, "/usr/local/bin/bun", ...) — allowed
#[test]
fn execveat_allow_matching_binary() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/bun");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Allow);
    assert_eq!(event.syscall, "execveat");
}

/// EXECVEAT-002: execveat(AT_FDCWD, "/usr/bin/python3") — denied
#[test]
fn execveat_deny_non_matching_binary() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/bin/python3");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// EXECVEAT-003: execveat(AT_FDCWD, "/bin/sh") — denied by production-strict
#[test]
fn execveat_deny_shell() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/sh");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

// ── Fileless execution (AT_EMPTY_PATH) — critical attack surface ──────────

/// EXECVEAT-004: Empty pathname without AT_EMPTY_PATH → fail-closed deny.
#[test]
fn execveat_empty_path_without_flag_denied() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, ""); // empty pathname

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0); // no AT_EMPTY_PATH
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "empty pathname without AT_EMPTY_PATH must be denied (fail-closed)"
    );
}

/// EXECVEAT-005: NULL pathname pointer → fail-closed deny.
#[test]
fn execveat_null_pathname_denied() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = execveat_notif(AT_FDCWD as i64, 0, 0); // NULL pathname
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "NULL pathname must be denied (fail-closed)"
    );
}

/// EXECVEAT-006: Empty pathname with AT_EMPTY_PATH → calls resolve_fd_path.
/// Since we can't mock /proc/pid/fd/N in Tier 1, this returns a PathResolution
/// error → handler fails closed with HandlerError.
#[test]
fn execveat_empty_path_with_at_empty_path_fails_closed() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, ""); // empty pathname

    let notif = execveat_notif(999, 0x1000, AT_EMPTY_PATH); // fd 999 doesn't exist
    let result = handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(
        result.is_err(),
        "AT_EMPTY_PATH with invalid fd should error (fail-closed)"
    );
}

/// EXECVEAT-007: NULL pathname with AT_EMPTY_PATH → deny before fd resolution.
/// NULL is checked before flags, so AT_EMPTY_PATH doesn't bypass the NULL check.
#[test]
fn execveat_null_with_at_empty_path_still_denied() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = execveat_notif(999, 0, AT_EMPTY_PATH); // NULL pathname
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "NULL pathname must be denied even with AT_EMPTY_PATH"
    );
}

// ── Absolute path ignores dirfd ───────────────────────────────────────────

/// EXECVEAT-008: Absolute pathname ignores dirfd entirely.
#[test]
fn execveat_absolute_path_ignores_dirfd() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/bun");

    // dirfd=999 (doesn't exist) — should be ignored for absolute paths
    let notif = execveat_notif(999, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "absolute path should ignore dirfd and match policy"
    );
}

// ── Relative path resolution ──────────────────────────────────────────────

/// EXECVEAT-009: Relative pathname with non-AT_FDCWD dirfd → resolve_fd_path.
/// In Tier 1, /proc/pid/fd/N doesn't exist → error → fail-closed.
#[test]
fn execveat_relative_path_with_dirfd_fails_closed() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "relative/binary");

    let notif = execveat_notif(42, 0x1000, 0); // dirfd=42, doesn't exist
    let result = handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(
        result.is_err(),
        "relative path with unresolvable dirfd should error (fail-closed)"
    );
}

/// EXECVEAT-010: Relative pathname with AT_FDCWD → treated as pathname directly.
#[test]
fn execveat_relative_path_with_at_fdcwd() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "some/binary");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // "some/binary" doesn't match any allow rule → denied
    assert_eq!(action.action, Action::Deny);
}

// ── Path traversal ────────────────────────────────────────────────────────

/// EXECVEAT-011: Path traversal is normalized before matching.
#[test]
fn execveat_path_traversal_normalized() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/../../bin/sh");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "path traversal to /bin/sh must be denied after normalization"
    );
    // After normalization, binary should resolve to a /bin/sh variant
    let binary = event.binary.as_deref().unwrap();
    assert!(
        binary.ends_with("/sh"),
        "binary should end with /sh after normalization, got: {binary}"
    );
}

/// EXECVEAT-012: Simple parent directory traversal denied.
#[test]
fn execveat_dotdot_traversal() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "../../bin/sh");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

// ── Error paths (FailingMemReader) ────────────────────────────────────────

/// EXECVEAT-013: I/O error reading memory → HandlerError.
#[test]
fn execveat_memory_read_eio() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    assert!(handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).is_err());
}

/// EXECVEAT-014: Process gone → HandlerError.
#[test]
fn execveat_memory_read_esrch() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    assert!(handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).is_err());
}

/// EXECVEAT-015: Partial read (2 bytes, no null terminator) → handler either
/// errors or produces a non-matching path that gets denied.
#[test]
fn execveat_partial_read() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let result = handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce);
    if let Ok((action, _)) = result {
        assert_eq!(action.action, Action::Deny, "partial read must not allow");
    }
    // Err is also acceptable (fail-closed)
}

/// EXECVEAT-016: Permission denied → HandlerError.
#[test]
fn execveat_permission_denied() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    assert!(handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).is_err());
}

/// EXECVEAT-017: EIO in dry-run mode still returns error (fail-closed even in dry-run).
#[test]
fn execveat_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    assert!(handle_execveat(&notif, &reader, &policy, ExecutionMode::DryRun).is_err());
}

// ── Edge cases ────────────────────────────────────────────────────────────

/// EXECVEAT-018: Non-UTF8 pathname → doesn't match any allow rule → denied.
#[test]
fn execveat_non_utf8_pathname() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    // Add non-UTF8 bytes that won't match any policy rule
    reader.add_region(0x1000, vec![0xff, 0xfe, 0xfd, 0x00]);

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    // Non-UTF8 may either error or produce a non-matching path → deny either way
    let result = handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce);
    if let Ok((action, _)) = result {
        assert_eq!(action.action, Action::Deny, "non-UTF8 path must be denied");
    }
    // Err is also acceptable (fail-closed)
}

/// EXECVEAT-019: Oversized pathname → handler doesn't crash.
#[test]
fn execveat_path_max_exceeded() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    let long_path = format!("/{}", "a".repeat(5000));
    add_string(&mut reader, 0x1000, &long_path);

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let result = handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce);
    // Should not panic — either deny or error
    if let Ok((action, _)) = result {
        assert_eq!(action.action, Action::Deny);
    }
    // Err is also acceptable
}

/// EXECVEAT-020: NULL argv (args[2]=0) — handler works (doesn't read argv).
#[test]
fn execveat_null_argv_still_works() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/bun");

    // args[2] = 0 (NULL argv)
    let mut notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    notif.data.args[2] = 0;
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "handler should not depend on argv"
    );
}

// ── Dry-run mode ──────────────────────────────────────────────────────────

/// EXECVEAT-021: Denied binary becomes Log in dry-run mode.
#[test]
fn execveat_deny_becomes_log_in_dry_run() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/bin/sh");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (action, _event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::DryRun).unwrap();
    assert_eq!(
        action.action,
        Action::Log,
        "deny should become log in dry-run mode"
    );
}

// ── Event fields ──────────────────────────────────────────────────────────

/// EXECVEAT-022: Event syscall field is "execveat", not "execve".
#[test]
fn execveat_event_has_correct_syscall() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/bun");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (_action, event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(event.syscall, "execveat");
}

/// EXECVEAT-023: Event binary field is populated with resolved path.
#[test]
fn execveat_event_has_binary_field() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/usr/local/bin/bun");

    let notif = execveat_notif(AT_FDCWD as i64, 0x1000, 0);
    let (_action, event) =
        handle_execveat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert!(
        event.binary.is_some(),
        "event should have binary field populated"
    );
    assert!(
        event.binary.as_ref().unwrap().contains("bun"),
        "binary field should contain the resolved path"
    );
}
