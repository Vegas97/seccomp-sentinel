//! Tests for ptrace() syscall handler (Phase 4 T005).

use sentinel::handlers::ptrace::handle_ptrace;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Build a synthetic SeccompNotif for ptrace(request, pid, addr, data).
fn ptrace_notif(request: u64, target_pid: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 101, // SYS_ptrace on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [request, target_pid, 0, 0, 0, 0],
        },
    }
}

/// PTRC-002: PTRACE_ATTACH(16) → Kill (production-strict kills all ptrace)
#[test]
fn test_ptrace_deny_attach() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(16, 42); // PTRACE_ATTACH
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-003: PTRACE_SEIZE(0x4206) → Kill
#[test]
fn test_ptrace_deny_seize() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(0x4206, 42); // PTRACE_SEIZE
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-006: PTRACE_POKETEXT(4) → Kill (injection)
#[test]
fn test_ptrace_deny_poketext() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(4, 42); // PTRACE_POKETEXT
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-008: PTRACE_SETREGS(13) → Kill (redirect execution)
#[test]
fn test_ptrace_deny_setregs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(13, 42); // PTRACE_SETREGS
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-013: ptrace targeting PID 1 → always Deny (sentinel escape attempt)
#[test]
fn test_ptrace_deny_target_pid1() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let notif = ptrace_notif(16, 1); // PTRACE_ATTACH on PID 1
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    // Even with allow-all policy, PID 1 targeting is always denied
    assert_eq!(result.action, Action::Deny);
}

/// PTRC-001: PTRACE_TRACEME(0) → Deny (allow-local-only denies all ptrace)
#[test]
fn test_ptrace_traceme() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let notif = ptrace_notif(0, 0); // PTRACE_TRACEME, pid=0
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// PTRC-011: PTRACE_SYSCALL(24) → Kill
#[test]
fn test_ptrace_deny_syscall_intercept() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(24, 42); // PTRACE_SYSCALL
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

// ─────────────────────────────────────────────────────────────────────────────
// New tests: Phases 1-4
// ─────────────────────────────────────────────────────────────────────────────

/// PTRC-004: PTRACE_PEEKTEXT(1) → Kill
#[test]
fn test_ptrace_deny_peektext() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(1, 1234); // PTRACE_PEEKTEXT
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-005: PTRACE_PEEKDATA(2) → Kill
#[test]
fn test_ptrace_deny_peekdata() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(2, 1234); // PTRACE_PEEKDATA
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-007: PTRACE_POKEDATA(5) → Kill
#[test]
fn test_ptrace_deny_pokedata() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(5, 1234); // PTRACE_POKEDATA
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-009: PTRACE_SETREGSET(16901) → Kill
#[test]
fn test_ptrace_deny_setregset() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(0x4205, 1234); // PTRACE_SETREGSET = 0x4205
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-010: PTRACE_GETREGS(12) → Kill
#[test]
fn test_ptrace_deny_getregs() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(12, 1234); // PTRACE_GETREGS
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-012: PTRACE_SINGLESTEP(9) → Kill
#[test]
fn test_ptrace_deny_singlestep() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(9, 1234); // PTRACE_SINGLESTEP
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-014: pid=0 with PTRACE_ATTACH (non-TRACEME) → Kill
#[test]
fn test_ptrace_pid_zero_non_traceme() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(16, 0); // PTRACE_ATTACH, pid=0
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-015: Nonexistent PID 99999 → Kill
#[test]
fn test_ptrace_nonexistent_pid() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(16, 99999); // PTRACE_ATTACH, pid=99999
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-016: PTRACE_DETACH(17) → Kill
#[test]
fn test_ptrace_deny_detach() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(17, 1234); // PTRACE_DETACH
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}

/// PTRC-017: PTRACE_CONT(7) → Kill
#[test]
fn test_ptrace_deny_cont() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = ptrace_notif(7, 1234); // PTRACE_CONT
    let (result, _event) = handle_ptrace(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Kill);
}
