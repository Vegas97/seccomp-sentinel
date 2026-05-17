//! Tests for execution mode and rule priority (Phase 3 T004).

use sentinel::inspect::sockaddr::SockAddr;
use sentinel::policy::matcher::{match_event, SyscallEvent};
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use std::net::Ipv4Addr;

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Log action: syscall is allowed but flagged for logging
#[test]
fn log_action_returns_log() {
    let policy = load_policy(&fixture_path("dry-run-monitor.yaml")).unwrap();
    let mut event = SyscallEvent::new("connect");
    event.address = Some(SockAddr::V4(Ipv4Addr::new(169, 254, 169, 254), 80));
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(action.action, Action::Log);
}

/// Dry-run mode: deny rule returns log instead of deny
#[test]
fn dry_run_deny_becomes_log() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/etc/shadow".to_string());
    // In enforce mode this is deny
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Deny
    );
    // In dry-run mode deny becomes log
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::DryRun).action,
        Action::Log
    );
}

/// Dry-run mode: kill rule returns log instead of kill
#[test]
fn dry_run_kill_becomes_log() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // production-strict has kill for ptrace
    let event = SyscallEvent::new("ptrace");
    let enforce_action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(enforce_action.action, Action::Kill);
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::DryRun).action,
        Action::Log
    );
}

/// Dry-run mode: allow rule stays allow
#[test]
fn dry_run_allow_stays_allow() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/app/foo".to_string());
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::DryRun).action,
        Action::Allow
    );
}

/// XCUT-005: First-match-wins with overlapping rules
#[test]
fn overlapping_rules_first_match_wins() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    // production-strict denies /etc/shadow before allowing other /etc/* paths
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/etc/shadow".to_string());
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Deny
    );
}
