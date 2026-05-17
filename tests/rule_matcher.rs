//! Tests for rule matching engine (Phase 3 T003).

use sentinel::inspect::sockaddr::SockAddr;
use sentinel::policy::matcher::{match_event, SyscallEvent};
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use std::net::{Ipv4Addr, Ipv6Addr};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// XCUT-009: CIDR matching — connect to 10.0.0.0/8 allowed
#[test]
fn cidr_match_allows_connect_in_range() {
    let policy = load_policy(&fixture_path("connect-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("connect");
    event.address = Some(SockAddr::V4(Ipv4Addr::new(10, 0, 1, 5), 80));
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Allow
    );
}

/// XCUT-006: Default deny — connect outside CIDR range hits catch-all deny rule
#[test]
fn cidr_miss_hits_catch_all_deny() {
    let policy = load_policy(&fixture_path("connect-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("connect");
    event.address = Some(SockAddr::V4(Ipv4Addr::new(8, 8, 8, 8), 53));
    // connect-only.yaml has a catch-all "deny connect" as last rule
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Deny
    );
}

/// XCUT-005 + XCUT-008: First-match-wins with glob — deny /etc/shadow, /app/* rule doesn't match /etc/shadow
#[test]
fn first_match_wins_deny_shadow() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/etc/shadow".to_string());
    // allow-local-only.yaml: openat allow /app/*, deny /etc/shadow
    // /etc/shadow doesn't match /app/* so first matching rule is deny /etc/shadow
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Deny
    );
}

/// XCUT-008: Glob matching — /app/foo matches /app/*
#[test]
fn glob_match_allows_app_path() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/app/foo".to_string());
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Allow
    );
}

/// XCUT-011: Port matching — bind port 9999 not in rules, falls to default deny
#[test]
fn port_match_falls_to_default_deny() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("bind");
    event.port = Some(9999);
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Deny
    );
}

/// XCUT-009: IPv6 CIDR matching
#[test]
fn ipv6_cidr_match() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let mut event = SyscallEvent::new("connect");
    event.address = Some(SockAddr::V6(Ipv6Addr::LOCALHOST, 443));
    assert_eq!(
        match_event(&policy, &event, ExecutionMode::Enforce).action,
        Action::Allow
    );
}

/// XCUT-007: default_action=allow, no matching rule → allow
#[test]
fn default_allow_unmatched_event() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let mut event = SyscallEvent::new("connect");
    event.address = Some(SockAddr::V4(Ipv4Addr::new(8, 8, 8, 8), 53));
    event.port = Some(53);
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(action.action, Action::Allow);
}

/// XCUT-010: empty rules + default_action=deny → deny
#[test]
fn empty_rules_default_deny() {
    let policy = load_policy(&fixture_path("deny-all.yaml")).unwrap();
    let event = SyscallEvent::new("connect");
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(action.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes Phase 0 T002: binary glob matching
// ─────────────────────────────────────────────────────────────────────────────

/// Binary glob pattern "/usr/bin/python*" matches "/usr/bin/python3.11".
/// Uses glob-isolation fixture where the glob rule is the ONLY path to Allow.
/// If the glob breaks, the test fails (returns Deny from default_action).
#[test]
fn binary_glob_matches_python3() {
    let policy = load_policy(&fixture_path("glob-isolation-tests.yaml")).unwrap();
    let mut event = SyscallEvent::new("execve");
    event.binary = Some("/usr/bin/python3.11".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(
        action.action,
        Action::Allow,
        "glob /usr/bin/python* must match — not default deny"
    );
}

/// Binary glob "/usr/bin/python*" does NOT match "/usr/local/bin/node".
/// Uses glob-isolation fixture — node falls through to default deny because
/// no glob rule matches it, proving the glob doesn't over-match.
#[test]
fn binary_glob_no_match_different_binary() {
    let policy = load_policy(&fixture_path("glob-isolation-tests.yaml")).unwrap();
    let mut event = SyscallEvent::new("execve");
    event.binary = Some("/usr/local/bin/node".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(
        action.action,
        Action::Deny,
        "/usr/local/bin/node must NOT match /usr/bin/python* or /usr/bin/apt*"
    );
}

/// Exact binary path still works (no regression from glob change).
#[test]
fn binary_exact_match_still_works() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut event = SyscallEvent::new("execve");
    event.binary = Some("/usr/local/bin/bun".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    // bun is the only allowed binary in production-strict
    assert_eq!(action.action, Action::Allow);
}

/// Binary glob "/usr/bin/apt*" matches "/usr/bin/apt-get".
/// Uses glob-isolation fixture where the glob rule is the only path to Allow.
#[test]
fn binary_glob_matches_apt_get() {
    let policy = load_policy(&fixture_path("glob-isolation-tests.yaml")).unwrap();
    let mut event = SyscallEvent::new("execve");
    event.binary = Some("/usr/bin/apt-get".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(
        action.action,
        Action::Allow,
        "glob /usr/bin/apt* must match — not default deny"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes Phase 3 T003: adversarial overlapping rules
// ─────────────────────────────────────────────────────────────────────────────

/// First-match-wins: narrow deny for /etc/shadow beats broad allow for /etc/*.
#[test]
fn overlapping_rules_first_match_deny_wins() {
    let policy = load_policy(&fixture_path("adversarial-overlap.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/etc/shadow".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(
        action.action,
        Action::Deny,
        "/etc/shadow must be denied by first rule"
    );
}

/// Non-shadow /etc/ paths match the broader allow rule.
#[test]
fn overlapping_rules_non_shadow_allowed() {
    let policy = load_policy(&fixture_path("adversarial-overlap.yaml")).unwrap();
    let mut event = SyscallEvent::new("openat");
    event.path = Some("/etc/hostname".to_string());
    let action = match_event(&policy, &event, ExecutionMode::Enforce);
    assert_eq!(
        action.action,
        Action::Allow,
        "/etc/hostname should be allowed by second rule"
    );
}
