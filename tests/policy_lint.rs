//! Tests for semantic policy linting (audit-fixes Phase 0 T003).
//!
//! Validates that `validate_policy()` rejects rules where match fields
//! don't align with what the handler for that syscall actually populates.

use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::{Action, Matches, Policy, Rule};
use sentinel::policy::validator::validate_policy;

/// Helper: build a minimal policy with one rule.
fn policy_with_rule(syscall: &str, matches: Matches) -> Policy {
    let mut policy = Policy {
        version: "1".to_string(),
        default_action: Action::Deny,
        rules: vec![Rule {
            syscall: syscall.to_string(),
            action: Action::Deny,
            matches: Some(matches),
        }],
        landlock: None,
    };
    sentinel::policy::schema::compile_policy(&mut policy);
    policy
}

/// Helper: empty matches with all fields None.
fn empty_matches() -> Matches {
    Matches {
        path: None,
        address: None,
        port: None,
        binary: None,
        domain: None,
        socket_type: None,
        level: None,
        optname: None,
        compiled_address: None,
        compiled_path: None,
        compiled_binary: None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Positive: valid field combinations accepted
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn lint_accepts_connect_with_address() {
    let mut m = empty_matches();
    m.address = Some("10.0.0.0/8".to_string());
    let policy = policy_with_rule("connect", m);
    assert!(validate_policy(&policy).is_ok());
}

#[test]
fn lint_accepts_connect_with_path() {
    let mut m = empty_matches();
    m.path = Some("/var/run/docker.sock".to_string());
    let policy = policy_with_rule("connect", m);
    assert!(validate_policy(&policy).is_ok());
}

#[test]
fn lint_accepts_execve_with_binary() {
    let mut m = empty_matches();
    m.binary = Some("/usr/bin/python*".to_string());
    let policy = policy_with_rule("execve", m);
    assert!(validate_policy(&policy).is_ok());
}

#[test]
fn lint_accepts_openat_with_path() {
    let mut m = empty_matches();
    m.path = Some("/etc/*".to_string());
    let policy = policy_with_rule("openat", m);
    assert!(validate_policy(&policy).is_ok());
}

#[test]
fn lint_accepts_socket_with_domain_and_type() {
    let mut m = empty_matches();
    m.domain = Some("AF_INET".to_string());
    m.socket_type = Some("SOCK_RAW".to_string());
    let policy = policy_with_rule("socket", m);
    assert!(validate_policy(&policy).is_ok());
}

// ─────────────────────────────────────────────────────────────────────────────
// Negative: invalid field combinations rejected
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn lint_rejects_connect_with_binary() {
    let mut m = empty_matches();
    m.binary = Some("/bin/sh".to_string());
    let policy = policy_with_rule("connect", m);
    let err = validate_policy(&policy).unwrap_err();
    assert!(
        err.to_string().contains("does not support 'binary'"),
        "expected binary lint error, got: {err}"
    );
}

#[test]
fn lint_rejects_execve_with_port() {
    let mut m = empty_matches();
    m.port = Some(8080);
    let policy = policy_with_rule("execve", m);
    let err = validate_policy(&policy).unwrap_err();
    assert!(
        err.to_string().contains("does not support 'port'"),
        "expected port lint error, got: {err}"
    );
}

#[test]
fn lint_rejects_execve_with_address() {
    let mut m = empty_matches();
    m.address = Some("10.0.0.0/8".to_string());
    let policy = policy_with_rule("execve", m);
    let err = validate_policy(&policy).unwrap_err();
    assert!(
        err.to_string().contains("does not support 'address'"),
        "expected address lint error, got: {err}"
    );
}

#[test]
fn lint_rejects_openat_with_port() {
    let mut m = empty_matches();
    m.port = Some(3000);
    let policy = policy_with_rule("openat", m);
    let err = validate_policy(&policy).unwrap_err();
    assert!(
        err.to_string().contains("does not support 'port'"),
        "expected port lint error, got: {err}"
    );
}

#[test]
fn lint_rejects_socket_with_path() {
    let mut m = empty_matches();
    m.path = Some("/var/run/*".to_string());
    let policy = policy_with_rule("socket", m);
    let err = validate_policy(&policy).unwrap_err();
    assert!(
        err.to_string().contains("does not support 'path'"),
        "expected path lint error, got: {err}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture validation: production-strict has no dead rules
// ─────────────────────────────────────────────────────────────────────────────

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

#[test]
fn production_strict_passes_lint() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    validate_policy(&policy).expect("production-strict.yaml should pass all lints");
}
