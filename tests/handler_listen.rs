//! Tests for listen() syscall handler.

use sentinel::handlers::listen::handle_listen;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Build a synthetic SeccompNotif for listen(fd, backlog).
fn listen_notif(fd: u64, backlog: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 50, // SYS_listen on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [fd, backlog, 0, 0, 0, 0],
        },
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// listen-policy.yaml: allow port 3000, default deny
// ─────────────────────────────────────────────────────────────────────────────

/// LISTEN-001: listen on allowed port 3000 → allow
#[test]
fn test_listen_allow_declared_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, event) =
        handle_listen(&notif, Some(3000), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
    assert_eq!(event.port, Some(3000));
}

/// LISTEN-002: listen on unauthorized port 4444 → deny
#[test]
fn test_listen_deny_unauthorized_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, event) =
        handle_listen(&notif, Some(4444), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
    assert_eq!(event.port, Some(4444));
}

/// LISTEN-003: listen with unknown bound port (None) → deny (port-specific policy)
#[test]
fn test_listen_deny_unknown_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, event) = handle_listen(&notif, None, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
    assert_eq!(event.port, None);
}

/// LISTEN-004: listen on port 0 (ephemeral) → deny
#[test]
fn test_listen_deny_ephemeral_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) = handle_listen(&notif, Some(0), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// LISTEN-005: listen on port 80 → deny
#[test]
fn test_listen_deny_privileged_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(80), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// LISTEN-006: dry-run mode → verdict=deny, action=log for unauthorized port
#[test]
fn test_listen_dryrun_unauthorized_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(4444), &policy, ExecutionMode::DryRun).unwrap();
    assert_eq!(result.verdict, Action::Deny);
    assert_eq!(result.action, Action::Log);
}

/// LISTEN-007: dry-run mode → allow stays allow for declared port
#[test]
fn test_listen_dryrun_allowed_port() {
    let policy = load_policy(&fixture_path("listen-policy.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(3000), &policy, ExecutionMode::DryRun).unwrap();
    assert_eq!(result.verdict, Action::Allow);
    assert_eq!(result.action, Action::Allow);
}

// ─────────────────────────────────────────────────────────────────────────────
// Catch-all policy tests (libkrun / incomplete procfs scenario)
// ─────────────────────────────────────────────────────────────────────────────

/// LISTEN-010: catch-all listen rule allows even when bound_port is None.
///
/// This is the libkrun scenario: procfs doesn't expose /proc/net/tcp6,
/// so the fd-to-port lookup returns None. A catch-all rule (no port
/// constraint) must still allow the listen.
#[test]
fn test_listen_catchall_allows_unknown_port() {
    let policy = load_policy(&fixture_path("listen-catchall.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, event) = handle_listen(&notif, None, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
    assert_eq!(event.port, None);
}

/// LISTEN-011: catch-all listen rule allows when port IS known too.
#[test]
fn test_listen_catchall_allows_known_port() {
    let policy = load_policy(&fixture_path("listen-catchall.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(3000), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

// ─────────────────────────────────────────────────────────────────────────────
// production-strict policy tests
// ─────────────────────────────────────────────────────────────────────────────

/// LISTEN-008: production-strict allows listen on port 3000
#[test]
fn test_listen_production_strict_allow() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(3000), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// LISTEN-009: production-strict denies listen on port 8080
#[test]
fn test_listen_production_strict_deny() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = listen_notif(3, 128);
    let (result, _event) =
        handle_listen(&notif, Some(8080), &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy parsing tests
// ─────────────────────────────────────────────────────────────────────────────

/// LISTEN-PARSE-001: listen-policy.yaml parses without error
#[test]
fn test_listen_policy_parses() {
    let result = load_policy(&fixture_path("listen-policy.yaml"));
    assert!(
        result.is_ok(),
        "listen-policy.yaml should parse: {:?}",
        result.err()
    );
}

/// LISTEN-PARSE-002: policy with port match field accepted by validator for listen
#[test]
fn test_listen_validator_accepts_port() {
    use sentinel::policy::schema::{Action, Matches, Policy, Rule};
    use sentinel::policy::validator::validate_policy;

    let policy = Policy {
        version: "1".to_string(),
        default_action: Action::Deny,
        rules: vec![Rule {
            syscall: "listen".to_string(),
            action: Action::Allow,
            matches: Some(Matches {
                path: None,
                address: None,
                port: Some(3000),
                binary: None,
                domain: None,
                socket_type: None,
                level: None,
                optname: None,
                compiled_address: None,
                compiled_path: None,
                compiled_binary: None,
            }),
        }],
        landlock: None,
    };
    assert!(validate_policy(&policy).is_ok());
}

/// LISTEN-PARSE-003: validator rejects listen with path (unsupported field)
#[test]
fn test_listen_validator_rejects_path() {
    use sentinel::policy::schema::{Action, Matches, Policy, Rule};
    use sentinel::policy::validator::validate_policy;

    let policy = Policy {
        version: "1".to_string(),
        default_action: Action::Deny,
        rules: vec![Rule {
            syscall: "listen".to_string(),
            action: Action::Allow,
            matches: Some(Matches {
                path: Some("/tmp/*".to_string()),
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
            }),
        }],
        landlock: None,
    };
    let err = validate_policy(&policy).unwrap_err();
    assert!(err.to_string().contains("does not support 'path'"));
}
