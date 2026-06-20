//! Tests for setsockopt() syscall handler.

use sentinel::handlers::setsockopt::handle_setsockopt;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Build a synthetic SeccompNotif for setsockopt(fd, level, optname, optval, optlen).
fn setsockopt_notif(level: u64, optname: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 54, // SYS_setsockopt on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [3, level, optname, 0x2000, 4, 0],
        },
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// setsockopt-policy.yaml: deny SO_REUSEPORT, allow SO_REUSEADDR, default allow
// ─────────────────────────────────────────────────────────────────────────────

/// SETSOCKOPT-001: SO_REUSEPORT → deny
#[test]
fn test_setsockopt_deny_reuseport() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_REUSEPORT as u64);
    let (result, event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
    assert_eq!(event.level.as_deref(), Some("SOL_SOCKET"));
    assert_eq!(event.optname.as_deref(), Some("SO_REUSEPORT"));
}

/// SETSOCKOPT-002: SO_REUSEADDR → allow (explicitly allowed)
#[test]
fn test_setsockopt_allow_reuseaddr() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_REUSEADDR as u64);
    let (result, event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
    assert_eq!(event.optname.as_deref(), Some("SO_REUSEADDR"));
}

/// SETSOCKOPT-003: SO_KEEPALIVE → allow (default action)
#[test]
fn test_setsockopt_allow_keepalive() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_KEEPALIVE as u64);
    let (result, _event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SETSOCKOPT-004: TCP_NODELAY → allow (default, different level)
#[test]
fn test_setsockopt_allow_tcp_nodelay() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::IPPROTO_TCP as u64, libc::TCP_NODELAY as u64);
    let (result, event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
    assert_eq!(event.level.as_deref(), Some("IPPROTO_TCP"));
    assert_eq!(event.optname.as_deref(), Some("TCP_NODELAY"));
}

/// SETSOCKOPT-005: SO_RCVBUF → allow (default, no specific rule)
#[test]
fn test_setsockopt_allow_rcvbuf() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_RCVBUF as u64);
    let (result, _event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// SETSOCKOPT-006: SO_REUSEPORT in dry-run → verdict=deny, action=log
#[test]
fn test_setsockopt_dryrun_reuseport() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_REUSEPORT as u64);
    let (result, _event) = handle_setsockopt(&notif, &policy, ExecutionMode::DryRun).unwrap();
    assert_eq!(result.verdict, Action::Deny);
    assert_eq!(result.action, Action::Log);
}

/// SETSOCKOPT-007: Unknown level + optname → allow (default, no rule match)
#[test]
fn test_setsockopt_unknown_level() {
    let policy = load_policy(&fixture_path("setsockopt-policy.yaml")).unwrap();
    let notif = setsockopt_notif(999, 42);
    let (result, event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
    assert!(event.level.as_deref().unwrap().starts_with("LEVEL_UNKNOWN"));
    assert!(event.optname.as_deref().unwrap().starts_with("OPT_UNKNOWN"));
}

// ─────────────────────────────────────────────────────────────────────────────
// production-strict policy: deny SO_REUSEPORT
// ─────────────────────────────────────────────────────────────────────────────

/// SETSOCKOPT-008: production-strict denies SO_REUSEPORT
#[test]
fn test_setsockopt_production_strict_deny_reuseport() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_REUSEPORT as u64);
    let (result, _event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// SETSOCKOPT-009: production-strict allows SO_REUSEADDR
#[test]
fn test_setsockopt_production_strict_allow_reuseaddr() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let notif = setsockopt_notif(libc::SOL_SOCKET as u64, libc::SO_REUSEADDR as u64);
    let (result, _event) = handle_setsockopt(&notif, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy parsing tests
// ─────────────────────────────────────────────────────────────────────────────

/// SETSOCKOPT-PARSE-001: setsockopt-policy.yaml parses without error
#[test]
fn test_setsockopt_policy_parses() {
    let result = load_policy(&fixture_path("setsockopt-policy.yaml"));
    assert!(
        result.is_ok(),
        "setsockopt-policy.yaml should parse: {:?}",
        result.err()
    );
}

/// SETSOCKOPT-PARSE-002: policy with level+optname match fields accepted by validator
#[test]
fn test_setsockopt_validator_accepts_level_optname() {
    use sentinel::policy::schema::{Action, Matches, Policy, Rule};
    use sentinel::policy::validator::validate_policy;

    let policy = Policy {
        version: "1".to_string(),
        default_action: Action::Allow,
        rules: vec![Rule {
            syscall: "setsockopt".to_string(),
            action: Action::Deny,
            matches: Some(Matches {
                path: None,
                address: None,
                port: None,
                binary: None,
                domain: None,
                socket_type: None,
                level: Some("SOL_SOCKET".to_string()),
                optname: Some("SO_REUSEPORT".to_string()),
                compiled_address: None,
                compiled_path: None,
                compiled_binary: None,
            }),
        }],
        landlock: None,
    };
    assert!(validate_policy(&policy).is_ok());
}
