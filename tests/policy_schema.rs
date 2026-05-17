//! Tests for policy file schema deserialization (Phase 3 T001).

use sentinel::policy::schema::{Action, Policy};
use std::fs;

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

#[test]
fn deserialize_yaml_policy() {
    let content = fs::read_to_string(fixture_path("allow-local-only.yaml")).unwrap();
    let policy: Policy = serde_yaml_ng::from_str(&content).unwrap();
    assert_eq!(policy.version, "1");
    assert_eq!(policy.default_action, Action::Deny);
    assert_eq!(policy.rules.len(), 11);
    assert_eq!(policy.rules[0].syscall, "connect");
    assert_eq!(policy.rules[0].action, Action::Allow);
    let matches = policy.rules[0].matches.as_ref().unwrap();
    assert_eq!(matches.address.as_deref(), Some("127.0.0.0/8"));
}

#[test]
fn deserialize_json_policy() {
    let content = fs::read_to_string(fixture_path("allow-all.json")).unwrap();
    let policy: Policy = serde_json::from_str(&content).unwrap();
    assert_eq!(policy.version, "1");
    assert_eq!(policy.default_action, Action::Allow);
    assert!(policy.rules.is_empty());
}

#[test]
fn invalid_action_returns_error() {
    let content = fs::read_to_string(fixture_path("invalid-bad-action.yaml")).unwrap();
    let result = serde_yaml_ng::from_str::<Policy>(&content);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown variant"),
        "expected 'unknown variant' in error, got: {err}"
    );
}

#[test]
fn missing_version_returns_error() {
    let yaml = "default_action: deny\nrules: []\n";
    let result = serde_yaml_ng::from_str::<Policy>(yaml);
    assert!(result.is_err(), "missing version should fail");
}

#[test]
fn default_action_defaults_to_deny() {
    let content = fs::read_to_string(fixture_path("no-default-action.yaml")).unwrap();
    let policy: Policy = serde_yaml_ng::from_str(&content).unwrap();
    assert_eq!(policy.default_action, Action::Deny);
    assert!(policy.rules.is_empty());
}
