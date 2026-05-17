//! Tests for policy file loading and validation (Phase 3 T002).

use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::policy::validator::validate_policy;

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

#[test]
fn parse_valid_yaml_file() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    assert_eq!(policy.version, "1");
    assert_eq!(policy.default_action, Action::Deny);
    assert_eq!(policy.rules.len(), 11);
    validate_policy(&policy).unwrap();
}

#[test]
fn parse_valid_json_file() {
    let policy = load_policy(&fixture_path("allow-local-only.json")).unwrap();
    assert_eq!(policy.version, "1");
    assert_eq!(policy.default_action, Action::Deny);
    assert_eq!(policy.rules.len(), 3);
    validate_policy(&policy).unwrap();
}

#[test]
fn invalid_cidr_returns_validation_error() {
    // load_policy now calls validate_policy internally, so invalid
    // policies are rejected at load time.
    let err = load_policy(&fixture_path("invalid-bad-cidr.yaml")).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("999.0.0.0/8"),
        "expected CIDR in error, got: {msg}"
    );
}

#[test]
fn invalid_version_returns_validation_error() {
    let err = load_policy(&fixture_path("invalid-bad-version.yaml")).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("version"),
        "expected 'version' in error, got: {msg}"
    );
}

#[test]
fn file_not_found_returns_io_error() {
    let result = load_policy(&fixture_path("nonexistent.yaml"));
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("No such file")
            || err.to_string().contains("not found")
            || err.to_string().contains("os error 2"),
        "expected file-not-found error, got: {err}"
    );
}
