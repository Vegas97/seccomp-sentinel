//! Tests that CLI/run paths handle invalid input gracefully without panicking.
//!
//! Tier 1: empty command check runs cross-platform.
//! Tier 2: null-byte-in-argument check requires Linux (run_supervised is Linux-only).

use sentinel::cli::args::Cli;
use sentinel::cli::run::run;
use sentinel::policy::mode::ExecutionMode;

/// Empty command vector should return a clean error, not panic.
#[test]
fn empty_command_returns_error() {
    let cli = Cli {
        policy: std::path::PathBuf::from("tests/fixtures/policies/allow-all.yaml"),
        alert_url: None,
        health_port: 0,
        log_level: "error".to_string(),
        alert_batch_size: None,
        alert_queue_size: None,
        alert_mode: "violations".to_string(),
        command: None,
        run_command: vec![],
    };
    let result = run(&cli, ExecutionMode::Enforce);
    assert!(result.is_err(), "empty command should produce an error");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("no command"),
        "error message should mention missing command, got: {msg}"
    );
}

/// Command argument containing a null byte should return a clean error, not panic.
#[cfg(target_os = "linux")]
#[test]
fn cstring_with_null_byte_returns_error() {
    let cli = Cli {
        policy: std::path::PathBuf::from("tests/fixtures/policies/allow-all.yaml"),
        alert_url: None,
        health_port: 0,
        log_level: "error".to_string(),
        alert_batch_size: None,
        alert_queue_size: None,
        alert_mode: "violations".to_string(),
        command: None,
        run_command: vec!["/bin/echo".to_string(), "hello\0world".to_string()],
    };
    let result = run(&cli, ExecutionMode::Enforce);
    assert!(
        result.is_err(),
        "null byte in argument should produce an error, not panic"
    );
}
