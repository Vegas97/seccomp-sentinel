//! Phase 14 T001 — handler error logging tests (Tier 1).
//!
//! Validates that `LogEvent` with type `HandlerError` can be constructed
//! with pid, syscall, and error fields, and serializes correctly.

use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::schema::Action;

/// A handler error produces a log event with type "handler_error".
#[test]
fn handler_error_produces_log_event() {
    let event = LogEvent::new(LogLevel::Warn, LogEventType::HandlerError)
        .with_syscall("connect")
        .with_pid(1234)
        .with_action(Action::Deny)
        .with_details(serde_json::json!({
            "error": "failed to read /proc/1234/mem: permission denied"
        }));

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["event"], "handler_error");
    assert_eq!(parsed["level"], "warn");
}

/// Handler error log event contains pid and syscall fields.
#[test]
fn handler_error_includes_pid_and_syscall() {
    let event = LogEvent::new(LogLevel::Warn, LogEventType::HandlerError)
        .with_syscall("execve")
        .with_pid(5678)
        .with_action(Action::Deny)
        .with_details(serde_json::json!({
            "error": "null pointer in argv"
        }));

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["pid"], 5678);
    assert_eq!(parsed["syscall"], "execve");
}

/// Handler error log event contains the error message in details.
#[test]
fn handler_error_includes_error_message() {
    let error_msg = "memory read failed at 0x7ffd1234: I/O error";
    let event = LogEvent::new(LogLevel::Warn, LogEventType::HandlerError)
        .with_syscall("openat")
        .with_pid(9999)
        .with_action(Action::Deny)
        .with_details(serde_json::json!({
            "error": error_msg
        }));

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["details"]["error"], error_msg);
    assert_eq!(parsed["action"], "deny");
}
