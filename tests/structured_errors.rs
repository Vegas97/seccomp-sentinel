//! Phase 14 T002 — structured error event tests (Tier 1).
//!
//! Validates that TOCTOU failures, PID validation errors, and supervisor
//! errors produce correctly typed and timestamped log events.

use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::schema::Action;

/// TOCTOU validation failure produces a log event with type "toctou_failure".
#[test]
fn toctou_failure_logged() {
    let event = LogEvent::new(LogLevel::Warn, LogEventType::ToctouFailure)
        .with_pid(1234)
        .with_action(Action::Deny)
        .with_details(serde_json::json!({
            "error": "notification expired -- process exited"
        }));

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["event"], "toctou_failure");
    assert_eq!(parsed["level"], "warn");
    assert_eq!(parsed["pid"], 1234);
    assert_eq!(parsed["action"], "deny");
}

/// Invalid PID produces a log event with type "pid_validation_error".
#[test]
fn pid_validation_failure_logged() {
    let event = LogEvent::new(LogLevel::Warn, LogEventType::PidValidationError)
        .with_pid(u32::MAX)
        .with_action(Action::Deny)
        .with_details(serde_json::json!({
            "error": "PID exceeds i32::MAX -- possible namespace overflow"
        }));

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["event"], "pid_validation_error");
    assert_eq!(parsed["pid"], u32::MAX);
}

/// Supervisor loop error produces a log event with type "supervisor_error".
#[test]
fn supervisor_error_logged() {
    let event = LogEvent::new(LogLevel::Warn, LogEventType::SupervisorError).with_details(
        serde_json::json!({
            "error": "epoll_wait failed: interrupted"
        }),
    );

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

    assert_eq!(parsed["event"], "supervisor_error");
}

/// Every error event includes an ISO 8601 timestamp.
#[test]
fn all_error_events_have_timestamp() {
    let event_types = [
        LogEventType::ToctouFailure,
        LogEventType::PidValidationError,
        LogEventType::SupervisorError,
        LogEventType::HandlerError,
    ];

    for event_type in &event_types {
        let event = LogEvent::new(LogLevel::Warn, *event_type);
        let json = serde_json::to_string(&event).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse");

        let ts = parsed["timestamp"]
            .as_str()
            .expect("timestamp must be string");
        // RFC 3339 timestamps contain 'T' separator and '+' or 'Z' timezone
        assert!(
            ts.contains('T') && (ts.contains('+') || ts.contains('Z')),
            "timestamp {ts:?} is not RFC 3339 for {event_type:?}"
        );
    }
}
