//! Phase 5 T001 — LogEvent JSON format tests (Tier 1).

use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::schema::Action;

#[test]
fn log_event_serializes_to_valid_json() {
    let event = LogEvent::new(LogLevel::Info, LogEventType::PolicyDecision)
        .with_syscall("connect")
        .with_pid(1234)
        .with_action(Action::Deny);

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert!(parsed.is_object());
}

#[test]
fn log_event_timestamp_is_iso8601() {
    let event = LogEvent::new(LogLevel::Info, LogEventType::Startup);
    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    let ts = parsed["timestamp"].as_str().expect("timestamp is string");
    // ISO 8601 / RFC 3339: e.g. "2026-03-28T12:00:00+00:00"
    chrono::DateTime::parse_from_rfc3339(ts).expect("valid RFC 3339 timestamp");
}

#[test]
fn log_event_all_fields_present_when_populated() {
    let details = serde_json::json!({"address": "10.0.0.1", "port": 443});
    let event = LogEvent::new(LogLevel::Warn, LogEventType::SyscallIntercepted)
        .with_syscall("connect")
        .with_pid(42)
        .with_action(Action::Allow)
        .with_details(details);

    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert!(parsed["timestamp"].is_string());
    assert_eq!(parsed["level"], "warn");
    assert_eq!(parsed["event"], "syscall_intercepted");
    assert_eq!(parsed["syscall"], "connect");
    assert_eq!(parsed["pid"], 42);
    assert_eq!(parsed["action"], "allow");
    assert!(parsed["details"].is_object());
    assert_eq!(parsed["details"]["address"], "10.0.0.1");
    assert_eq!(parsed["details"]["port"], 443);
}

#[test]
fn log_event_optional_fields_omitted_when_none() {
    let event = LogEvent::new(LogLevel::Info, LogEventType::Startup);
    let json = serde_json::to_string(&event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    // Required fields present
    assert!(parsed["timestamp"].is_string());
    assert_eq!(parsed["level"], "info");
    assert_eq!(parsed["event"], "startup");

    // Optional fields should be absent (not null)
    assert!(parsed.get("syscall").is_none());
    assert!(parsed.get("pid").is_none());
    assert!(parsed.get("action").is_none());
    assert!(parsed.get("details").is_none());
}
