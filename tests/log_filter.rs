//! Phase 5 T002 — Log level filtering tests (Tier 1).

use sentinel::logging::filter::{should_log, LogLevel};

#[test]
fn info_level_passes_denied_blocks_allowed() {
    // Info level: denied/killed syscalls should be logged
    assert!(should_log(LogLevel::Info, LogLevel::Info));
    assert!(should_log(LogLevel::Warn, LogLevel::Info));
    assert!(should_log(LogLevel::Error, LogLevel::Info));

    // Trace and Debug events should NOT pass at info level
    assert!(!should_log(LogLevel::Trace, LogLevel::Info));
    assert!(!should_log(LogLevel::Debug, LogLevel::Info));
}

#[test]
fn trace_level_passes_everything() {
    assert!(should_log(LogLevel::Trace, LogLevel::Trace));
    assert!(should_log(LogLevel::Debug, LogLevel::Trace));
    assert!(should_log(LogLevel::Info, LogLevel::Trace));
    assert!(should_log(LogLevel::Warn, LogLevel::Trace));
    assert!(should_log(LogLevel::Error, LogLevel::Trace));
}

#[test]
fn error_level_only_passes_errors() {
    assert!(should_log(LogLevel::Error, LogLevel::Error));

    assert!(!should_log(LogLevel::Warn, LogLevel::Error));
    assert!(!should_log(LogLevel::Info, LogLevel::Error));
    assert!(!should_log(LogLevel::Debug, LogLevel::Error));
    assert!(!should_log(LogLevel::Trace, LogLevel::Error));
}

#[test]
fn log_level_ordering_is_correct() {
    assert!(LogLevel::Trace < LogLevel::Debug);
    assert!(LogLevel::Debug < LogLevel::Info);
    assert!(LogLevel::Info < LogLevel::Warn);
    assert!(LogLevel::Warn < LogLevel::Error);
}

#[test]
fn log_level_serializes_as_snake_case() {
    assert_eq!(
        serde_json::to_string(&LogLevel::Trace).unwrap(),
        "\"trace\""
    );
    assert_eq!(serde_json::to_string(&LogLevel::Info).unwrap(), "\"info\"");
    assert_eq!(
        serde_json::to_string(&LogLevel::Error).unwrap(),
        "\"error\""
    );
}

#[test]
fn log_level_deserializes_from_snake_case() {
    let level: LogLevel = serde_json::from_str("\"warn\"").unwrap();
    assert_eq!(level, LogLevel::Warn);
}
