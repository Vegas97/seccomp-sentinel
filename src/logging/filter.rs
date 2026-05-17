//! Log level definitions and level-based filtering.

use serde::{Deserialize, Serialize};

/// Log severity level, ordered from most verbose to most severe.
///
/// Derive ordering so that `Trace < Debug < Info < Warn < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Every notification received.
    Trace,
    /// Policy evaluation details.
    Debug,
    /// Denied/killed syscalls, startup, shutdown.
    Info,
    /// TOCTOU races, alert delivery failures.
    Warn,
    /// Fatal errors only.
    Error,
}

/// Returns `true` if an event at `event_level` should be emitted given the
/// configured `filter_level`.
pub fn should_log(event_level: LogLevel, filter_level: LogLevel) -> bool {
    event_level >= filter_level
}
