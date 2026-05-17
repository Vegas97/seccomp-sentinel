//! Log event schema — structured JSON format for sentinel output.

use crate::logging::filter::LogLevel;
use crate::policy::schema::Action;
use chrono::Utc;
use serde::Serialize;

/// Type of log event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEventType {
    /// A syscall was intercepted by the seccomp filter.
    SyscallIntercepted,
    /// A policy decision was made (allow/deny/kill/log).
    PolicyDecision,
    /// An alert was sent to the configured endpoint.
    AlertSent,
    /// The sentinel daemon started.
    Startup,
    /// The sentinel daemon is shutting down.
    Shutdown,
    /// A syscall handler encountered an error (fail-closed to deny).
    HandlerError,
    /// TOCTOU validation failed — notification expired or process exited.
    ToctouFailure,
    /// PID validation failed — value exceeds i32::MAX.
    PidValidationError,
    /// Supervisor event loop encountered an error.
    SupervisorError,
    /// Alert delivery failed after all retry attempts.
    AlertDeliveryFailure,
}

/// A structured log event, serialized as a single JSON line to stderr.
#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    /// ISO 8601 timestamp (RFC 3339).
    pub timestamp: String,
    /// Severity level.
    pub level: LogLevel,
    /// Event type.
    pub event: LogEventType,
    /// Syscall name (e.g. "connect", "openat").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    /// Target process ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// What sentinel actually did (after mode applied: allow/deny/kill/log).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    /// Raw policy decision before dry-run downgrade (deny/kill/allow/log).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Action>,
    /// Execution mode ("enforce" or "dry-run").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Additional context (address, path, binary, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl LogEvent {
    /// Create a new log event with the current UTC timestamp.
    pub fn new(level: LogLevel, event: LogEventType) -> Self {
        Self {
            timestamp: Utc::now().to_rfc3339(),
            level,
            event,
            syscall: None,
            pid: None,
            action: None,
            verdict: None,
            mode: None,
            details: None,
        }
    }

    /// Set the syscall name.
    pub fn with_syscall(mut self, syscall: &str) -> Self {
        self.syscall = Some(syscall.to_string());
        self
    }

    /// Set the target process ID.
    pub fn with_pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }

    /// Set the policy action.
    pub fn with_action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    /// Set the raw policy verdict (before dry-run downgrade).
    pub fn with_verdict(mut self, verdict: Action) -> Self {
        self.verdict = Some(verdict);
        self
    }

    /// Set the execution mode.
    pub fn with_mode(mut self, mode: &str) -> Self {
        self.mode = Some(mode.to_string());
        self
    }

    /// Set additional details as a JSON value.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}
