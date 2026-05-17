//! Health response builder.
//!
//! Constructs the JSON response for `GET /health` from shared state.

use super::counters::Counters;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Shared health state accessible from the server thread.
///
/// Uses atomics so the main thread can update child status while
/// the health server thread reads it without a lock.
pub struct HealthState {
    /// Time the server started.
    start_time: Instant,
    /// Child process PID.
    child_pid: AtomicI32,
    /// Whether the child process is still alive.
    child_alive: AtomicBool,
    /// Whether the supervisor event loop is still running.
    supervisor_alive: AtomicBool,
    /// Number of rules in the loaded policy.
    policy_rules: usize,
    /// Optional atomic counters for syscall decisions and alerts.
    counters: Option<Arc<Counters>>,
}

impl HealthState {
    /// Create a new health state without counters.
    ///
    /// `child_alive` defaults to `true`.
    pub fn new(child_pid: i32, policy_rules: usize) -> Self {
        Self {
            start_time: Instant::now(),
            child_pid: AtomicI32::new(child_pid),
            child_alive: AtomicBool::new(true),
            supervisor_alive: AtomicBool::new(true),
            policy_rules,
            counters: None,
        }
    }

    /// Create a new health state with shared counters.
    ///
    /// `child_alive` defaults to `true`.
    pub fn with_counters(child_pid: i32, policy_rules: usize, counters: Arc<Counters>) -> Self {
        let mut state = Self::new(child_pid, policy_rules);
        state.counters = Some(counters);
        state
    }

    /// Update whether the child process is alive.
    pub fn set_child_alive(&self, alive: bool) {
        self.child_alive.store(alive, Ordering::SeqCst);
    }

    /// Update whether the supervisor event loop is still running.
    pub fn set_supervisor_alive(&self, alive: bool) {
        self.supervisor_alive.store(alive, Ordering::SeqCst);
    }
}

/// Build the JSON response body for `/health`.
///
/// Returns a JSON string with `status`, `uptime_seconds`, `child_pid`,
/// `child_alive`, `policy_rules`, and optionally `counters` fields.
pub fn build_health_response(state: &HealthState) -> String {
    let child_alive = state.child_alive.load(Ordering::SeqCst);
    let supervisor_alive = state.supervisor_alive.load(Ordering::SeqCst);
    let status = if child_alive && supervisor_alive {
        "healthy"
    } else {
        "degraded"
    };
    let uptime = state.start_time.elapsed().as_secs_f64();
    let child_pid = state.child_pid.load(Ordering::SeqCst);

    let mut obj = serde_json::json!({
        "status": status,
        "uptime_seconds": uptime,
        "child_pid": child_pid,
        "child_alive": child_alive,
        "supervisor_alive": supervisor_alive,
        "policy_rules": state.policy_rules,
    });

    if let Some(ref counters) = state.counters {
        let snap = counters.snapshot();
        obj["counters"] = serde_json::json!({
            "syscalls_total": snap.syscalls_total,
            "allowed": snap.allowed,
            "denied": snap.denied,
            "killed": snap.killed,
            "alerts_sent": snap.alerts_sent,
            "alerts_failed": snap.alerts_failed,
        });
    }

    obj.to_string()
}
