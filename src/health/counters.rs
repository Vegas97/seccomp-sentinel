//! Atomic counters for syscall decisions and alert delivery.
//!
//! All fields use `AtomicU64` so they can be updated from the supervisor
//! thread and read from the health server thread without locking.

use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters for operational metrics.
///
/// Tracks syscall decisions (allowed, denied, killed) and alert delivery
/// outcomes (sent, failed). Each decision method also increments
/// `syscalls_total` automatically.
pub struct Counters {
    syscalls_total: AtomicU64,
    allowed: AtomicU64,
    denied: AtomicU64,
    killed: AtomicU64,
    alerts_sent: AtomicU64,
    alerts_failed: AtomicU64,
}

/// Point-in-time snapshot of counter values.
#[derive(Debug, Clone)]
pub struct CounterSnapshot {
    /// Total syscalls processed.
    pub syscalls_total: u64,
    /// Syscalls allowed.
    pub allowed: u64,
    /// Syscalls denied.
    pub denied: u64,
    /// Syscalls that triggered a kill.
    pub killed: u64,
    /// Alerts successfully sent.
    pub alerts_sent: u64,
    /// Alerts that failed to send.
    pub alerts_failed: u64,
}

impl Counters {
    /// Create zeroed counters.
    pub fn new() -> Self {
        Self {
            syscalls_total: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            killed: AtomicU64::new(0),
            alerts_sent: AtomicU64::new(0),
            alerts_failed: AtomicU64::new(0),
        }
    }

    /// Increment the allowed counter (also increments syscalls_total).
    pub fn increment_allowed(&self) {
        self.syscalls_total.fetch_add(1, Ordering::Relaxed);
        self.allowed.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the denied counter (also increments syscalls_total).
    pub fn increment_denied(&self) {
        self.syscalls_total.fetch_add(1, Ordering::Relaxed);
        self.denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the killed counter (also increments syscalls_total).
    pub fn increment_killed(&self) {
        self.syscalls_total.fetch_add(1, Ordering::Relaxed);
        self.killed.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the alerts_sent counter.
    pub fn increment_alerts_sent(&self) {
        self.alerts_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the alerts_failed counter.
    pub fn increment_alerts_failed(&self) {
        self.alerts_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Take a point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            syscalls_total: self.syscalls_total.load(Ordering::Relaxed),
            allowed: self.allowed.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            killed: self.killed.load(Ordering::Relaxed),
            alerts_sent: self.alerts_sent.load(Ordering::Relaxed),
            alerts_failed: self.alerts_failed.load(Ordering::Relaxed),
        }
    }
}

impl Default for Counters {
    fn default() -> Self {
        Self::new()
    }
}
