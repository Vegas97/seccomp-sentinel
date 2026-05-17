//! Health counter tests (Tier 1 — macOS + Linux).

use sentinel::health::counters::Counters;
use sentinel::health::handler::{build_health_response, HealthState};
use std::sync::Arc;

#[test]
fn counters_increment_and_read() {
    let counters = Counters::new();
    counters.increment_allowed();
    counters.increment_allowed();
    counters.increment_allowed();
    counters.increment_denied();
    counters.increment_denied();
    counters.increment_killed();

    let snap = counters.snapshot();
    assert_eq!(snap.syscalls_total, 6);
    assert_eq!(snap.allowed, 3);
    assert_eq!(snap.denied, 2);
    assert_eq!(snap.killed, 1);
    assert_eq!(snap.alerts_sent, 0);
    assert_eq!(snap.alerts_failed, 0);
}

#[test]
fn counters_in_health_response() {
    let counters = Arc::new(Counters::new());
    counters.increment_allowed();
    counters.increment_denied();
    counters.increment_alerts_sent();

    let state = Arc::new(HealthState::with_counters(1, 2, counters));
    let json = build_health_response(&state);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    let c = &v["counters"];
    assert_eq!(c["syscalls_total"], 2);
    assert_eq!(c["allowed"], 1);
    assert_eq!(c["denied"], 1);
    assert_eq!(c["killed"], 0);
    assert_eq!(c["alerts_sent"], 1);
    assert_eq!(c["alerts_failed"], 0);
}

#[test]
fn alerts_failed_increments() {
    let counters = Counters::new();
    counters.increment_alerts_failed();
    counters.increment_alerts_failed();
    let snap = counters.snapshot();
    assert_eq!(snap.alerts_failed, 2);
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes: remaining edge cases
// ─────────────────────────────────────────────────────────────────────────────

/// Counter wrapping at u64::MAX — AtomicU64::fetch_add wraps to 0.
#[test]
fn counter_wraps_at_u64_max() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let counter = AtomicU64::new(u64::MAX);
    let prev = counter.fetch_add(1, Ordering::Relaxed);
    assert_eq!(prev, u64::MAX);
    assert_eq!(counter.load(Ordering::Relaxed), 0, "should wrap to 0");
}

/// Concurrent increments from multiple threads produce consistent totals.
#[test]
fn counters_concurrent_increments() {
    let counters = Arc::new(Counters::new());
    let threads: Vec<_> = (0..10)
        .map(|_| {
            let c = Arc::clone(&counters);
            std::thread::spawn(move || {
                for _ in 0..100 {
                    c.increment_allowed();
                }
            })
        })
        .collect();

    for t in threads {
        t.join().unwrap();
    }

    let snap = counters.snapshot();
    assert_eq!(snap.allowed, 1000);
    assert_eq!(snap.syscalls_total, 1000);
}
