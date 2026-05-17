//! Phase 6 T003 — Alert batching + queue overflow tests (Tier 1).

use sentinel::alert::queue::AlertQueue;
use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::schema::Action;

fn make_event(pid: u32) -> LogEvent {
    LogEvent::new(LogLevel::Warn, LogEventType::PolicyDecision)
        .with_syscall("connect")
        .with_pid(pid)
        .with_action(Action::Deny)
}

#[test]
fn queue_batches_multiple_events() {
    let mut queue = AlertQueue::new(100);

    for i in 0..10 {
        queue.push(make_event(i));
    }

    let batch = queue.drain();
    assert_eq!(batch.len(), 10);

    // Verify JSON array serialization
    let json = serde_json::to_string(&batch).expect("serialize batch");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert!(parsed.is_array());
    assert_eq!(parsed.as_array().unwrap().len(), 10);

    // Verify order preserved
    assert_eq!(parsed[0]["pid"], 0);
    assert_eq!(parsed[9]["pid"], 9);
}

#[test]
fn queue_drops_oldest_on_overflow() {
    let capacity = 5;
    let mut queue = AlertQueue::new(capacity);

    // Fill to capacity
    for i in 0..5 {
        assert!(!queue.push(make_event(i)));
    }

    // Overflow — should drop oldest (pid=0) and return true (overflow indicator)
    assert!(queue.push(make_event(100)));

    let batch = queue.drain();
    assert_eq!(batch.len(), 5);

    // Oldest (pid=0) should be gone, newest (pid=100) should be present
    assert_eq!(batch[0].pid, Some(1));
    assert_eq!(batch[4].pid, Some(100));
}

#[test]
fn queue_overflow_tracks_drop_count() {
    let mut queue = AlertQueue::new(3);

    // Fill queue
    for i in 0..3 {
        queue.push(make_event(i));
    }

    // Overflow 5 more
    for i in 10..15 {
        queue.push(make_event(i));
    }

    assert_eq!(queue.dropped_count(), 5);

    // Drain resets dropped count
    let batch = queue.drain();
    assert_eq!(batch.len(), 3);
    assert_eq!(queue.dropped_count(), 0);
}

#[test]
fn queue_drain_returns_empty_when_no_events() {
    let mut queue = AlertQueue::new(100);
    let batch = queue.drain();
    assert!(batch.is_empty());
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes Phase 3 T002: capacity edge cases
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn queue_capacity_one_overflow() {
    let mut queue = AlertQueue::new(1);

    queue.push(make_event(1));
    // Overflow: push second event, first should be dropped
    queue.push(make_event(2));

    let batch = queue.drain();
    assert_eq!(batch.len(), 1);
    assert_eq!(
        batch[0].pid,
        Some(2),
        "newest event should survive overflow"
    );
    assert_eq!(queue.dropped_count(), 0); // drain resets
}
