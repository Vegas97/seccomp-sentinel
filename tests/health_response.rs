//! Health response format tests (Tier 1 — macOS + Linux).

use sentinel::health::handler::{build_health_response, HealthState};
use std::sync::Arc;

#[test]
fn healthy_response_format() {
    let state = Arc::new(HealthState::new(42, 5));
    let json = build_health_response(&state);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert_eq!(v["status"], "healthy");
    assert_eq!(v["child_pid"], 42);
    assert_eq!(v["child_alive"], true);
    assert_eq!(v["policy_rules"], 5);
    assert!(v["uptime_seconds"].as_f64().unwrap() >= 0.0);
}

#[test]
fn degraded_when_child_dead() {
    let state = Arc::new(HealthState::new(42, 5));
    state.set_child_alive(false);
    let json = build_health_response(&state);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert_eq!(v["status"], "degraded");
    assert_eq!(v["child_alive"], false);
}

#[test]
fn policy_rules_count_matches() {
    let state = Arc::new(HealthState::new(100, 12));
    let json = build_health_response(&state);
    let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(v["policy_rules"], 12);
}
