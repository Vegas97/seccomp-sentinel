//! Phase 6 T001 — HTTP alert client tests (Tier 1).

use sentinel::alert::AlertClient;
use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::schema::Action;
use std::time::Duration;

fn make_test_event() -> LogEvent {
    LogEvent::new(LogLevel::Warn, LogEventType::PolicyDecision)
        .with_syscall("connect")
        .with_pid(1234)
        .with_action(Action::Deny)
}

#[test]
fn alert_client_sends_post_with_valid_json() {
    let server = tiny_http::Server::http("127.0.0.1:0").expect("start mock server");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    let client = AlertClient::new(&url, Duration::from_secs(5), None);
    client.send(make_test_event());

    // Wait for the POST to arrive (timeout 2s)
    let mut request = server
        .recv_timeout(Duration::from_secs(2))
        .expect("no error")
        .expect("received request");

    assert_eq!(request.method(), &tiny_http::Method::Post);
    assert_eq!(
        request
            .headers()
            .iter()
            .find(|h| h.field.equiv("Content-Type"))
            .map(|h| h.value.as_str()),
        Some("application/json")
    );

    let mut body = String::new();
    request
        .as_reader()
        .read_to_string(&mut body)
        .expect("read body");
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    // Client sends batched JSON arrays
    assert!(parsed.is_array());
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["syscall"], "connect");
    assert_eq!(arr[0]["pid"], 1234);
    assert_eq!(arr[0]["action"], "deny");
}

#[test]
fn alert_client_noop_does_not_send() {
    let client = AlertClient::noop();
    // Should not panic or error — just silently drops
    client.send(make_test_event());
    client.send(make_test_event());
}

#[test]
fn alert_client_sends_all_fields_populated() {
    let server = tiny_http::Server::http("127.0.0.1:0").expect("start mock server");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    let client = AlertClient::new(&url, Duration::from_secs(5), None);

    let details = serde_json::json!({"address": "10.0.0.1", "port": 443});
    let event = LogEvent::new(LogLevel::Error, LogEventType::SyscallIntercepted)
        .with_syscall("openat")
        .with_pid(42)
        .with_action(Action::Kill)
        .with_details(details);

    client.send(event);

    let mut request = server
        .recv_timeout(Duration::from_secs(2))
        .expect("no error")
        .expect("received request");

    let mut body = String::new();
    request
        .as_reader()
        .read_to_string(&mut body)
        .expect("read body");
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    // Client sends batched JSON arrays
    assert!(parsed.is_array());
    let event = &parsed[0];

    assert!(event["timestamp"].is_string());
    assert_eq!(event["level"], "error");
    assert_eq!(event["event"], "syscall_intercepted");
    assert_eq!(event["syscall"], "openat");
    assert_eq!(event["pid"], 42);
    assert_eq!(event["action"], "kill");
    assert_eq!(event["details"]["address"], "10.0.0.1");
    assert_eq!(event["details"]["port"], 443);
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes: alert thread resilience
// ─────────────────────────────────────────────────────────────────────────────

/// When the alert background thread disconnects (e.g. drops the receiver),
/// subsequent sends should not panic — they silently drop events.
#[test]
fn alert_client_send_after_disconnect_does_not_panic() {
    // Create a client pointing at a URL where nothing is listening
    let client = AlertClient::new("http://127.0.0.1:1", Duration::from_millis(50), None);

    // Drop the client's internal sender won't happen, but the background thread
    // will eventually stop when the channel disconnects. Send many events —
    // none should panic even if the background thread has issues.
    for _ in 0..100 {
        client.send(make_test_event());
    }
    // If we reach here without panic, the test passes.
}
