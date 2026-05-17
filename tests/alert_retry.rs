//! Phase 6 T002 — Retry with exponential backoff tests (Tier 1).

use sentinel::alert::retry::{send_with_retry, RetryConfig};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn retry_succeeds_after_transient_failures() {
    let server = tiny_http::Server::http("127.0.0.1:0").expect("start mock server");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_clone = Arc::clone(&call_count);

    // Server thread: return 500 for first 3 requests, then 200
    let server_handle = std::thread::spawn(move || {
        for _ in 0..4 {
            let request = server
                .recv_timeout(Duration::from_secs(10))
                .expect("no error")
                .expect("received request");

            let count = call_count_clone.fetch_add(1, Ordering::SeqCst);
            let response = if count < 3 {
                tiny_http::Response::from_string("error")
                    .with_status_code(tiny_http::StatusCode(500))
            } else {
                tiny_http::Response::from_string("ok").with_status_code(tiny_http::StatusCode(200))
            };
            request.respond(response).expect("respond");
        }
    });

    let config = RetryConfig {
        max_retries: 5,
        base_delay: Duration::from_millis(10), // fast for tests
        max_delay: Duration::from_millis(100),
        ..RetryConfig::default()
    };

    let body = r#"{"test": true}"#;
    let result = send_with_retry(&url, body, &config);
    assert!(result.is_ok(), "should succeed after retries");
    assert_eq!(call_count.load(Ordering::SeqCst), 4);

    server_handle.join().expect("server thread");
}

#[test]
fn retry_drops_alert_after_max_retries() {
    let server = tiny_http::Server::http("127.0.0.1:0").expect("start mock server");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_clone = Arc::clone(&call_count);

    // Server thread: always return 500
    let server_handle = std::thread::spawn(move || {
        // 1 initial + 5 retries = 6 total
        for _ in 0..6 {
            let request = server
                .recv_timeout(Duration::from_secs(10))
                .expect("no error")
                .expect("received request");

            call_count_clone.fetch_add(1, Ordering::SeqCst);
            let response = tiny_http::Response::from_string("error")
                .with_status_code(tiny_http::StatusCode(500));
            request.respond(response).expect("respond");
        }
    });

    let config = RetryConfig {
        max_retries: 5,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(100),
        ..RetryConfig::default()
    };

    let body = r#"{"test": true}"#;
    let result = send_with_retry(&url, body, &config);
    assert!(result.is_err(), "should fail after max retries");
    assert_eq!(call_count.load(Ordering::SeqCst), 6); // 1 initial + 5 retries

    server_handle.join().expect("server thread");
}

#[test]
fn retry_handles_connection_refused() {
    // Use a port that nothing is listening on
    let url = "http://127.0.0.1:1";

    let config = RetryConfig {
        max_retries: 2,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(50),
        ..RetryConfig::default()
    };

    let body = r#"{"test": true}"#;
    let result = send_with_retry(url, body, &config);
    // Should not panic — just return error after retries
    assert!(result.is_err());
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes Phase 3 T002: 4xx non-retryable behavior
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn retry_does_not_retry_on_client_error() {
    let server = tiny_http::Server::http("127.0.0.1:0").expect("start mock server");
    let addr = server.server_addr().to_ip().expect("ip addr");
    let url = format!("http://127.0.0.1:{}", addr.port());

    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_clone = Arc::clone(&call_count);

    // Server: return 400 on every request
    let server_handle = std::thread::spawn(move || {
        let request = server
            .recv_timeout(Duration::from_secs(10))
            .expect("no error")
            .expect("received request");

        call_count_clone.fetch_add(1, Ordering::SeqCst);
        let response = tiny_http::Response::from_string("bad request")
            .with_status_code(tiny_http::StatusCode(400));
        request.respond(response).expect("respond");
    });

    let config = RetryConfig {
        max_retries: 5,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(50),
        ..RetryConfig::default()
    };

    let body = r#"{"test": true}"#;
    let result = send_with_retry(&url, body, &config);
    assert!(result.is_err(), "4xx should fail immediately");
    let err_msg = result.unwrap_err().message;
    assert!(
        err_msg.contains("not retryable"),
        "error should indicate not retryable, got: {err_msg}"
    );
    // Only 1 call — no retries for 4xx
    assert_eq!(call_count.load(Ordering::SeqCst), 1);

    server_handle.join().expect("server thread");
}
