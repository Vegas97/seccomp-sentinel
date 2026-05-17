//! Health server integration tests (Tier 1 — macOS + Linux).

use sentinel::health::handler::HealthState;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn health_endpoint_returns_200() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let port = 19991;
    let state = Arc::new(HealthState::new(1, 0));
    let handle = sentinel::health::server::HealthServer::start(port, shutdown.clone(), state)
        .expect("health server should bind successfully");

    // Give server a moment to bind
    std::thread::sleep(std::time::Duration::from_millis(100));

    let resp = ureq::get(&format!("http://127.0.0.1:{port}/health"))
        .call()
        .expect("GET /health should succeed");
    assert_eq!(resp.status(), 200);

    shutdown.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn unknown_path_returns_404() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let port = 19992;
    let state = Arc::new(HealthState::new(1, 0));
    let handle = sentinel::health::server::HealthServer::start(port, shutdown.clone(), state)
        .expect("health server should bind successfully");

    std::thread::sleep(std::time::Duration::from_millis(100));

    let result = ureq::get(&format!("http://127.0.0.1:{port}/unknown")).call();
    // ureq returns Err for 4xx
    match result {
        Err(ureq::Error::Status(404, _)) => {} // expected
        other => panic!("expected 404, got: {other:?}"),
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn server_stops_on_shutdown_flag() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let port = 19993;
    let state = Arc::new(HealthState::new(1, 0));
    let handle = sentinel::health::server::HealthServer::start(port, shutdown.clone(), state)
        .expect("health server should bind successfully");

    std::thread::sleep(std::time::Duration::from_millis(100));

    shutdown.store(true, Ordering::SeqCst);
    // Should join within a reasonable time (server checks shutdown flag)
    handle.join().expect("server thread should exit cleanly");
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes: remaining edge cases
// ─────────────────────────────────────────────────────────────────────────────

/// Health server returns None when port is already in use.
#[test]
fn health_server_returns_none_on_port_conflict() {
    let shutdown1 = Arc::new(AtomicBool::new(false));
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let port = 19994;
    let state1 = Arc::new(HealthState::new(1, 0));
    let state2 = Arc::new(HealthState::new(1, 0));

    // First server binds successfully
    let handle1 = sentinel::health::server::HealthServer::start(port, shutdown1.clone(), state1)
        .expect("first bind should succeed");

    std::thread::sleep(std::time::Duration::from_millis(100));

    // Second server on same port should fail (return None)
    let result = sentinel::health::server::HealthServer::start(port, shutdown2.clone(), state2);
    assert!(
        result.is_none(),
        "second bind to same port should return None"
    );

    shutdown1.store(true, Ordering::SeqCst);
    shutdown2.store(true, Ordering::SeqCst);
    let _ = handle1.join();
}

/// Non-GET request (POST) to /health returns 404 (tiny_http treats all methods the same,
/// routing is path-based only — this documents current behavior).
#[test]
fn health_endpoint_post_returns_404_or_200() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let port = 19995;
    let state = Arc::new(HealthState::new(1, 0));
    let handle = sentinel::health::server::HealthServer::start(port, shutdown.clone(), state)
        .expect("health server should bind");

    std::thread::sleep(std::time::Duration::from_millis(100));

    // POST to /health — tiny_http doesn't differentiate methods, so it returns 200
    let result = ureq::post(&format!("http://127.0.0.1:{port}/health")).send_string("{}");
    match result {
        Ok(resp) => {
            // Current behavior: tiny_http matches on path only, POST /health → 200
            assert_eq!(
                resp.status(),
                200,
                "POST /health currently returns 200 (path-based routing)"
            );
        }
        Err(e) => panic!("POST /health failed unexpectedly: {e}"),
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = handle.join();
}
