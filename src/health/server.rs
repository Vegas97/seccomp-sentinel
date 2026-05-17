//! Embedded HTTP server for health checks.
//!
//! Spawns a background thread running a `tiny_http` server.
//! Responds to `GET /health` with 200 and all other paths with 404.

use super::handler::{build_health_response, HealthState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Embedded health HTTP server.
///
/// Listens on a configurable port and responds to `/health` with a
/// 200 JSON status. All other paths receive a 404. The server runs
/// in a background thread and shuts down when the `shutdown` flag
/// is set to `true`.
pub struct HealthServer;

impl HealthServer {
    /// Start the health server on the given port.
    ///
    /// Spawns a background thread that serves HTTP requests until
    /// the `shutdown` flag is set to `true`. Returns the thread handle,
    /// or `None` if the server failed to bind.
    pub fn start(
        port: u16,
        shutdown: Arc<AtomicBool>,
        state: Arc<HealthState>,
    ) -> Option<JoinHandle<()>> {
        if port == 0 {
            return None;
        }
        let addr = format!("127.0.0.1:{port}");
        let server = match tiny_http::Server::http(&addr) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("health server failed to bind {addr}: {e}");
                return None;
            }
        };

        let handle = thread::spawn(move || {
            // Block SIGCHLD on this thread so it's always delivered to the
            // main thread where wait_for_child_exit runs. Otherwise the
            // SIGCHLD handler can reap the child on this thread while the
            // main thread's waitpid blocks forever.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGCHLD);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            }
            serve_loop(&server, &shutdown, &state);
        });

        Some(handle)
    }
}

/// Main request loop -- runs until shutdown flag is set.
fn serve_loop(server: &tiny_http::Server, shutdown: &Arc<AtomicBool>, state: &Arc<HealthState>) {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }

        // Use recv_timeout so we periodically check the shutdown flag.
        let request = match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => req,
            Ok(None) => continue, // timeout, loop back
            Err(_) => return,     // intentional: server error forces loop exit
        };

        match request.url() {
            "/health" => {
                let body = build_health_response(state);
                let header = match tiny_http::Header::from_bytes(
                    &b"Content-Type"[..],
                    &b"application/json"[..],
                ) {
                    Ok(h) => h,
                    Err(_) => continue, // intentional: skip response if header construction fails
                };
                let response = tiny_http::Response::from_string(body).with_header(header);
                let _ = request.respond(response); // intentional: HTTP response is best-effort
            }
            _ => {
                let response = tiny_http::Response::from_string("not found")
                    .with_status_code(tiny_http::StatusCode(404));
                let _ = request.respond(response); // intentional: HTTP response is best-effort
            }
        }
    }
}
