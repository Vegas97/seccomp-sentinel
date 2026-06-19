//! Concurrent-draining worker pool for the seccomp supervisor (B-2).
//!
//! The single-threaded serial supervisor cannot drain Bun's parallel
//! module-resolver `openat` burst fast enough during cold start (~48 ms):
//! worker notifications expire at the pre-handler TOCTOU check, producing a
//! spurious `EPERM` that aborts Bun. B-2 splits the work across threads:
//!
//! - One RECEIVER thread (in [`crate::supervisor::event_loop::SupervisorLoop::run_with_pool`])
//!   owns epoll + `NOTIF_RECV` and pushes every notification into an UNBOUNDED
//!   mpsc channel. It must never block, or the kernel notif queue backs up.
//! - A WORKER POOL (this module) drains the channel and runs per-notification
//!   dispatch (memory read + policy match + respond) concurrently, so each
//!   notification is answered before it can expire.
//!
//! Gated OFF by default: only built and spawned when `HIVE_SENTINEL_WORKERS >= 2`.
//! With the var unset or `1`, the proven serial path runs instead.
//!
//! Linux-only: workers call [`crate::cli::run::dispatch_notification`], which
//! constructs a `RealResponder` and `MemReader` (both Linux-only). The macOS
//! gate exercises the pool *mechanics* (channel + `Arc<Mutex<Receiver>>` +
//! worker-loop body) through the platform-agnostic `dispatch_with_responder`
//! with a thread-safe mock; see `tests/worker_pool.rs`.

#[cfg(target_os = "linux")]
use crate::supervisor::response::SeccompNotif;
#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;
#[cfg(target_os = "linux")]
use std::sync::{mpsc, Arc, Mutex};
#[cfg(target_os = "linux")]
use std::thread::JoinHandle;

/// Plain-data context cloned into every worker thread.
///
/// Holds ONLY `Send + Sync` data — no responder, no reader factory. Each worker
/// builds its own `RealResponder` + `MemReader` inline via
/// [`crate::cli::run::dispatch_notification`], so the production worker path
/// stays byte-identical to the proven serial path.
///
/// `Send + Sync` is satisfied because `notify_fd` is a `Copy` `RawFd`;
/// `policy` / `alert_client` / `counters` are `Arc<_>` over `Send + Sync` data;
/// and `mode` / `log_level` / `alert_mode` are `Copy` enums.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct WorkerPoolCtx {
    /// Raw seccomp notify fd. The receiver thread owns its lifetime; workers
    /// only `NOTIF_SEND` through it via the responder. The pool MUST be joined
    /// before this fd is closed (see blocker #2 in `cli/run.rs`).
    pub notify_fd: RawFd,
    /// Shared, immutable policy.
    pub policy: Arc<crate::policy::schema::Policy>,
    /// Execution mode (Enforce / DryRun).
    pub mode: crate::policy::mode::ExecutionMode,
    /// Active log level.
    pub log_level: crate::logging::filter::LogLevel,
    /// Alert delivery mode.
    pub alert_mode: crate::alert::AlertMode,
    /// Shared alert client (background HTTP sender behind an mpsc channel).
    pub alert_client: Arc<crate::alert::client::AlertClient>,
    /// Shared atomic decision counters.
    pub counters: Arc<crate::health::counters::Counters>,
}

/// Spawn `num_workers` worker threads draining a shared notification channel.
///
/// Each worker:
/// 1. Masks `SIGCHLD` on itself via `pthread_sigmask(SIG_BLOCK, …)` so the
///    PID-1 reaper (`wait_for_child_exit`) stays on the main thread (blocker #5).
/// 2. Loops: take the channel lock ONLY to `recv()` one notification, release
///    it, then run [`crate::cli::run::dispatch_notification`]. Holding the lock
///    solely around `recv` yields real parallelism on the slow
///    memory-read + policy-match + respond work.
///
/// A `recv` error means the sender was dropped (the receiver thread exited /
/// the pool is being torn down) — the worker breaks and the thread exits,
/// giving a graceful drain. The caller MUST drop the sender, then `join()`
/// every returned handle BEFORE closing the notify fd (blocker #2).
#[cfg(target_os = "linux")]
pub fn spawn_worker_pool(
    num_workers: usize,
    rx: Arc<Mutex<mpsc::Receiver<SeccompNotif>>>,
    ctx: WorkerPoolCtx,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(num_workers);
    for _ in 0..num_workers {
        let rx = rx.clone();
        let ctx = ctx.clone();
        handles.push(std::thread::spawn(move || {
            // (Blocker #5) Mask SIGCHLD on this worker so it is always delivered
            // to the main thread where `wait_for_child_exit` runs. Otherwise the
            // SIGCHLD handler could reap the child here while the main thread's
            // waitpid blocks forever. Mirrors `health/server.rs`.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGCHLD);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            }
            loop {
                // Hold the lock ONLY for `recv`; release it before dispatch so
                // the slow mem-read/match/respond runs in parallel across workers.
                // Recover from poisoning (a peer worker panicking mid-dispatch
                // does NOT corrupt the receiver) instead of panicking — a poisoned
                // recv lock must not take down the whole pool.
                let recv_result = {
                    let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                    guard.recv()
                };
                let notif = match recv_result {
                    Ok(n) => n,
                    // Sender dropped → no more notifications → graceful drain done.
                    Err(_) => break,
                };
                // (Blocker #4) PID-recycle TOCTOU: a worker validates the pidfd
                // *after* recv, so the PID could in principle be recycled in the
                // window between recv and validate. This is ACCEPTABLE for the
                // gated default-OFF pool — `dispatch_notification` runs both the
                // pre-handler `validate_pre` (pidfd-pinned within its own call)
                // and the post-handler `validate_post`, both fail-closed, and the
                // B-1 post-handler branch deliberately never `kill`s. The ideal
                // receiver-side pidfd pin is deferred: it would require a
                // per-notif `pidfd_open` on the must-not-block receiver plus a
                // channel-payload change, landing in a later non-gated phase.
                crate::cli::run::dispatch_notification(
                    &notif,
                    ctx.notify_fd,
                    &ctx.policy,
                    ctx.mode,
                    ctx.log_level,
                    ctx.alert_mode,
                    &ctx.alert_client,
                    &ctx.counters,
                );
            }
        }));
    }
    handles
}
