//! Worker-pool concurrency tests for B-2 (concurrent draining).
//!
//! The production `spawn_worker_pool` is Linux-only (it constructs a
//! `RealResponder` + `MemReader` via `dispatch_notification`), so these tests
//! drive the pool MECHANICS in a platform-agnostic way: a shared
//! `Arc<Mutex<mpsc::Receiver<…>>>` drained by N threads that replicate the
//! worker-loop body (`recv` under the lock, then dispatch with the lock
//! released) and call the public `dispatch_with_responder` with a thread-safe
//! mock. This exercises exactly-once delivery, the `KILL_MUTEX` serialization,
//! and graceful drain on sender-drop — on macOS and Linux alike (Tier 1).
//!
//! The mock is self-contained: each `tests/*.rs` is its own crate and cannot
//! import the `RefCell`-based mocks in `tests/dispatch.rs` /
//! `tests/dangerous_kill_tier.rs` (which are `!Sync`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use sentinel::alert::client::AlertClient;
use sentinel::cli::run::dispatch_with_responder;
use sentinel::health::counters::Counters;
use sentinel::inspect::{MemoryReader, MockMemReader};
use sentinel::logging::filter::LogLevel;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::supervisor::responder::Responder;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

// ── Thread-safe MockResponder ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)] // payload fields aid debugging; matched by variant
enum ResponseCall {
    Continue(u64),
    Deny(u64, i32),
    Kill(i32),
}

/// `Send + Sync` mock: `Mutex` call log for ordering asserts plus lock-free
/// atomic counts for exactly-once sum asserts under contention.
struct MockResponder {
    calls: Mutex<Vec<ResponseCall>>,
    continue_count: AtomicUsize,
    deny_count: AtomicUsize,
    kill_count: AtomicUsize,
    /// Tracks concurrent entries into the kill critical section. If
    /// `KILL_MUTEX` does its job, this never exceeds 1.
    kill_in_flight: AtomicUsize,
    max_kill_in_flight: AtomicUsize,
}

impl MockResponder {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            continue_count: AtomicUsize::new(0),
            deny_count: AtomicUsize::new(0),
            kill_count: AtomicUsize::new(0),
            kill_in_flight: AtomicUsize::new(0),
            max_kill_in_flight: AtomicUsize::new(0),
        }
    }

    fn continue_count(&self) -> usize {
        self.continue_count.load(Ordering::SeqCst)
    }

    fn deny_count(&self) -> usize {
        self.deny_count.load(Ordering::SeqCst)
    }

    fn kill_count(&self) -> usize {
        self.kill_count.load(Ordering::SeqCst)
    }

    fn max_kill_in_flight(&self) -> usize {
        self.max_kill_in_flight.load(Ordering::SeqCst)
    }

    fn calls(&self) -> Vec<ResponseCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Responder for MockResponder {
    fn continue_syscall(&self, _notify_fd: i32, id: u64) -> std::io::Result<()> {
        self.continue_count.fetch_add(1, Ordering::SeqCst);
        self.calls.lock().unwrap().push(ResponseCall::Continue(id));
        Ok(())
    }

    fn deny_syscall(&self, _notify_fd: i32, id: u64, errno: i32) -> std::io::Result<()> {
        self.deny_count.fetch_add(1, Ordering::SeqCst);
        self.calls
            .lock()
            .unwrap()
            .push(ResponseCall::Deny(id, errno));
        Ok(())
    }

    fn validate_pre(&self, _pid: i32, _notify_fd: i32, _id: u64) -> bool {
        true
    }

    fn validate_post(&self, _notify_fd: i32, _id: u64) -> bool {
        true
    }

    fn kill_process(&self, pid: i32) {
        // Detect any overlap inside the kill critical section. Under KILL_MUTEX
        // (held in dispatch_with_responder's Kill arm) at most one worker is
        // ever here at a time, so the observed max must stay 1.
        let now = self.kill_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_kill_in_flight.fetch_max(now, Ordering::SeqCst);
        // Widen the window so a missing lock would reliably interleave.
        std::thread::sleep(std::time::Duration::from_micros(200));
        self.kill_count.fetch_add(1, Ordering::SeqCst);
        self.calls.lock().unwrap().push(ResponseCall::Kill(pid));
        self.kill_in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Reader factory that never reads memory — for syscalls (ptrace, socket) that
/// don't dereference a user pointer.
fn never_called_reader() -> Box<dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>>
{
    Box::new(|_pid| panic!("reader must not be constructed for this syscall"))
}

/// Reader factory returning a `MockMemReader` with `path` at 0x1000 (for openat).
fn path_reader_factory(
    path: &str,
) -> Box<dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>> {
    let path = path.to_string();
    Box::new(move |_pid| {
        let mut reader = MockMemReader::new();
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        reader.add_region(0x1000, bytes);
        Ok(Box::new(reader) as Box<dyn MemoryReader>)
    })
}

fn ptrace_notif(id: u64, pid: u32) -> SeccompNotif {
    SeccompNotif {
        id,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 101, // SYS_ptrace on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        },
    }
}

fn socket_notif(id: u64, pid: u32) -> SeccompNotif {
    SeccompNotif {
        id,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 41, // SYS_socket on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [2, 1, 0, 0, 0, 0], // AF_INET, SOCK_STREAM
        },
    }
}

/// One unit of work pushed through the channel: the notification plus the
/// syscall name the worker dispatches it as.
struct WorkItem {
    notif: SeccompNotif,
    syscall: &'static str,
}

/// Replicates the production worker-loop body: hold the lock only for `recv`,
/// release it, then dispatch. Returns when the sender is dropped.
fn drain_worker(
    rx: Arc<Mutex<mpsc::Receiver<WorkItem>>>,
    responder: Arc<MockResponder>,
    counters: Arc<Counters>,
    policy_name: &'static str,
    mode: ExecutionMode,
) {
    let policy = load_policy(&fixture_path(policy_name)).unwrap();
    let alert = AlertClient::noop();
    loop {
        let item = match rx.lock().unwrap().recv() {
            Ok(item) => item,
            Err(_) => break, // sender dropped → graceful drain complete
        };
        // ptrace/socket take no memory pointer; openat would need a reader.
        let factory = never_called_reader();
        dispatch_with_responder(
            &item.notif,
            -1,
            &policy,
            mode,
            LogLevel::Error,
            sentinel::alert::AlertMode::Off,
            &alert,
            &counters,
            &*responder,
            &*factory,
            Some(item.syscall),
        );
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

/// (a) N workers / M notifications: each answered exactly once and the atomic
/// decision counts sum to the total dispatched.
#[test]
fn n_workers_m_notifs_each_answered_exactly_once() {
    const N_WORKERS: usize = 4;
    const M_PER_WORKER: usize = 50;
    const TOTAL: usize = N_WORKERS * M_PER_WORKER;

    let responder = Arc::new(MockResponder::new());
    let counters = Arc::new(Counters::new());

    let (sender, receiver) = mpsc::channel::<WorkItem>();
    let rx = Arc::new(Mutex::new(receiver));

    // Spawn the drain pool.
    let mut handles = Vec::new();
    for _ in 0..N_WORKERS {
        let rx = rx.clone();
        let responder = responder.clone();
        let counters = counters.clone();
        handles.push(std::thread::spawn(move || {
            // socket + allow-all → Action::Allow (continue_syscall).
            drain_worker(
                rx,
                responder,
                counters,
                "allow-all.yaml",
                ExecutionMode::Enforce,
            );
        }));
    }

    // Feed TOTAL notifications, each with a unique id.
    for i in 0..TOTAL {
        sender
            .send(WorkItem {
                notif: socket_notif(i as u64, 1000 + i as u32),
                syscall: "socket",
            })
            .unwrap();
    }
    // Drop the sender so workers break out of recv after draining.
    drop(sender);
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // Each notif was an allow → exactly one continue per notif, no double.
    assert_eq!(
        responder.continue_count(),
        TOTAL,
        "every notification must be answered exactly once with continue"
    );
    assert_eq!(responder.deny_count(), 0, "no denials expected");
    assert_eq!(responder.kill_count(), 0, "no kills expected");

    // Counter sum invariant holds under contention.
    let snap = counters.snapshot();
    assert_eq!(
        snap.allowed, TOTAL as u64,
        "allowed counter must equal total"
    );
    assert_eq!(
        snap.syscalls_total,
        (snap.allowed + snap.denied + snap.killed),
        "syscalls_total must equal allowed + denied + killed"
    );

    // Exactly-once at the id granularity: every id appears once in the log.
    let calls = responder.calls();
    assert_eq!(calls.len(), TOTAL, "exactly one response per notification");
    let mut ids: Vec<u64> = calls
        .iter()
        .map(|c| match c {
            ResponseCall::Continue(id) => *id,
            ResponseCall::Deny(id, _) => *id,
            ResponseCall::Kill(_) => unreachable!("no kills in this test"),
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids.len(),
        TOTAL,
        "every notification id answered exactly once"
    );
}

/// (b) Kill-arm serialization: many concurrent Kill dispatches never overlap
/// inside the kill critical section (KILL_MUTEX holds), and the kill count is
/// exactly the number of dispatched notifications.
#[test]
fn kill_arm_serialized_under_contention() {
    const N_WORKERS: usize = 8;
    const TOTAL: usize = 200;

    let responder = Arc::new(MockResponder::new());
    let counters = Arc::new(Counters::new());

    let (sender, receiver) = mpsc::channel::<WorkItem>();
    let rx = Arc::new(Mutex::new(receiver));

    let mut handles = Vec::new();
    for _ in 0..N_WORKERS {
        let rx = rx.clone();
        let responder = responder.clone();
        let counters = counters.clone();
        handles.push(std::thread::spawn(move || {
            // ptrace + production-strict → Action::Kill (the KILL_MUTEX arm).
            drain_worker(
                rx,
                responder,
                counters,
                "production-strict.yaml",
                ExecutionMode::Enforce,
            );
        }));
    }

    for i in 0..TOTAL {
        sender
            .send(WorkItem {
                notif: ptrace_notif(i as u64, 1000 + i as u32),
                syscall: "ptrace",
            })
            .unwrap();
    }
    drop(sender);
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(
        responder.kill_count(),
        TOTAL,
        "every Kill notification produces exactly one kill"
    );
    assert_eq!(
        responder.max_kill_in_flight(),
        1,
        "KILL_MUTEX must serialize the kill critical section (no overlap)"
    );
    assert_eq!(counters.snapshot().killed, TOTAL as u64);

    // Each dispatch records Kill then Deny (kill-before-resume), so the log has
    // 2 entries per notification.
    assert_eq!(responder.calls().len(), TOTAL * 2);
}

/// (c) Graceful drain: dropping the sender ends every worker's recv loop and
/// all threads join; the counts equal exactly what was sent (no drops, no
/// extra work after the channel closed).
#[test]
fn graceful_drain_on_sender_drop() {
    const N_WORKERS: usize = 3;
    const TOTAL: usize = 30;

    let responder = Arc::new(MockResponder::new());
    let counters = Arc::new(Counters::new());

    let (sender, receiver) = mpsc::channel::<WorkItem>();
    let rx = Arc::new(Mutex::new(receiver));

    let mut handles = Vec::new();
    for _ in 0..N_WORKERS {
        let rx = rx.clone();
        let responder = responder.clone();
        let counters = counters.clone();
        handles.push(std::thread::spawn(move || {
            drain_worker(
                rx,
                responder,
                counters,
                "allow-all.yaml",
                ExecutionMode::Enforce,
            );
        }));
    }

    for i in 0..TOTAL {
        sender
            .send(WorkItem {
                notif: socket_notif(i as u64, 1000 + i as u32),
                syscall: "socket",
            })
            .unwrap();
    }
    // Closing the channel must let every worker break and join cleanly.
    drop(sender);
    for (i, h) in handles.into_iter().enumerate() {
        h.join()
            .unwrap_or_else(|_| panic!("worker {i} did not join after sender drop"));
    }

    assert_eq!(
        responder.continue_count(),
        TOTAL,
        "all sent notifications drained before workers exited"
    );
    assert_eq!(counters.snapshot().allowed, TOTAL as u64);
}

/// Mixed allow + openat path through the pool: confirms the reader-backed
/// dispatch path also flows through workers exactly once.
#[test]
fn mixed_openat_drain_exactly_once() {
    const N_WORKERS: usize = 4;
    const TOTAL: usize = 40;

    let responder = Arc::new(MockResponder::new());
    let counters = Arc::new(Counters::new());

    // openat needs a reader; use a per-worker drain that supplies one.
    let (sender, receiver) = mpsc::channel::<u64>();
    let rx = Arc::new(Mutex::new(receiver));

    let mut handles = Vec::new();
    for _ in 0..N_WORKERS {
        let rx = rx.clone();
        let responder = responder.clone();
        let counters = counters.clone();
        handles.push(std::thread::spawn(move || {
            let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
            let alert = AlertClient::noop();
            loop {
                let id = match rx.lock().unwrap().recv() {
                    Ok(id) => id,
                    Err(_) => break,
                };
                let notif = SeccompNotif {
                    id,
                    pid: 1000 + id as u32,
                    flags: 0,
                    data: SeccompData {
                        nr: 257, // SYS_openat
                        arch: 0,
                        instruction_pointer: 0,
                        args: [(-100i64) as u64, 0x1000, 0, 0, 0, 0],
                    },
                };
                let factory = path_reader_factory("/app/data/file.txt");
                dispatch_with_responder(
                    &notif,
                    -1,
                    &policy,
                    ExecutionMode::Enforce,
                    LogLevel::Error,
                    sentinel::alert::AlertMode::Off,
                    &alert,
                    &counters,
                    &*responder,
                    &*factory,
                    Some("openat"),
                );
            }
        }));
    }

    for i in 0..TOTAL {
        sender.send(i as u64).unwrap();
    }
    drop(sender);
    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert_eq!(
        responder.continue_count(),
        TOTAL,
        "every openat answered once"
    );
    assert_eq!(counters.snapshot().allowed, TOTAL as u64);
}
