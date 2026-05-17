//! Tests verifying that file descriptors are closed on all error paths.
//!
//! Tier 1 — tests use pipe fds to simulate notify_fd lifecycle.
//! Verifies that OwnedFd RAII correctly closes fds when:
//! - An operation fails after fd creation (simulated supervisor init error)
//! - Normal completion (fd transferred and eventually dropped)
//! - Early exit (fd dropped before transfer)

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

/// Serializes fd lifecycle tests to prevent fd-number recycling races.
/// When tests run in parallel, a dropped fd can be reused by another thread's
/// pipe()/dup() between `drop(owned)` and `fd_is_open(raw)`, causing flaky
/// false-positive assertions.
static FD_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Monotonically increasing base for F_DUPFD so each test gets a unique range,
/// further reducing recycling odds even if the mutex is ever removed.
static FD_BASE: AtomicI32 = AtomicI32::new(100);

/// Returns true if the given raw fd is still open.
fn fd_is_open(fd: i32) -> bool {
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// Dup an fd to a high, unique fd number, then close the original.
/// Each call increments the base by 10 to avoid collisions across tests.
fn dup_to_high_fd(owned: OwnedFd) -> (OwnedFd, i32) {
    let raw = owned.as_raw_fd();
    let base = FD_BASE.fetch_add(10, Ordering::Relaxed);
    let high = unsafe { libc::fcntl(raw, libc::F_DUPFD, base) };
    assert!(high >= base, "fcntl F_DUPFD failed");
    drop(owned); // close the original
    let new_owned = unsafe { OwnedFd::from_raw_fd(high) };
    (new_owned, high)
}

/// Helper: create a pipe and return both ends as OwnedFd.
fn make_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0, "pipe() failed");
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// Simulates: notify_fd wrapped in OwnedFd, then an operation fails (like
/// SupervisorLoop::new) — the OwnedFd drop should close the fd automatically.
#[test]
fn notify_fd_closed_on_supervisor_init_error() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();
    drop(write_end);

    // Dup to high fd to avoid races with parallel test fd reuse
    let (owned, raw) = dup_to_high_fd(read_end);

    // Simulate supervisor init failure — OwnedFd drops on error path
    let _result: Result<(), &str> = {
        let _fd_ref = owned.as_raw_fd();
        Err("supervisor init failed")
    };

    drop(owned);

    assert!(
        !fd_is_open(raw),
        "notify_fd should be closed after OwnedFd drop on error path"
    );
}

/// Simulates the real flow: OwnedFd wraps fd, as_raw_fd() lends to supervisor,
/// then OwnedFd is dropped after supervisor finishes — fd is closed.
#[test]
fn notify_fd_closed_on_normal_exit() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();
    drop(write_end);

    let (owned, raw) = dup_to_high_fd(read_end);

    // Simulate: supervisor borrows the raw fd, runs, then finishes
    let _borrowed = owned.as_raw_fd();
    assert!(fd_is_open(raw), "fd should be open while OwnedFd is alive");

    // Simulate end of run_supervised — drop order: supervisor first, then OwnedFd
    drop(owned);
    assert!(
        !fd_is_open(raw),
        "notify_fd should be closed after normal exit"
    );
}

/// Simulates: child creates OwnedFd, but _exit() is called before send_fd.
/// OwnedFd drop closes the fd in the child (no leak).
#[test]
fn notify_fd_closed_on_early_child_exit() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();
    drop(write_end);

    let (owned, raw) = dup_to_high_fd(read_end);

    // Simulate: child wraps fd in OwnedFd, then error before send_fd
    // In real code, OwnedFd is dropped by stack unwinding before _exit
    drop(owned);

    assert!(
        !fd_is_open(raw),
        "child's notify_fd should be closed on early exit"
    );
}

/// Verifies that into_raw_fd() correctly transfers ownership — the fd
/// is NOT closed when the OwnedFd is consumed, allowing SCM_RIGHTS transfer.
#[test]
fn notify_fd_not_closed_after_ownership_transfer() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();
    drop(write_end);

    let (owned, raw) = dup_to_high_fd(read_end);

    // Simulate: child wraps fd, then transfers via into_raw_fd for SCM_RIGHTS
    let transferred = owned.into_raw_fd();
    assert_eq!(transferred, raw);
    assert!(
        fd_is_open(raw),
        "fd should remain open after into_raw_fd() — ownership transferred"
    );

    // Clean up manually (simulating parent closing it later)
    unsafe { libc::close(transferred) };
}
