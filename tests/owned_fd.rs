//! Tests for RAII file descriptor management using std::os::fd::OwnedFd.
//!
//! Tier 1 — pure logic, runs on macOS + Linux.
//! Tests are serialized via mutex to prevent fd-number recycling races
//! in the multi-threaded test runner.

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

/// Serializes fd lifecycle tests to prevent fd-number recycling races.
static FD_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Monotonically increasing base for F_DUPFD so each test gets a unique range.
static FD_BASE: AtomicI32 = AtomicI32::new(200);

/// Helper: create a pipe and return both ends as OwnedFd.
fn make_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0, "pipe() failed");
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// Dup an fd to a high, unique fd number, then close the original.
fn dup_to_high_fd(owned: OwnedFd) -> (OwnedFd, i32) {
    let raw = owned.as_raw_fd();
    let base = FD_BASE.fetch_add(10, Ordering::Relaxed);
    let high = unsafe { libc::fcntl(raw, libc::F_DUPFD, base) };
    assert!(high >= base, "fcntl F_DUPFD failed");
    drop(owned);
    let new_owned = unsafe { OwnedFd::from_raw_fd(high) };
    (new_owned, high)
}

/// Returns true if the given raw fd is still open (valid).
fn fd_is_open(fd: i32) -> bool {
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// OwnedFd closes the file descriptor when dropped.
#[test]
fn owned_fd_closes_on_drop() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();

    let (read_owned, raw_read) = dup_to_high_fd(read_end);
    let (write_owned, raw_write) = dup_to_high_fd(write_end);

    assert!(fd_is_open(raw_read), "read fd should be open before drop");
    assert!(fd_is_open(raw_write), "write fd should be open before drop");

    drop(read_owned);
    drop(write_owned);

    assert!(!fd_is_open(raw_read), "read fd should be closed after drop");
    assert!(
        !fd_is_open(raw_write),
        "write fd should be closed after drop"
    );
}

/// into_raw_fd() transfers ownership — fd stays open after OwnedFd is consumed.
#[test]
fn owned_fd_into_raw_prevents_close() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();

    let (read_owned, raw_read) = dup_to_high_fd(read_end);

    // Transfer ownership out of OwnedFd
    let extracted = read_owned.into_raw_fd();
    assert_eq!(extracted, raw_read);

    // fd should still be open — OwnedFd no longer owns it
    assert!(
        fd_is_open(extracted),
        "fd should remain open after into_raw_fd()"
    );

    // Clean up manually
    unsafe { libc::close(extracted) };
    drop(write_end);
}

/// as_raw_fd() borrows without transferring ownership — fd stays managed.
#[test]
fn owned_fd_as_raw_borrows() {
    let _guard = FD_TEST_LOCK.lock().unwrap();
    let (read_end, write_end) = make_pipe();

    let (read_owned, raw_read) = dup_to_high_fd(read_end);

    // Borrow the fd — OwnedFd still owns it
    assert!(fd_is_open(raw_read), "fd should be open via as_raw_fd()");

    // Drop the OwnedFd — fd should close
    drop(read_owned);
    assert!(
        !fd_is_open(raw_read),
        "fd should be closed after OwnedFd drop"
    );

    drop(write_end);
}
