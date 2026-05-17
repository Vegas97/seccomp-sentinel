//! Proof-of-concept: TOCTOU memory-mutation race in seccomp notify.
//!
//! This file documents a fundamental limitation of `SECCOMP_RET_USER_NOTIF`:
//! the `SECCOMP_IOCTL_NOTIF_ID_VALID` check validates cookie liveness (process
//! hasn't exited or exec'd) but does **NOT** validate that memory contents are
//! unchanged since the supervisor read them.
//!
//! A multi-threaded tracee can mutate its own memory (e.g., sockaddr, pathname)
//! between the supervisor's `read_bytes()` and the kernel's `CONTINUE` execution.
//!
//! The kernel documentation states:
//!
//! > "It is worth noting that `seccomp_unotif_id_valid` only confirms that the
//! > notification is still alive. It does not mean the memory the supervisor
//! > read is still valid."
//!
//! ## Attack Flow
//!
//! 1. Thread A calls `connect(&addr_good)` — trapped by seccomp
//! 2. Supervisor reads `/proc/pid/mem` — sees `addr_good` (allowed address)
//! 3. Thread B rewrites `addr_good` to `addr_evil` in-place
//! 4. Supervisor validates cookie (still valid — process alive)
//! 5. Supervisor sends `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
//! 6. Kernel resumes `connect()` with `addr_evil`
//!
//! ## Mitigation Path
//!
//! `pidfd_getfd()` (kernel 5.6+) allows the supervisor to obtain the tracee's
//! file descriptors and perform operations on its behalf, avoiding the
//! read-then-continue pattern. This requires a fundamentally different response
//! model and is deferred to v2.0.
//!
//! ## Current Defense
//!
//! - Single-threaded runtimes (e.g., Bun) are not vulnerable
//! - VM isolation (libkrun) provides the primary security boundary
//! - Sentinel is one layer in a defense-in-depth model
//!
//! ## References
//!
//! - `SECURITY.md` — Known Limitations section
//! - Linux kernel seccomp_unotify(2) man page
//! - `src/inspect/toctou.rs` — current validation implementation

#![cfg(target_os = "linux")]

/// This test is intentionally `#[ignore]`d. It documents the TOCTOU gap
/// as executable documentation, not as a passing regression test.
///
/// A full proof-of-concept would:
/// 1. Fork a child with seccomp notify on `connect()`
/// 2. Child spawns two threads sharing a `sockaddr` on the heap
/// 3. Thread A calls `connect(&shared_addr)` where `shared_addr = 127.0.0.1:3000`
/// 4. Thread B spins until the notification is pending, then overwrites
///    `shared_addr` to `169.254.169.254:80` (AWS IMDS)
/// 5. Parent (supervisor) reads `shared_addr`, sees `127.0.0.1`, sends CONTINUE
/// 6. Kernel executes `connect()` with the mutated `169.254.169.254` address
///
/// This is not implemented as a runnable exploit because:
/// - It requires precise timing (inherently racy)
/// - It would be flaky by nature in CI
/// - The purpose is documentation, not regression detection
/// - The underlying gap is a known Linux kernel design trade-off
#[test]
#[ignore]
fn toctou_memory_mutation_is_documented_limitation() {
    // This test exists as executable documentation.
    // See module-level doc comments for the full attack description.
    // See SECURITY.md "Known Limitations" for risk assessment.
}
