//! PID 1 responsibilities: zombie reaping, signal forwarding, exit code propagation.
//!
//! When running as PID 1 inside a VM, sentinel must handle SIGCHLD for zombie reaping,
//! forward SIGTERM/SIGINT/SIGHUP to the supervised child, and exit with the child's
//! exit code.
//!
//! ## Single-Child Assumption
//!
//! This module tracks exactly ONE child process via `CHILD_PID` and `EXIT_STATUS`
//! global atomics (required because signal handlers cannot capture closures in Rust).
//!
//! **Grandchild behavior:** If the supervised child forks, grandchildren inherit the
//! seccomp filter and their trapped syscalls generate notifications. However, when
//! the original child exits, the notify fd closes, the supervisor loop exits, and
//! grandchildren receive ENOSYS for all trapped syscalls (fail-closed). Sentinel
//! reports the original child's exit code and does not track grandchild processes.
//!
//! **Implication:** Sentinel is designed for single-process workloads (e.g., a Bun
//! service). Daemons that fork into the background should be launched with `exec`
//! in the foreground to avoid the grandchild orphan scenario.

#[cfg(target_os = "linux")]
use nix::sys::wait::{waitpid, WaitStatus};
#[cfg(target_os = "linux")]
use nix::unistd::Pid;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicI32, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;

/// Global child PID for signal handlers (signal handlers can't capture closures).
#[cfg(target_os = "linux")]
static CHILD_PID: AtomicI32 = AtomicI32::new(0);

/// Global exit status — set by SIGCHLD handler when supervised child exits.
#[cfg(target_os = "linux")]
static EXIT_STATUS: AtomicI32 = AtomicI32::new(-1);

/// Install SIGCHLD, SIGTERM, SIGINT, SIGHUP signal handlers.
///
/// - SIGCHLD: reap zombies and record the supervised child's exit status
/// - SIGTERM/SIGINT/SIGHUP: forward to the supervised child
#[cfg(target_os = "linux")]
pub fn install_signal_handlers(child_pid: Pid, exit_status: Arc<AtomicI32>) {
    // Reset global state before configuring for new child
    EXIT_STATUS.store(-1, Ordering::SeqCst);
    CHILD_PID.store(child_pid.as_raw(), Ordering::SeqCst);
    let _ = &exit_status; // intentional: ensures Arc is kept alive for signal handler lifetime

    unsafe {
        // SIGCHLD — reap zombies
        // No SA_RESTART: let waitpid return EINTR after reaping so the
        // wait_for_child_exit loop can check EXIT_STATUS immediately.
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigchld_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_NOCLDSTOP;
        libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());

        // SIGTERM — forward to child
        // No SA_RESTART: allow waitpid to return EINTR so the
        // wait_for_child_exit loop can re-check EXIT_STATUS promptly.
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = forward_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());

        // SIGINT — forward to child
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = forward_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());

        // SIGHUP — forward to child
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = forward_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

/// SIGCHLD handler — reap all zombie children and record exit status.
#[cfg(target_os = "linux")]
extern "C" fn sigchld_handler(
    _sig: libc::c_int,
    _info: *mut libc::siginfo_t,
    _ctx: *mut libc::c_void,
) {
    let supervised_pid = CHILD_PID.load(Ordering::SeqCst);

    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }

        // If this is our supervised child, record the exit status
        if pid == supervised_pid {
            if libc::WIFEXITED(status) {
                EXIT_STATUS.store(libc::WEXITSTATUS(status), Ordering::SeqCst);
            } else if libc::WIFSIGNALED(status) {
                EXIT_STATUS.store(128 + libc::WTERMSIG(status), Ordering::SeqCst);
            }
        }
    }
}

/// Signal handler that forwards the received signal to the supervised child.
#[cfg(target_os = "linux")]
extern "C" fn forward_signal_handler(
    sig: libc::c_int,
    _info: *mut libc::siginfo_t,
    _ctx: *mut libc::c_void,
) {
    let child_pid = CHILD_PID.load(Ordering::SeqCst);
    if child_pid > 0 {
        unsafe {
            libc::kill(child_pid, sig);
        }
    }
}

/// Wait for the supervised child to exit and return the appropriate exit code.
///
/// Returns the child's exit code, or 128 + signal_number if killed by a signal.
#[cfg(target_os = "linux")]
pub fn wait_for_child_exit(child_pid: Pid, exit_status: &AtomicI32) -> i32 {
    let code = loop {
        let stored = EXIT_STATUS.load(Ordering::SeqCst);
        if stored >= 0 {
            break stored;
        }

        // Try waitpid with blocking
        match waitpid(child_pid, None) {
            Ok(WaitStatus::Exited(_, code)) => break code,
            Ok(WaitStatus::Signaled(_, sig, _)) => break 128 + sig as i32,
            Err(nix::errno::Errno::ECHILD) => {
                // Already reaped by SIGCHLD handler — but the handler may
                // still be writing EXIT_STATUS on another core. The kernel
                // reap (waitpid in handler) and the userspace store
                // (EXIT_STATUS.store) are not atomic, so spin briefly.
                for _ in 0..10_000 {
                    let stored = EXIT_STATUS.load(Ordering::SeqCst);
                    if stored >= 0 {
                        break;
                    }
                    std::hint::spin_loop();
                }
                let stored = EXIT_STATUS.load(Ordering::SeqCst);
                if stored >= 0 {
                    break stored;
                }
                eprintln!(
                    "sentinel: child reaped but exit status unknown (pid {})",
                    child_pid
                );
                break 1;
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Ok(_) => continue, // StillAlive, Stopped, etc. — keep waiting
            Err(e) => {
                eprintln!("sentinel: waitpid failed unexpectedly: {e}");
                break 255;
            }
        }
    };

    // Sync the global exit status back to the caller's AtomicI32
    exit_status.store(code, Ordering::SeqCst);
    code
}
