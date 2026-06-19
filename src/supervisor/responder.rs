//! Responder trait for seccomp notification responses.
//!
//! Abstracts the kernel ioctl calls (continue/deny), TOCTOU validation, and
//! process kill behind a trait so `dispatch_with_responder` can be tested with
//! a mock on any platform.

/// Abstraction over seccomp notification response operations.
///
/// Production code uses `RealResponder` which delegates to the actual kernel
/// ioctls and /proc validation. Tests inject a `MockResponder` to verify
/// every code path in the dispatch function.
pub trait Responder: Send + Sync {
    /// Allow the intercepted syscall to execute in the kernel.
    fn continue_syscall(&self, notify_fd: i32, id: u64) -> std::io::Result<()>;

    /// Deny the intercepted syscall with the given errno.
    fn deny_syscall(&self, notify_fd: i32, id: u64, errno: i32) -> std::io::Result<()>;

    /// Pre-handler TOCTOU check: is this notification still valid?
    fn validate_pre(&self, pid: i32, notify_fd: i32, id: u64) -> bool;

    /// Post-handler TOCTOU check: is this notification still valid after memory reads?
    fn validate_post(&self, notify_fd: i32, id: u64) -> bool;

    /// Terminate a process (used for Action::Kill).
    fn kill_process(&self, pid: i32);
}

/// Production responder that delegates to real kernel ioctls.
#[cfg(target_os = "linux")]
pub struct RealResponder;

#[cfg(target_os = "linux")]
impl Responder for RealResponder {
    fn continue_syscall(&self, notify_fd: i32, id: u64) -> std::io::Result<()> {
        crate::supervisor::response::continue_syscall(notify_fd, id)
    }

    fn deny_syscall(&self, notify_fd: i32, id: u64, errno: i32) -> std::io::Result<()> {
        crate::supervisor::response::deny_syscall(notify_fd, id, errno)
    }

    fn validate_pre(&self, pid: i32, notify_fd: i32, id: u64) -> bool {
        crate::inspect::toctou::validate_with_pidfd(pid, notify_fd, id)
    }

    fn validate_post(&self, notify_fd: i32, id: u64) -> bool {
        crate::inspect::toctou::validate_notification(notify_fd, id)
    }

    fn kill_process(&self, pid: i32) {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}
