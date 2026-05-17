//! TOCTOU mitigation for seccomp notify.
//!
//! After reading from `/proc/pid/mem`, validates that the seccomp notification
//! is still active before sending a response. Prevents time-of-check to
//! time-of-use races where the process could change identity between the
//! memory read and the response.

#[cfg(target_os = "linux")]
use crate::supervisor::event_loop::IoctlRequest;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};

/// ioctl number for `SECCOMP_IOCTL_NOTIF_ID_VALID` — kernel >= 5.17.
/// `_IOW('!', 2, __u64)` = 0x4008_2102
const SECCOMP_IOCTL_NOTIF_ID_VALID_NEW: u64 = 0x4008_2102;

/// ioctl number for `SECCOMP_IOCTL_NOTIF_ID_VALID` — kernel 5.0–5.16.
/// `_IOR('!', 2, __u64)` = 0xc008_2102
const SECCOMP_IOCTL_NOTIF_ID_VALID_OLD: u64 = 0xc008_2102;

/// Cached ioctl number. 0 means not yet probed.
static CACHED_IOCTL: AtomicU64 = AtomicU64::new(0);

/// Validate that a seccomp notification is still active.
///
/// Calls `SECCOMP_IOCTL_NOTIF_ID_VALID` on the notify fd with the given
/// notification ID. Returns `true` if the notification is still valid,
/// `false` if it has expired (process exited or exec'd).
///
/// Handles both the old (`_IOR`) and new (`_IOW`) ioctl encodings to
/// support kernels from 5.0 through current.
///
/// This should be called after reading process memory and before sending
/// a response to detect TOCTOU races.
pub fn validate_notification(notify_fd: RawFd, id: u64) -> bool {
    let mut ioctl_nr = CACHED_IOCTL.load(Ordering::Relaxed);

    // First call: try the new encoding
    if ioctl_nr == 0 {
        ioctl_nr = SECCOMP_IOCTL_NOTIF_ID_VALID_NEW;
    }

    let ret = unsafe { libc::ioctl(notify_fd, ioctl_nr as IoctlRequest, &id as *const u64) };

    if ret == 0 {
        CACHED_IOCTL.store(ioctl_nr, Ordering::Relaxed);
        return true;
    }

    // If new encoding returned ENOTTY, try old encoding (kernel 5.0–5.16)
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOTTY) && ioctl_nr == SECCOMP_IOCTL_NOTIF_ID_VALID_NEW {
        let ret2 = unsafe {
            libc::ioctl(
                notify_fd,
                SECCOMP_IOCTL_NOTIF_ID_VALID_OLD as IoctlRequest,
                &id as *const u64,
            )
        };
        if ret2 == 0 {
            CACHED_IOCTL.store(SECCOMP_IOCTL_NOTIF_ID_VALID_OLD, Ordering::Relaxed);
            return true;
        }
    }

    // ENOENT = notification expired (expected), other errors = treat as invalid
    false
}

/// Validate notification using pidfd (Linux 5.6+) with fallback.
///
/// Uses `pidfd_open()` to obtain a stable handle to the process, verifying
/// it is still alive and preventing PID recycling between the check and
/// the response. Then validates the notification ID via
/// `SECCOMP_IOCTL_NOTIF_ID_VALID`.
///
/// If `pidfd_open` is not available (kernel < 5.6, `ENOSYS`), falls back
/// to [`validate_notification`] alone.
pub fn validate_with_pidfd(pid: i32, notify_fd: RawFd, id: u64) -> bool {
    // Try pidfd_open to pin the process identity
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0i32) };

    if pidfd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            // Kernel doesn't support pidfd_open — fall back
            return validate_notification(notify_fd, id);
        }
        // Process gone (ESRCH) or other error — notification is stale
        return false;
    }

    let pidfd = pidfd as RawFd;

    // pidfd_open succeeded — the process is alive and pinned.
    // Now validate the notification ID is still active.
    let valid = validate_notification(notify_fd, id);

    unsafe { libc::close(pidfd) };

    valid
}
