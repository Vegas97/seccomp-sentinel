//! seccomp notification structs and response functions.

#[cfg(target_os = "linux")]
use crate::supervisor::event_loop::{IoctlRequest, SECCOMP_IOCTL_NOTIF_SEND};
#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;

/// seccomp notification data (matches `struct seccomp_data` from kernel).
#[repr(C)]
#[derive(Debug, Default, Clone)]
pub struct SeccompData {
    /// Syscall number.
    pub nr: i32,
    /// Architecture (AUDIT_ARCH_*).
    pub arch: u32,
    /// Instruction pointer at time of syscall.
    pub instruction_pointer: u64,
    /// Syscall arguments.
    pub args: [u64; 6],
}

/// seccomp notification (matches `struct seccomp_notif` from kernel).
#[repr(C)]
#[derive(Debug, Default, Clone)]
pub struct SeccompNotif {
    /// Unique notification ID.
    pub id: u64,
    /// PID of the process that triggered the notification.
    pub pid: u32,
    /// Notification flags.
    pub flags: u32,
    /// Syscall data.
    pub data: SeccompData,
}

/// seccomp notification response (matches `struct seccomp_notif_resp` from kernel).
#[repr(C)]
#[derive(Debug, Default, Clone)]
pub struct SeccompNotifResp {
    /// Must match the id from `SeccompNotif`.
    pub id: u64,
    /// Return value (0 for allow).
    pub val: i64,
    /// Negative errno (0 for allow, -EPERM for deny).
    pub error: i32,
    /// Response flags.
    pub flags: u32,
}

/// Spoof a successful syscall return (val=0, error=0, flags=0) without
/// executing the syscall. Use [`continue_syscall`] for real passthrough.
///
/// With `flags=0` the kernel does NOT execute the intercepted syscall —
/// it spoofs a return value of 0 to the caller. This is almost never the
/// correct "allow" semantic; use [`continue_syscall`] (FLAG_CONTINUE) to
/// let the kernel actually execute the syscall.
#[cfg(target_os = "linux")]
#[deprecated(note = "use continue_syscall() for real passthrough; this spoofs return 0")]
pub fn spoof_return_zero(notify_fd: RawFd, id: u64) -> std::io::Result<()> {
    send_response(
        notify_fd,
        SeccompNotifResp {
            id,
            val: 0,
            error: 0,
            flags: 0,
        },
    )
}

/// Deny a syscall by sending a response with the given errno.
#[cfg(target_os = "linux")]
pub fn deny_syscall(notify_fd: RawFd, id: u64, errno: i32) -> std::io::Result<()> {
    send_response(
        notify_fd,
        SeccompNotifResp {
            id,
            val: 0,
            error: -errno,
            flags: 0,
        },
    )
}

/// Flag that tells the kernel to actually execute the intercepted syscall
/// instead of spoofing a return value. Requires kernel 5.5+.
#[cfg(target_os = "linux")]
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

/// Tell the kernel to continue (actually execute) the intercepted syscall.
///
/// Unlike `spoof_return_zero` which spoofs a return value of 0, this sets
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE` so the kernel executes the original
/// syscall on behalf of the traced process. Requires kernel 5.5+.
#[cfg(target_os = "linux")]
pub fn continue_syscall(notify_fd: RawFd, id: u64) -> std::io::Result<()> {
    send_response(
        notify_fd,
        SeccompNotifResp {
            id,
            val: 0,
            error: 0,
            flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        },
    )
}

/// Send a seccomp notification response.
#[cfg(target_os = "linux")]
fn send_response(notify_fd: RawFd, resp: SeccompNotifResp) -> std::io::Result<()> {
    let ret = unsafe {
        libc::ioctl(
            notify_fd,
            SECCOMP_IOCTL_NOTIF_SEND as IoctlRequest,
            &resp as *const SeccompNotifResp,
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        // ENOENT means the notification expired (process exited/exec'd)
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}
