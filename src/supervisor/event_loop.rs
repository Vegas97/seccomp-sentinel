//! Supervisor event loop using epoll and seccomp notify.

#[cfg(target_os = "linux")]
use crate::supervisor::response::SeccompNotif;
#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;

// ioctl numbers for seccomp notify, derived from kernel headers:
//   SECCOMP_IOCTL_NOTIF_RECV = _IOWR('!', 0, struct seccomp_notif)
//   SECCOMP_IOCTL_NOTIF_SEND = _IOWR('!', 1, struct seccomp_notif_resp)
//
// _IOC encoding: dir(2) << 30 | size(14) << 16 | type(8) << 8 | nr(8)
// x86_64 and aarch64 share the same _IOC layout on Linux.
// Other architectures (MIPS, SPARC, PowerPC) use different layouts
// and are blocked at compile time.
//
// Stored as u64 for portability; cast to the platform's ioctl request type
// at call sites via `as IoctlRequest` (c_ulong on glibc, c_int on musl).

/// Portable ioctl request type: `c_ulong` on glibc, `c_int` on musl.
#[cfg(target_os = "linux")]
#[cfg(target_env = "musl")]
pub type IoctlRequest = libc::c_int;
#[cfg(target_os = "linux")]
#[cfg(not(target_env = "musl"))]
pub type IoctlRequest = libc::c_ulong;

/// ioctl number for receiving a seccomp notification.
/// Encodes: direction=RW, size=80 (sizeof seccomp_notif), type='!', nr=0.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const SECCOMP_IOCTL_NOTIF_RECV: u64 = 0xc050_2100;

/// ioctl number for sending a seccomp notification response.
/// Encodes: direction=RW, size=24 (sizeof seccomp_notif_resp), type='!', nr=1.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const SECCOMP_IOCTL_NOTIF_SEND: u64 = 0xc018_2101;

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
compile_error!(
    "seccomp ioctl constants are only defined for x86_64 and aarch64 — \
     other architectures use different _IOC encoding"
);

/// Epoll-based supervisor loop that polls the seccomp notify fd.
#[cfg(target_os = "linux")]
pub struct SupervisorLoop {
    notify_fd: RawFd,
    epoll_fd: RawFd,
}

#[cfg(target_os = "linux")]
impl SupervisorLoop {
    /// Create a new supervisor loop for the given notify fd.
    ///
    /// Sets up an epoll instance watching the notify fd for readability.
    pub fn new(notify_fd: RawFd) -> std::io::Result<Self> {
        let epoll_fd = unsafe { libc::epoll_create1(0) };
        if epoll_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: notify_fd as u64,
        };
        let ret = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, notify_fd, &mut event) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(epoll_fd) };
            return Err(err);
        }

        // Set notify fd to non-blocking to prevent indefinite blocking
        // on spurious epoll wakeups or drained notifications.
        let flags = unsafe { libc::fcntl(notify_fd, libc::F_GETFL) };
        if flags < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(epoll_fd) };
            return Err(err);
        }
        let ret = unsafe { libc::fcntl(notify_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(epoll_fd) };
            return Err(err);
        }

        Ok(Self {
            notify_fd,
            epoll_fd,
        })
    }

    /// Receive one seccomp notification from the notify fd.
    ///
    /// Retries on EINTR (signal interruption during ioctl). Returns
    /// EAGAIN/EWOULDBLOCK to the caller when the non-blocking fd has
    /// no pending notification.
    fn recv_notif(&self) -> std::io::Result<SeccompNotif> {
        let mut notif = SeccompNotif::default();
        loop {
            let ret = unsafe {
                libc::ioctl(
                    self.notify_fd,
                    SECCOMP_IOCTL_NOTIF_RECV as IoctlRequest,
                    &mut notif as *mut SeccompNotif,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(notif);
        }
    }

    /// Run the loop once — wait for one notification and call the handler.
    pub fn run_once<F>(&mut self, mut handler: F) -> std::io::Result<()>
    where
        F: FnMut(&SeccompNotif) -> std::io::Result<()>,
    {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
        loop {
            let nfds = unsafe { libc::epoll_wait(self.epoll_fd, events.as_mut_ptr(), 1, 5000) };
            if nfds < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if nfds == 0 {
                // Timeout — no notification
                continue;
            }

            // Check for HUP/ERR (fd closed)
            if events[0].events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
                return Ok(());
            }

            match self.recv_notif() {
                Ok(notif) => {
                    handler(&notif)?;
                    return Ok(());
                }
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Run the loop until the shutdown flag is set or the fd closes.
    pub fn run_with_shutdown<F>(
        &mut self,
        shutdown: &Arc<AtomicBool>,
        mut handler: F,
    ) -> std::io::Result<()>
    where
        F: FnMut(&SeccompNotif) -> std::io::Result<()>,
    {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return Ok(());
            }

            let nfds = unsafe { libc::epoll_wait(self.epoll_fd, events.as_mut_ptr(), 64, 100) };
            if nfds < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if nfds == 0 {
                // Timeout — check shutdown and loop
                continue;
            }

            for event in events.iter().take(nfds as usize) {
                // Check for HUP/ERR (fd closed)
                if event.events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
                    return Ok(());
                }

                let notif = match self.recv_notif() {
                    Ok(n) => n,
                    Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => continue,
                    Err(e) => return Err(e),
                };
                handler(&notif)?;
            }
        }
    }

    /// Run the receiver loop for the concurrent-draining worker pool (B-2).
    ///
    /// Identical epoll/recv loop to [`Self::run_with_shutdown`], but instead of
    /// calling an inline handler it hands each received notification to a worker
    /// pool via the unbounded mpsc `sender`. This thread does ONLY the
    /// `NOTIF_RECV` ioctl + a non-blocking `send` — it must never block, or the
    /// kernel notification queue backs up and notifications expire (the exact
    /// cold-start failure B-2 exists to fix).
    ///
    /// Exactly-once: this is the sole `recv_notif` (NOTIF_RECV) site, so each
    /// notification id is received once and FIFO-delivered to exactly one worker.
    ///
    /// `sender.send(notif)` MOVES the owned notification (no clone). A send error
    /// means every receiver has been dropped (the pool is torn down) — that is a
    /// clean shutdown, so we return `Ok(())` rather than surfacing an error.
    ///
    /// Gated OFF by default: only reached when `HIVE_SENTINEL_WORKERS >= 2`. With
    /// the var unset or `1`, the proven serial [`Self::run_with_shutdown`] path
    /// runs instead, byte-identical to today.
    pub fn run_with_pool(
        &mut self,
        shutdown: &Arc<AtomicBool>,
        sender: std::sync::mpsc::Sender<SeccompNotif>,
    ) -> std::io::Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return Ok(());
            }

            let nfds = unsafe { libc::epoll_wait(self.epoll_fd, events.as_mut_ptr(), 64, 100) };
            if nfds < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if nfds == 0 {
                // Timeout — check shutdown and loop
                continue;
            }

            for event in events.iter().take(nfds as usize) {
                // Check for HUP/ERR (fd closed)
                if event.events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0 {
                    return Ok(());
                }

                let notif = match self.recv_notif() {
                    Ok(n) => n,
                    Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => continue,
                    Err(e) => return Err(e),
                };
                // MOVE the owned notif into the pool. Err => all workers gone
                // (pool torn down) => clean shutdown.
                if sender.send(notif).is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SupervisorLoop {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.epoll_fd);
        }
    }
}
