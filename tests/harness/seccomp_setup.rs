//! Test harness for fork + seccomp notify fd setup.
//!
//! Provides `fork_with_seccomp()` which forks a child process, installs a
//! seccomp-bpf filter with `SECCOMP_RET_USER_NOTIF` on specified syscalls,
//! passes the notify fd to the parent via SCM_RIGHTS, and synchronizes
//! via a pipe barrier.

use nix::unistd::Pid;
use std::io::{Read, Write};
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;

// seccomp constants not in libc
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 8;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// BPF constants
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

/// Offset of `nr` (syscall number) in `struct seccomp_data`.
const SECCOMP_DATA_NR_OFFSET: u32 = 0;

#[repr(C)]
#[derive(Copy, Clone)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Build a BPF filter program that returns `SECCOMP_RET_USER_NOTIF` for the
/// specified syscall numbers and `SECCOMP_RET_ALLOW` for everything else.
fn build_bpf_filter(syscall_nrs: &[i64]) -> Vec<SockFilter> {
    assert!(
        syscall_nrs.len() <= u8::MAX as usize,
        "too many syscalls for this linear seccomp filter"
    );

    let mut insns = Vec::new();

    // Load syscall number: BPF_LD | BPF_W | BPF_ABS
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    });

    // For each syscall: JEQ → notify
    for (i, &nr) in syscall_nrs.iter().enumerate() {
        let remaining = syscall_nrs.len() - i - 1;
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (remaining + 1) as u8, // jump to NOTIFY (past remaining JEQs + ALLOW)
            jf: 0,                     // fall through to next JEQ
            k: nr as u32,
        });
    }

    // Default: ALLOW
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    // NOTIFY
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_USER_NOTIF,
    });

    insns
}

/// Send a file descriptor over a Unix socket using SCM_RIGHTS.
fn send_fd(sock: &UnixStream, fd: RawFd) {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd;

    let iov = [IoSlice::new(&[0u8])];
    let fds = [fd];
    let cmsg = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(sock.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None).expect("sendmsg failed");
}

/// Receive a file descriptor over a Unix socket using SCM_RIGHTS.
fn recv_fd(sock: &UnixStream) -> RawFd {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    use std::io::IoSliceMut;
    use std::os::unix::io::AsRawFd;

    let mut buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg_buf = nix::cmsg_space!(RawFd);
    let msg = recvmsg::<()>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::empty(),
    )
    .expect("recvmsg failed");

    msg.cmsgs()
        .expect("failed to parse control messages")
        .find_map(|cmsg| match cmsg {
            ControlMessageOwned::ScmRights(fds) => fds.into_iter().next(),
            _ => None,
        })
        .expect("no fd received via SCM_RIGHTS")
}

/// Fork a child process, install a seccomp-bpf filter that triggers
/// `SECCOMP_RET_USER_NOTIF` on the given syscall numbers, and return
/// the notify fd and child PID to the parent.
///
/// The child executes `child_fn` after the synchronization barrier
/// (i.e., after the parent is ready to receive notifications).
///
/// # Panics
///
/// Panics if fork, seccomp setup, or fd passing fails.
///
/// # Thread Safety
///
/// The child process path performs operations that are not async-signal-safe.
/// Tests using this harness should run single-threaded:
/// `cargo test --test harness_smoke -- --test-threads=1`
pub fn fork_with_seccomp<F>(syscall_nrs: &[i64], child_fn: F) -> (RawFd, Pid)
where
    F: FnOnce(),
{
    // Create Unix socket pair for SCM_RIGHTS fd passing
    let (sock_parent, sock_child) = UnixStream::pair().expect("socketpair failed");

    // Create pipe for synchronization barrier (parent writes, child reads)
    let (mut barrier_read, mut barrier_write) = {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0, "pipe failed: {}", std::io::Error::last_os_error());
        unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    };

    let filter = build_bpf_filter(syscall_nrs);

    match unsafe { libc::fork() } {
        -1 => panic!("fork failed: {}", std::io::Error::last_os_error()),
        0 => {
            // === CHILD ===
            drop(sock_parent);
            drop(barrier_write);

            // PR_SET_NO_NEW_PRIVS is required before installing seccomp filters
            let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            assert!(ret == 0, "prctl(PR_SET_NO_NEW_PRIVS) failed");

            // Install seccomp filter with NEW_LISTENER flag to get notify fd
            let prog = SockFprog {
                len: filter.len() as u16,
                filter: filter.as_ptr(),
            };

            let notify_fd = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    &prog as *const SockFprog,
                )
            };
            assert!(
                notify_fd >= 0,
                "seccomp(SET_MODE_FILTER, NEW_LISTENER) failed: {}",
                std::io::Error::last_os_error()
            );

            // Send notify fd to parent via SCM_RIGHTS
            send_fd(&sock_child, notify_fd as RawFd);
            drop(sock_child);

            // Close notify fd in child — parent owns it now
            unsafe {
                libc::close(notify_fd as RawFd);
            }

            // Wait on barrier — parent will write when ready
            let mut buf = [0u8; 1];
            if barrier_read.read_exact(&mut buf).is_err() {
                unsafe { libc::_exit(1) };
            }
            drop(barrier_read);

            // Execute the child closure
            child_fn();

            // Exit cleanly
            unsafe {
                libc::_exit(0);
            }
        }
        child_pid => {
            // === PARENT ===
            drop(sock_child);
            drop(barrier_read);

            // Receive notify fd from child
            let notify_fd = recv_fd(&sock_parent);
            drop(sock_parent);

            // Signal child that parent is ready
            barrier_write
                .write_all(&[1u8])
                .expect("failed to signal child readiness");
            drop(barrier_write);

            (notify_fd, Pid::from_raw(child_pid))
        }
    }
}
