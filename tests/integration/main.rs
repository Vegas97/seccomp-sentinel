//! Integration tests for sentinel — Linux-only (Tier 2/3).
//!
//! These tests validate real seccomp interception, policy enforcement,
//! TOCTOU hardening, and fail-closed behavior.
//!
//! ## Note on harness duplication
//!
//! This file contains fork+seccomp harness code that overlaps with
//! `tests/harness/seccomp_setup.rs`. This duplication exists because Rust
//! compiles each file in `tests/` as a separate test binary. The `harness/`
//! module is only visible to test binaries that declare `mod harness;`, and
//! this integration binary (`tests/integration/main.rs`) has its own module
//! tree. Consolidating would require extracting the harness into a separate
//! crate or using `#[path]` attributes, which adds complexity without
//! improving correctness. The duplication is accepted and documented.

#![cfg(target_os = "linux")]

mod basic_interception;
mod default_action_deny;
mod fail_closed;
mod network_policy;
mod process_policy;
mod stress;
mod toctou_race;

use nix::unistd::Pid;
use std::os::unix::io::RawFd;

/// Fork a child that triggers a connect() syscall, trapped by seccomp.
///
/// Returns `(notify_fd, child_pid)`. The child blocks on connect() until
/// the parent sends a response via the notify fd.
///
/// Uses the same SCM_RIGHTS + barrier pattern as the test harness.
fn harness_fork_with_connect() -> (RawFd, Pid) {
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;
    use std::os::unix::net::UnixStream;

    // seccomp constants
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

    // Build BPF filter trapping connect()
    let filter = [
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0, // seccomp_data.nr offset
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: libc::SYS_connect as u32,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        },
    ];

    // SCM_RIGHTS helpers
    fn send_fd(sock: &UnixStream, fd: RawFd) {
        use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
        use std::io::IoSlice;
        use std::os::unix::io::AsRawFd;
        let iov = [IoSlice::new(&[0u8])];
        let fds = [fd];
        let cmsg = [ControlMessage::ScmRights(&fds)];
        sendmsg::<()>(sock.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
            .expect("sendmsg failed");
    }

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
            .expect("failed to parse cmsgs")
            .find_map(|cmsg| match cmsg {
                ControlMessageOwned::ScmRights(fds) => fds.into_iter().next(),
                _ => None,
            })
            .expect("no fd received")
    }

    let (sock_parent, sock_child) = UnixStream::pair().expect("socketpair failed");

    // Barrier pipe
    let (mut barrier_read, mut barrier_write) = {
        let mut fds = [0i32; 2];
        assert!(unsafe { libc::pipe(fds.as_mut_ptr()) } == 0);
        unsafe {
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        }
    };

    match unsafe { libc::fork() } {
        -1 => panic!("fork failed"),
        0 => {
            // === CHILD ===
            drop(sock_parent);
            drop(barrier_write);

            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };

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
            assert!(notify_fd >= 0, "seccomp install failed");

            send_fd(&sock_child, notify_fd as RawFd);
            drop(sock_child);
            unsafe { libc::close(notify_fd as RawFd) };

            // Wait for parent
            let mut buf = [0u8; 1];
            let _ = barrier_read.read_exact(&mut buf);
            drop(barrier_read);

            // Trigger connect() — this will block on seccomp notify
            let sockfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if sockfd >= 0 {
                let addr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as u16,
                    sin_port: 80u16.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc::connect(
                        sockfd,
                        &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as u32,
                    );
                    libc::close(sockfd);
                }
            }

            unsafe { libc::_exit(0) };
        }
        child_pid => {
            // === PARENT ===
            drop(sock_child);
            drop(barrier_read);

            let notify_fd = recv_fd(&sock_parent);
            drop(sock_parent);

            // Signal child to proceed
            barrier_write.write_all(&[1u8]).expect("barrier write");
            drop(barrier_write);

            (notify_fd, Pid::from_raw(child_pid))
        }
    }
}
