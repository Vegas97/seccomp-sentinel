//! Tests for the full seccomp notify allow/deny round-trip.
//!
//! Tier 2: Fork-based integration tests, Linux-only.
//! Verifies that allow/deny decisions propagate correctly to the child process.

#[cfg(target_os = "linux")]
mod harness;

#[cfg(target_os = "linux")]
mod tests {
    use super::harness::seccomp_setup::fork_with_seccomp;
    use nix::sys::wait::waitpid;
    use sentinel::supervisor::event_loop::SupervisorLoop;
    use sentinel::supervisor::response;
    use std::os::unix::io::FromRawFd;

    /// Helper: make a connect() call and return the errno (0 on success).
    /// The child writes the errno to a pipe so the parent can read it.
    fn run_connect_test<F>(decision_fn: F) -> i32
    where
        F: Fn(i64, u64) + Send + 'static,
    {
        // Pipe for child to report errno back to parent
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0, "pipe failed");
        let read_fd = fds[0];
        let write_fd = fds[1];

        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], move || {
            // Close read end in child
            unsafe { libc::close(read_fd) };

            unsafe {
                let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_port = 80u16.to_be();
                addr.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
                let ret = libc::connect(
                    sock,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
                let errno = if ret < 0 {
                    *libc::__errno_location()
                } else {
                    0
                };
                // Write errno to pipe
                let errno_bytes = errno.to_ne_bytes();
                libc::write(write_fd, errno_bytes.as_ptr() as *const libc::c_void, 4);
                libc::close(sock);
            }
        });

        // Close write end in parent
        unsafe { libc::close(write_fd) };

        // Receive notification and apply decision
        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor");
        sup.run_once(|notif| {
            decision_fn(notify_fd as i64, notif.id);
            Ok(())
        })
        .expect("run_once failed");

        // Read errno from child
        use std::io::Read;
        let mut read_end = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let mut buf = [0u8; 4];
        read_end
            .read_exact(&mut buf)
            .expect("failed to read errno from child");
        let errno = i32::from_ne_bytes(buf);

        unsafe { libc::close(notify_fd) };
        let _ = waitpid(child_pid, None);

        errno
    }

    /// Child calls connect() — supervisor denies with EPERM — child gets EPERM.
    #[test]
    fn deny_with_eperm() {
        let errno = run_connect_test(|fd, id| {
            response::deny_syscall(fd as i32, id, libc::EPERM).expect("deny failed");
        });
        assert_eq!(errno, libc::EPERM, "child should get EPERM, got {errno}");
    }

    /// Child calls connect() — supervisor allows — child does NOT get EPERM.
    #[test]
    #[allow(deprecated)]
    fn allow_lets_syscall_through() {
        let errno = run_connect_test(|fd, id| {
            response::spoof_return_zero(fd as i32, id).expect("allow failed");
        });
        // On allow, connect to 127.0.0.1:80 will get ECONNREFUSED (nothing listening)
        // The key assertion: it's NOT EPERM (which would mean deny was applied).
        assert_ne!(
            errno,
            libc::EPERM,
            "allowed syscall should not return EPERM"
        );
    }

    /// Deny with custom errno EACCES — child gets EACCES.
    #[test]
    fn deny_with_eacces() {
        let errno = run_connect_test(|fd, id| {
            response::deny_syscall(fd as i32, id, libc::EACCES).expect("deny failed");
        });
        assert_eq!(errno, libc::EACCES, "child should get EACCES, got {errno}");
    }

    /// Multiple sequential syscalls — each gets independent decision.
    #[test]
    #[allow(deprecated)]
    fn multiple_sequential_decisions() {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0);
        let read_fd = fds[0];
        let write_fd = fds[1];

        let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_connect], move || {
            unsafe { libc::close(read_fd) };
            unsafe {
                // First connect — will be denied
                let sock1 = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as u16;
                addr.sin_port = 80u16.to_be();
                addr.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
                let ret = libc::connect(
                    sock1,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
                let e1 = if ret < 0 {
                    *libc::__errno_location()
                } else {
                    0
                };
                let bytes = e1.to_ne_bytes();
                libc::write(write_fd, bytes.as_ptr() as *const libc::c_void, 4);
                libc::close(sock1);

                // Second connect — will be allowed
                let sock2 = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let ret = libc::connect(
                    sock2,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                );
                let e2 = if ret < 0 {
                    *libc::__errno_location()
                } else {
                    0
                };
                let bytes = e2.to_ne_bytes();
                libc::write(write_fd, bytes.as_ptr() as *const libc::c_void, 4);
                libc::close(sock2);
            }
        });

        unsafe { libc::close(write_fd) };

        let mut sup = SupervisorLoop::new(notify_fd).expect("failed to create supervisor");
        let mut call_count = 0;

        // Handle two notifications: deny first, allow second
        for _ in 0..2 {
            sup.run_once(|notif| {
                call_count += 1;
                if call_count == 1 {
                    response::deny_syscall(notify_fd, notif.id, libc::EPERM)
                } else {
                    response::spoof_return_zero(notify_fd, notif.id)
                }
            })
            .expect("run_once failed");
        }

        use std::io::Read;
        let mut read_end = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let mut buf = [0u8; 4];

        read_end.read_exact(&mut buf).expect("read errno 1 failed");
        let errno1 = i32::from_ne_bytes(buf);

        read_end.read_exact(&mut buf).expect("read errno 2 failed");
        let errno2 = i32::from_ne_bytes(buf);

        assert_eq!(errno1, libc::EPERM, "first connect should be denied");
        assert_ne!(errno2, libc::EPERM, "second connect should be allowed");

        unsafe { libc::close(notify_fd) };
        let _ = waitpid(child_pid, None);
    }
}
