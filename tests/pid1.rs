//! Tests for PID 1 responsibilities: zombie reaping, signal forwarding,
//! exit code propagation.
//!
//! Tier 2: Fork-based integration tests, Linux-only.

#[cfg(target_os = "linux")]
mod tests {
    use nix::sys::signal::{self, Signal};
    use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
    use nix::unistd::Pid;
    use sentinel::supervisor::pid1::{install_signal_handlers, wait_for_child_exit};
    use std::sync::atomic::AtomicI32;
    use std::sync::{Arc, Mutex};

    // Serialize all pid1 tests — install_signal_handlers uses process-wide
    // global state (CHILD_PID, EXIT_STATUS, signal registrations).
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Child process exits — supervisor reaps (no zombie left).
    #[test]
    fn reaps_zombie_child() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Barrier pipe: child blocks on read until parent signals handlers are installed.
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0, "pipe failed");
        let (pipe_r, pipe_w) = (fds[0], fds[1]);

        let child = unsafe { libc::fork() };
        match child {
            -1 => panic!("fork failed"),
            0 => {
                // Child: close write end, wait for parent to signal readiness.
                unsafe {
                    libc::close(pipe_w);
                    let mut buf = [0u8; 1];
                    libc::read(pipe_r, buf.as_mut_ptr() as *mut libc::c_void, 1);
                    libc::close(pipe_r);
                    libc::_exit(0);
                }
            }
            pid => {
                unsafe { libc::close(pipe_r) };
                let child_pid = Pid::from_raw(pid);

                // Install SIGCHLD handler
                let exit_status = Arc::new(AtomicI32::new(-1));
                install_signal_handlers(child_pid, Arc::clone(&exit_status));

                // Signal child that handlers are installed — child will now _exit(0).
                unsafe {
                    libc::write(pipe_w, [1u8].as_ptr() as *const libc::c_void, 1);
                    libc::close(pipe_w);
                }

                // Wait a moment for SIGCHLD
                std::thread::sleep(std::time::Duration::from_millis(100));

                // Verify child is reaped (waitpid should return ECHILD)
                match waitpid(child_pid, Some(WaitPidFlag::WNOHANG)) {
                    Err(nix::errno::Errno::ECHILD) => {} // Already reaped — success
                    Ok(WaitStatus::StillAlive) => {
                        // Not yet reaped, wait a bit more then try again
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        match waitpid(child_pid, Some(WaitPidFlag::WNOHANG)) {
                            Err(nix::errno::Errno::ECHILD) => {} // Reaped
                            other => panic!("expected ECHILD after delay, got {:?}", other),
                        }
                    }
                    Ok(WaitStatus::Exited(_, _)) => {} // waitpid got it directly — fine
                    other => panic!("expected zombie to be reaped, got {:?}", other),
                }
            }
        }
    }

    /// Send SIGTERM to parent — child receives SIGTERM.
    #[test]
    fn forwards_sigterm_to_child() {
        test_signal_forward(Signal::SIGTERM);
    }

    /// Send SIGINT to parent — child receives SIGINT.
    #[test]
    fn forwards_sigint_to_child() {
        test_signal_forward(Signal::SIGINT);
    }

    /// Send SIGHUP to parent — child receives SIGHUP.
    #[test]
    fn forwards_sighup_to_child() {
        test_signal_forward(Signal::SIGHUP);
    }

    fn test_signal_forward(sig: Signal) {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Use a pipe so child can report it received the signal
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);

        let child = unsafe { libc::fork() };
        match child {
            -1 => panic!("fork failed"),
            0 => {
                // Child: install signal handler that writes to pipe, then pause
                unsafe {
                    libc::close(read_fd);
                    // Store write_fd globally for signal handler
                    SIGNAL_PIPE_FD = write_fd;

                    let mut sa: libc::sigaction = std::mem::zeroed();
                    sa.sa_sigaction = child_signal_handler as *const () as usize;
                    sa.sa_flags = libc::SA_SIGINFO;
                    libc::sigaction(sig as i32, &sa, std::ptr::null_mut());

                    // Wait for signal
                    libc::pause();
                    libc::_exit(0);
                }
            }
            pid => {
                unsafe { libc::close(write_fd) };
                let child_pid = Pid::from_raw(pid);

                // Install forwarding handlers
                let exit_status = Arc::new(AtomicI32::new(-1));
                install_signal_handlers(child_pid, Arc::clone(&exit_status));

                // Give child time to set up its handler
                std::thread::sleep(std::time::Duration::from_millis(50));

                // Send signal to ourselves (parent) — should forward to child
                signal::kill(Pid::this(), sig).expect("failed to send signal");

                // Wait for child to report via pipe
                let mut buf = [0u8; 1];
                let mut pfd = libc::pollfd {
                    fd: read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ret = unsafe { libc::poll(&mut pfd, 1, 2000) };
                assert!(
                    ret > 0,
                    "child did not report signal receipt within timeout"
                );

                let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, 1) };
                assert_eq!(n, 1, "expected child to write 1 byte");
                assert_eq!(buf[0], sig as u8, "child received wrong signal");

                unsafe { libc::close(read_fd) };
                // Kill child to clean up
                let _ = signal::kill(child_pid, Signal::SIGKILL);
                let _ = waitpid(child_pid, None);
            }
        }
    }

    // Global fd for child signal handler (only used in forked child)
    static mut SIGNAL_PIPE_FD: i32 = -1;

    extern "C" fn child_signal_handler(
        sig: i32,
        _info: *mut libc::siginfo_t,
        _ctx: *mut libc::c_void,
    ) {
        unsafe {
            let byte = sig as u8;
            libc::write(SIGNAL_PIPE_FD, &byte as *const u8 as *const libc::c_void, 1);
        }
    }

    /// Child exits with code 42 — wait_for_child_exit returns 42.
    #[test]
    fn propagates_exit_code() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Barrier pipe: child blocks on read until parent signals handlers are installed.
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert!(ret == 0, "pipe failed");
        let (pipe_r, pipe_w) = (fds[0], fds[1]);

        let child = unsafe { libc::fork() };
        match child {
            -1 => panic!("fork failed"),
            0 => unsafe {
                libc::close(pipe_w);
                let mut buf = [0u8; 1];
                libc::read(pipe_r, buf.as_mut_ptr() as *mut libc::c_void, 1);
                libc::close(pipe_r);
                libc::_exit(42);
            },
            pid => {
                unsafe { libc::close(pipe_r) };
                let child_pid = Pid::from_raw(pid);
                let exit_status = Arc::new(AtomicI32::new(-1));
                install_signal_handlers(child_pid, Arc::clone(&exit_status));

                // Signal child that handlers are installed — child will now _exit(42).
                unsafe {
                    libc::write(pipe_w, [1u8].as_ptr() as *const libc::c_void, 1);
                    libc::close(pipe_w);
                }

                let code = wait_for_child_exit(child_pid, &exit_status);
                assert_eq!(code, 42, "exit code should be 42");
            }
        }
    }

    /// Child killed by SIGKILL — wait_for_child_exit returns 128 + 9 = 137.
    #[test]
    fn propagates_signal_death() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let child = unsafe { libc::fork() };
        match child {
            -1 => panic!("fork failed"),
            0 => unsafe {
                libc::pause();
                libc::_exit(0);
            },
            pid => {
                let child_pid = Pid::from_raw(pid);
                let exit_status = Arc::new(AtomicI32::new(-1));
                install_signal_handlers(child_pid, Arc::clone(&exit_status));

                // Kill the child
                std::thread::sleep(std::time::Duration::from_millis(50));
                signal::kill(child_pid, Signal::SIGKILL).expect("kill failed");

                let code = wait_for_child_exit(child_pid, &exit_status);
                assert_eq!(code, 128 + 9, "exit code should be 137 (128 + SIGKILL)");
            }
        }
    }
}
