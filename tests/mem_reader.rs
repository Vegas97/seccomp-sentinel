//! Tests for /proc/pid/mem reader (Tier 2 — Linux-only).

#[cfg(target_os = "linux")]
mod tests {
    use nix::sys::wait::waitpid;
    use nix::unistd::Pid;
    use sentinel::inspect::{MemReader, MemoryReader};
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;

    /// Fork a child that stays alive until parent writes a byte to the pipe.
    /// Returns (child_pid, write_end_of_pipe).
    ///
    /// Uses write-byte signaling (not pipe close) to avoid deadlocks when
    /// tests run in parallel — forked children inherit pipe fds from other tests.
    fn fork_paused_child() -> (Pid, std::fs::File) {
        let mut fds = [0i32; 2];
        assert!(unsafe { libc::pipe(fds.as_mut_ptr()) } == 0);

        match unsafe { libc::fork() } {
            -1 => panic!("fork failed: {}", std::io::Error::last_os_error()),
            0 => {
                // Child: close write end, wait for a byte on read end
                unsafe { libc::close(fds[1]) };
                let mut buf = [0u8; 1];
                let _ = unsafe { std::fs::File::from_raw_fd(fds[0]) }.read_exact(&mut buf);
                unsafe { libc::_exit(0) };
            }
            child_pid => {
                unsafe { libc::close(fds[0]) };
                let pipe_write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
                (Pid::from_raw(child_pid), pipe_write)
            }
        }
    }

    /// Fork a child that exposes a pointer to data and blocks until parent signals.
    fn fork_with_data(data: &[u8]) -> (Pid, u64, std::fs::File) {
        let mut control = [0i32; 2];
        assert!(unsafe { libc::pipe(control.as_mut_ptr()) } == 0);

        let mut addr_pipe = [0i32; 2];
        assert!(unsafe { libc::pipe(addr_pipe.as_mut_ptr()) } == 0);

        let data_owned = data.to_vec();

        match unsafe { libc::fork() } {
            -1 => panic!("fork failed"),
            0 => {
                unsafe { libc::close(control[1]) };
                unsafe { libc::close(addr_pipe[0]) };

                let addr = data_owned.as_ptr() as u64;
                let addr_bytes = addr.to_ne_bytes();
                let mut addr_w = unsafe { std::fs::File::from_raw_fd(addr_pipe[1]) };
                let _ = addr_w.write_all(&addr_bytes);
                drop(addr_w);

                let mut buf = [0u8; 1];
                let _ = unsafe { std::fs::File::from_raw_fd(control[0]) }.read_exact(&mut buf);
                unsafe { libc::_exit(0) };
            }
            child_pid => {
                unsafe { libc::close(control[0]) };
                unsafe { libc::close(addr_pipe[1]) };

                let pid = Pid::from_raw(child_pid);
                let mut addr_r = unsafe { std::fs::File::from_raw_fd(addr_pipe[0]) };
                let mut addr_bytes = [0u8; 8];
                addr_r.read_exact(&mut addr_bytes).unwrap();
                let addr = u64::from_ne_bytes(addr_bytes);

                let pipe_write = unsafe { std::fs::File::from_raw_fd(control[1]) };
                (pid, addr, pipe_write)
            }
        }
    }

    fn release_child(mut pipe: std::fs::File, pid: Pid) {
        let _ = pipe.write_all(&[1u8]);
        drop(pipe);
        waitpid(pid, None).unwrap();
    }

    #[test]
    fn read_known_string_from_child() {
        let test_data = b"SENTINEL_TEST\0";
        let (pid, addr, pipe) = fork_with_data(test_data);

        let reader = MemReader::new(pid).expect("failed to open /proc/pid/mem");
        let bytes = reader.read_bytes(pid, addr, 13).expect("read_bytes failed");
        assert_eq!(&bytes, b"SENTINEL_TEST");

        release_child(pipe, pid);
    }

    #[test]
    fn read_after_child_exits_returns_error() {
        let (pid, mut pipe_write) = fork_paused_child();

        // Open the reader while the child is still alive
        let _reader = MemReader::new(pid).expect("failed to open /proc/pid/mem");

        // Signal child to exit, then wait for it to be fully reaped
        let _ = pipe_write.write_all(&[1u8]);
        drop(pipe_write);
        waitpid(pid, None).unwrap();

        // After reaping, the pid is gone from /proc.
        // Re-opening /proc/pid/mem should fail.
        let result = MemReader::new(pid);
        assert!(
            result.is_err(),
            "expected error opening /proc/pid/mem for dead process"
        );
    }

    #[test]
    fn read_from_invalid_address_returns_error() {
        let (pid, pipe_write) = fork_paused_child();

        let reader = MemReader::new(pid).expect("failed to open /proc/pid/mem");

        let result = reader.read_bytes(pid, 0x0, 64);
        assert!(result.is_err(), "expected error reading from null address");

        release_child(pipe_write, pid);
    }

    #[test]
    fn read_large_block_from_valid_region() {
        let big_buf = [0xABu8; 4096];
        let (pid, addr, pipe) = fork_with_data(&big_buf);

        let reader = MemReader::new(pid).expect("failed to open /proc/pid/mem");
        let bytes = reader
            .read_bytes(pid, addr, 4096)
            .expect("read_bytes 4096 failed");
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.iter().all(|&b| b == 0xAB));

        release_child(pipe, pid);
    }
}
