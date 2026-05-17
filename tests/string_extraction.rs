//! Tests for string argument extraction (Tier 2 — Linux-only).

#[cfg(target_os = "linux")]
mod tests {
    use nix::sys::wait::waitpid;
    use nix::unistd::Pid;
    use sentinel::inspect::strings::{extract_string, MAX_STRING_LEN};
    use sentinel::inspect::MemReader;
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;

    /// Fork a child that exposes a pointer to `data` and blocks until parent signals.
    /// Returns (child_pid, address_of_data, pipe_write_to_release_child).
    ///
    /// Uses write-byte signaling (not pipe close) to avoid deadlocks when tests
    /// run in parallel — forked children inherit pipe fds from other tests.
    fn fork_with_data(data: &[u8]) -> (Pid, u64, std::fs::File) {
        let mut control = [0i32; 2];
        assert!(unsafe { libc::pipe(control.as_mut_ptr()) } == 0);

        let mut addr_pipe = [0i32; 2];
        assert!(unsafe { libc::pipe(addr_pipe.as_mut_ptr()) } == 0);

        let data_owned = data.to_vec();

        match unsafe { libc::fork() } {
            -1 => panic!("fork failed"),
            0 => {
                // Child
                unsafe { libc::close(control[1]) };
                unsafe { libc::close(addr_pipe[0]) };

                let addr = data_owned.as_ptr() as u64;
                let addr_bytes = addr.to_ne_bytes();
                let mut addr_w = unsafe { std::fs::File::from_raw_fd(addr_pipe[1]) };
                let _ = addr_w.write_all(&addr_bytes);
                drop(addr_w);

                // Wait for parent to write a byte (not EOF — avoids multi-fork deadlock)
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

    /// Signal the child to exit by writing a byte and then wait for it.
    fn release_child(mut pipe: std::fs::File, pid: Pid) {
        let _ = pipe.write_all(&[1u8]);
        drop(pipe);
        waitpid(pid, None).unwrap();
    }

    #[test]
    fn extract_path_string() {
        let path = b"/tmp/test-sentinel-string\0";
        let (pid, addr, pipe) = fork_with_data(path);

        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_string(&reader, pid, addr, MAX_STRING_LEN).expect("extract_string");
        assert_eq!(result, "/tmp/test-sentinel-string");

        release_child(pipe, pid);
    }

    #[test]
    fn string_longer_than_max_is_truncated() {
        let long_data = vec![b'A'; 8192];
        let (pid, addr, pipe) = fork_with_data(&long_data);

        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_string(&reader, pid, addr, MAX_STRING_LEN).expect("extract_string");
        assert_eq!(result.len(), MAX_STRING_LEN);
        assert!(result.chars().all(|c| c == 'A'));

        release_child(pipe, pid);
    }

    #[test]
    fn unmapped_page_returns_error() {
        let data = b"hello\0";
        let (pid, _addr, pipe) = fork_with_data(data);

        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_string(&reader, pid, 0xDEAD_BEEF, MAX_STRING_LEN);
        assert!(result.is_err(), "expected error for unmapped address");

        release_child(pipe, pid);
    }

    #[test]
    fn empty_string_at_null_byte() {
        let data = b"\0rest_of_data";
        let (pid, addr, pipe) = fork_with_data(data);

        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_string(&reader, pid, addr, MAX_STRING_LEN).expect("extract_string");
        assert_eq!(result, "");

        release_child(pipe, pid);
    }
}
