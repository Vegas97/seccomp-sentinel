//! Tests for sockaddr extraction (Tier 2 — Linux-only).

#[cfg(target_os = "linux")]
mod tests {
    use nix::sys::wait::waitpid;
    use nix::unistd::Pid;
    use sentinel::inspect::sockaddr::{extract_sockaddr, SockAddr};
    use sentinel::inspect::MemReader;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::io::FromRawFd;

    /// Fork a child that exposes a pointer to `data` and blocks until parent signals.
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

    fn release_child(mut pipe: std::fs::File, pid: Pid) {
        let _ = pipe.write_all(&[1u8]);
        drop(pipe);
        waitpid(pid, None).unwrap();
    }

    #[test]
    fn extract_ipv4_sockaddr() {
        let mut sa = [0u8; 16];
        let family = (libc::AF_INET as u16).to_ne_bytes();
        sa[0] = family[0];
        sa[1] = family[1];
        sa[2] = 0x01;
        sa[3] = 0xBB; // port 443
        sa[4] = 93;
        sa[5] = 184;
        sa[6] = 216;
        sa[7] = 34;

        let (pid, addr, pipe) = fork_with_data(&sa);
        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_sockaddr(&reader, pid, addr, 16).expect("extract_sockaddr");
        assert_eq!(result, SockAddr::V4(Ipv4Addr::new(93, 184, 216, 34), 443));

        release_child(pipe, pid);
    }

    #[test]
    fn extract_ipv6_sockaddr() {
        let mut sa = [0u8; 28];
        let family = (libc::AF_INET6 as u16).to_ne_bytes();
        sa[0] = family[0];
        sa[1] = family[1];
        sa[2] = 0x1F;
        sa[3] = 0x90; // port 8080
        sa[23] = 1; // ::1

        let (pid, addr, pipe) = fork_with_data(&sa);
        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_sockaddr(&reader, pid, addr, 28).expect("extract_sockaddr");
        assert_eq!(
            result,
            SockAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 8080)
        );

        release_child(pipe, pid);
    }

    #[test]
    fn extract_unix_sockaddr() {
        let path = b"/tmp/test.sock\0";
        let mut sa = vec![0u8; 2 + path.len()];
        let family = (libc::AF_UNIX as u16).to_ne_bytes();
        sa[0] = family[0];
        sa[1] = family[1];
        sa[2..2 + path.len()].copy_from_slice(path);

        let addrlen = sa.len() as u32;
        let (pid, addr, pipe) = fork_with_data(&sa);
        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_sockaddr(&reader, pid, addr, addrlen).expect("extract_sockaddr");
        assert_eq!(result, SockAddr::Unix("/tmp/test.sock".to_string()));

        release_child(pipe, pid);
    }

    #[test]
    fn unknown_address_family() {
        let mut sa = [0u8; 16];
        let family = 255u16.to_ne_bytes();
        sa[0] = family[0];
        sa[1] = family[1];

        let (pid, addr, pipe) = fork_with_data(&sa);
        let reader = MemReader::new(pid).expect("open /proc/pid/mem");
        let result = extract_sockaddr(&reader, pid, addr, 16).expect("extract_sockaddr");
        assert_eq!(result, SockAddr::Unknown(255));

        release_child(pipe, pid);
    }
}
