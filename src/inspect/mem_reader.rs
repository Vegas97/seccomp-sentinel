//! `/proc/pid/mem` reader for extracting syscall arguments from process memory.

use super::memory_reader::MemoryReader;
use nix::unistd::Pid;
use std::fs::File;
use std::os::unix::fs::FileExt;

/// Reads process memory via `/proc/<pid>/mem`.
///
/// Opens the mem file on construction and closes it on drop.
pub struct MemReader {
    file: File,
    pid: Pid,
}

impl MemReader {
    /// Open `/proc/<pid>/mem` for reading.
    ///
    /// # Errors
    ///
    /// Returns an error if the process does not exist (`ESRCH`/`ENOENT`),
    /// or if permission is denied (`EACCES`).
    pub fn new(pid: Pid) -> std::io::Result<Self> {
        // MUST NOT be Landlocked — see ARCHITECTURE-CONTRACT §6.3. This runs on
        // the PARENT/supervisor path, which self-opens `/proc/<pid>/mem` to read
        // syscall args. Landlocking the parent would break this read and cripple
        // enforcement of the remaining monitored syscalls.
        let path = format!("/proc/{}/mem", pid);
        let file = File::open(&path)?;
        Ok(Self { file, pid })
    }

    /// Return the PID this reader is attached to.
    pub fn pid(&self) -> Pid {
        self.pid
    }
}

impl MemoryReader for MemReader {
    fn read_bytes(&self, pid: Pid, addr: u64, len: usize) -> std::io::Result<Vec<u8>> {
        if pid != self.pid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("pid mismatch: expected {}, got {}", self.pid, pid),
            ));
        }
        let mut buf = vec![0u8; len];
        let n = self.file.read_at(&mut buf, addr)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn read_string(&self, pid: Pid, addr: u64, max_len: usize) -> std::io::Result<String> {
        super::strings::extract_string(self, pid, addr, max_len)
    }
}
