//! Trait for reading bytes from a supervised process's memory.
//!
//! Platform-independent — implemented by [`super::MemReader`] on Linux
//! and by `MockMemReader` / `FailingMemReader` in Tier 1 tests on any platform.

use nix::unistd::Pid;

/// Trait for reading bytes from a supervised process's memory.
///
/// Implemented by [`super::MemReader`] for real `/proc/pid/mem` access and by
/// `MockMemReader` (in tests) for Tier 1 unit tests that run on macOS.
pub trait MemoryReader {
    /// Read `len` bytes from the process at `addr`.
    fn read_bytes(&self, pid: Pid, addr: u64, len: usize) -> std::io::Result<Vec<u8>>;

    /// Read a null-terminated string from the process at `addr`, up to `max_len` bytes.
    fn read_string(&self, pid: Pid, addr: u64, max_len: usize) -> std::io::Result<String>;
}

/// Mock memory reader for Tier 1 unit tests.
///
/// Pre-loaded with address→bytes mappings. Reads return the stored bytes
/// at the requested offset; unmapped addresses return an I/O error.
pub struct MockMemReader {
    regions: std::collections::HashMap<u64, Vec<u8>>,
}

impl MockMemReader {
    /// Create a new mock reader with no mapped regions.
    pub fn new() -> Self {
        Self {
            regions: std::collections::HashMap::new(),
        }
    }

    /// Map `data` at `addr` so subsequent reads can find it.
    pub fn add_region(&mut self, addr: u64, data: Vec<u8>) {
        self.regions.insert(addr, data);
    }
}

impl Default for MockMemReader {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryReader for MockMemReader {
    fn read_bytes(&self, _pid: Pid, addr: u64, len: usize) -> std::io::Result<Vec<u8>> {
        // Try exact match first
        if let Some(data) = self.regions.get(&addr) {
            // Return up to `len` bytes — short reads are valid (matches production
            // behavior where /proc/pid/mem may return fewer bytes at page boundaries).
            let end = len.min(data.len());
            return Ok(data[..end].to_vec());
        }
        // Try to find a region that contains this address
        for (&base, data) in &self.regions {
            if addr >= base && addr < base + data.len() as u64 {
                let offset = (addr - base) as usize;
                let end = (offset + len).min(data.len());
                return Ok(data[offset..end].to_vec());
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no mock region at address {addr:#x}"),
        ))
    }

    fn read_string(&self, pid: Pid, addr: u64, max_len: usize) -> std::io::Result<String> {
        let bytes = self.read_bytes(pid, addr, max_len)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}

/// Memory reader that simulates real `/proc/pid/mem` error conditions.
///
/// Configurable to return specific I/O errors, partial reads, or to fail
/// after a configurable number of successful reads. Used in Tier 1 error
/// path tests to verify fail-closed handler behavior.
pub struct FailingMemReader {
    error_kind: std::io::ErrorKind,
    error_msg: String,
    /// If set, return this many bytes (partial read) instead of an error.
    partial_bytes: Option<usize>,
    /// If set, return a prefix of this data for partial reads (realistic mode).
    partial_data: Option<Vec<u8>>,
    /// If set, succeed for the first N reads, then fail.
    succeed_count: std::cell::Cell<usize>,
    /// Backing data returned during succeed phase.
    backing: std::collections::HashMap<u64, Vec<u8>>,
}

impl FailingMemReader {
    /// Create a reader that always returns the specified error.
    pub fn new(error_kind: std::io::ErrorKind, error_msg: &str) -> Self {
        Self {
            error_kind,
            error_msg: error_msg.to_string(),
            partial_bytes: None,
            partial_data: None,
            succeed_count: std::cell::Cell::new(0),
            backing: std::collections::HashMap::new(),
        }
    }

    /// Create a reader that returns EIO (input/output error).
    pub fn eio() -> Self {
        Self::new(std::io::ErrorKind::Other, "Input/output error (EIO)")
    }

    /// Create a reader that returns ESRCH (no such process).
    pub fn esrch() -> Self {
        Self::new(std::io::ErrorKind::NotFound, "No such process (ESRCH)")
    }

    /// Create a reader that returns EACCES (permission denied).
    pub fn permission_denied() -> Self {
        Self::new(
            std::io::ErrorKind::PermissionDenied,
            "Permission denied (EACCES)",
        )
    }

    /// Create a reader that returns partial data (fewer bytes than requested).
    ///
    /// Returns exactly `n` bytes of zeroes regardless of requested length.
    pub fn partial(n: usize) -> Self {
        Self {
            error_kind: std::io::ErrorKind::Other,
            error_msg: String::new(),
            partial_bytes: Some(n),
            partial_data: None,
            succeed_count: std::cell::Cell::new(0),
            backing: std::collections::HashMap::new(),
        }
    }

    /// Create a reader that returns a prefix of the provided data.
    ///
    /// Simulates a realistic partial read where real bytes are returned
    /// up to a page boundary, rather than zeroes. Returns the first
    /// `data.len()` bytes of the provided data regardless of the
    /// requested length.
    pub fn partial_with_data(data: Vec<u8>) -> Self {
        let n = data.len();
        Self {
            error_kind: std::io::ErrorKind::Other,
            error_msg: String::new(),
            partial_bytes: Some(n),
            partial_data: Some(data),
            succeed_count: std::cell::Cell::new(0),
            backing: std::collections::HashMap::new(),
        }
    }

    /// Succeed for the first `n` reads using backing data, then fail.
    pub fn fail_after(self, n: usize) -> Self {
        self.succeed_count.set(n);
        self
    }

    /// Add backing data for the succeed phase.
    pub fn add_region(&mut self, addr: u64, data: Vec<u8>) {
        self.backing.insert(addr, data);
    }
}

impl MemoryReader for FailingMemReader {
    fn read_bytes(&self, _pid: Pid, addr: u64, len: usize) -> std::io::Result<Vec<u8>> {
        // If we still have succeed credits, decrement and return backing data
        let remaining = self.succeed_count.get();
        if remaining > 0 {
            self.succeed_count.set(remaining - 1);
            if let Some(data) = self.backing.get(&addr) {
                let end = len.min(data.len());
                return Ok(data[..end].to_vec());
            }
        }

        // Partial read mode: return truncated data
        if let Some(n) = self.partial_bytes {
            if let Some(ref data) = self.partial_data {
                // Realistic mode: return prefix of actual data
                let end = n.min(len).min(data.len());
                return Ok(data[..end].to_vec());
            }
            // Zero-fill mode (worst case): return zeroes
            return Ok(vec![0u8; n.min(len)]);
        }

        // Return configured error
        Err(std::io::Error::new(self.error_kind, self.error_msg.clone()))
    }

    fn read_string(&self, pid: Pid, addr: u64, max_len: usize) -> std::io::Result<String> {
        let bytes = self.read_bytes(pid, addr, max_len)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}
