//! Null-terminated string extraction from process memory.
//!
//! Reads strings from a supervised process's address space using the
//! [`MemoryReader`] trait, scanning for null terminators in chunks.

use super::MemoryReader;
use nix::unistd::Pid;

/// Default maximum string length (bytes) to prevent unbounded reads.
pub const MAX_STRING_LEN: usize = 4096;

/// Read chunk size for scanning null terminators.
const CHUNK_SIZE: usize = 256;

/// Extract a null-terminated string from process memory at `addr`.
///
/// Reads in 256-byte chunks, scanning each chunk for a null terminator.
/// Stops at the first null byte or after `max_len` bytes, whichever comes
/// first. Invalid UTF-8 sequences are replaced with the Unicode replacement
/// character (lossy conversion).
///
/// # Errors
///
/// Returns an I/O error if the memory region is unmapped or the process
/// has exited.
pub fn extract_string(
    reader: &dyn MemoryReader,
    pid: Pid,
    addr: u64,
    max_len: usize,
) -> std::io::Result<String> {
    let mut result = Vec::with_capacity(CHUNK_SIZE);
    let mut offset = 0u64;

    while result.len() < max_len {
        let remaining = max_len - result.len();
        let to_read = CHUNK_SIZE.min(remaining);

        let chunk = reader.read_bytes(pid, addr + offset, to_read)?;

        if let Some(null_pos) = chunk.iter().position(|&b| b == 0) {
            result.extend_from_slice(&chunk[..null_pos]);
            break;
        }

        result.extend_from_slice(&chunk);
        offset += to_read as u64;
    }

    result.truncate(max_len);
    Ok(String::from_utf8_lossy(&result).into_owned())
}
