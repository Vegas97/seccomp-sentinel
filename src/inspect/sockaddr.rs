//! sockaddr struct extraction from process memory.
//!
//! Parses `sockaddr` structs for `connect()` and `bind()` calls, supporting
//! `AF_INET` (IPv4), `AF_INET6` (IPv6), and `AF_UNIX` address families.

use super::MemoryReader;
use nix::unistd::Pid;
use std::net::{Ipv4Addr, Ipv6Addr};

const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;
const AF_UNIX: u16 = libc::AF_UNIX as u16;

/// Parsed socket address from process memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SockAddr {
    /// IPv4 address and port.
    V4(Ipv4Addr, u16),
    /// IPv6 address and port.
    V6(Ipv6Addr, u16),
    /// Unix domain socket path.
    Unix(String),
    /// Unknown address family.
    Unknown(u16),
}

/// Extract and parse a `sockaddr` struct from process memory.
///
/// Reads `addrlen` bytes starting at `addr`, interprets the first two bytes
/// as `sa_family`, then parses the rest according to the address family:
///
/// - `AF_INET` (2): 4-byte IPv4 address + 2-byte big-endian port
/// - `AF_INET6` (10): 16-byte IPv6 address + 2-byte big-endian port
/// - `AF_UNIX` (1): null-terminated socket path
/// - Other: returns `SockAddr::Unknown(family)`
///
/// # Errors
///
/// Returns an I/O error if the memory region is unmapped or the process
/// has exited, or if `addrlen` is too small for the address family.
pub fn extract_sockaddr(
    reader: &dyn MemoryReader,
    pid: Pid,
    addr: u64,
    addrlen: u32,
) -> std::io::Result<SockAddr> {
    let len = addrlen as usize;
    if len < 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "sockaddr too small for sa_family",
        ));
    }

    let bytes = reader.read_bytes(pid, addr, len)?;

    // Guard against short reads — the reader may return fewer bytes than
    // requested (e.g. at page boundaries or if the process exited mid-read).
    if bytes.len() < 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "sockaddr read too short for sa_family",
        ));
    }

    // sa_family is the first 2 bytes (native byte order on Linux)
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);

    match family {
        AF_INET => {
            // struct sockaddr_in: family(2) + port(2) + addr(4) = min 8 bytes
            if bytes.len() < 8 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sockaddr_in too small",
                ));
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Ok(SockAddr::V4(ip, port))
        }
        AF_INET6 => {
            // struct sockaddr_in6: family(2) + port(2) + flowinfo(4) + addr(16) = min 24 bytes
            // but we need at least offset 8..24 for the address
            if bytes.len() < 24 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sockaddr_in6 too small",
                ));
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&bytes[8..24]);
            let ip = Ipv6Addr::from(ip_bytes);
            Ok(SockAddr::V6(ip, port))
        }
        AF_UNIX => {
            // struct sockaddr_un: family(2) + path (up to 108 bytes)
            let path_bytes = &bytes[2..];
            let path_end = path_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(path_bytes.len());
            let path = String::from_utf8_lossy(&path_bytes[..path_end]).into_owned();
            Ok(SockAddr::Unix(path))
        }
        _ => Ok(SockAddr::Unknown(family)),
    }
}
