//! Socket information lookup via procfs.
//!
//! Reads `/proc/{pid}/fd/{fd}` and `/proc/{pid}/net/tcp{,6}` to determine
//! what port a socket file descriptor is bound to. Used by the `listen()`
//! handler to enforce port-based policy on listening sockets.

/// Look up the local port that a socket fd is bound to.
///
/// Returns `Ok(Some(port))` if the socket is bound, `Ok(None)` if the fd
/// is not a socket or has no binding, or `Err` on I/O failures.
///
/// # Approach
///
/// 1. Read `/proc/{pid}/fd/{fd}` symlink → `socket:[inode]`
/// 2. Parse the inode number
/// 3. Scan `/proc/{pid}/net/tcp` and `/proc/{pid}/net/tcp6` for that inode
/// 4. Extract the local port from the matching entry
pub fn lookup_bound_port(pid: u32, fd: u64) -> std::io::Result<Option<u16>> {
    // MUST NOT be Landlocked — see ARCHITECTURE-CONTRACT §6.3. This runs on the
    // PARENT/supervisor path, which reads `/proc/{pid}/fd` and `/proc/{pid}/net`
    // to resolve a listening socket's bound port. Landlocking the parent would
    // break these reads.
    let link_path = format!("/proc/{pid}/fd/{fd}");
    let target = match std::fs::read_link(&link_path) {
        Ok(t) => t.to_string_lossy().into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };

    // Parse "socket:[12345]" → inode 12345
    let inode = match parse_socket_inode(&target) {
        Some(ino) => ino,
        None => return Ok(None), // Not a socket fd
    };

    // Search /proc/{pid}/net/tcp, tcp6, udp, udp6 for the inode
    for proto in &["tcp", "tcp6", "udp", "udp6"] {
        let net_path = format!("/proc/{pid}/net/{proto}");
        if let Ok(Some(p)) = find_port_by_inode(&net_path, inode) {
            return Ok(Some(p));
        }
    }

    Ok(None)
}

/// Parse a socket symlink target like "socket:[12345]" into an inode number.
fn parse_socket_inode(target: &str) -> Option<u64> {
    let stripped = target.strip_prefix("socket:[")?;
    let inode_str = stripped.strip_suffix(']')?;
    inode_str.parse::<u64>().ok()
}

/// Scan a /proc/net/tcp-style file for a line matching the given inode.
///
/// Format: each line after the header has fields separated by whitespace.
/// Field 1 = local_address (hex_ip:hex_port), field 9 = inode.
///
/// Returns `Ok(Some(port))` if found, `Ok(None)` if not found in this file.
fn find_port_by_inode(path: &str, target_inode: u64) -> std::io::Result<Option<u16>> {
    let content = std::fs::read_to_string(path)?;
    for line in content.lines().skip(1) {
        // Skip header line
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        // Field 9 (0-indexed) is the inode
        let inode: u64 = match fields[9].parse() {
            Ok(i) => i,
            Err(_) => continue,
        };
        if inode != target_inode {
            continue;
        }
        // Field 1 is local_address as HEXIP:HEXPORT
        if let Some(port) = parse_hex_port(fields[1]) {
            return Ok(Some(port));
        }
    }
    Ok(None)
}

/// Parse the port from a hex address field like "0100007F:0BB8" → 3000.
fn parse_hex_port(addr_field: &str) -> Option<u16> {
    let parts: Vec<&str> = addr_field.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    u16::from_str_radix(parts[1], 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_socket_inode_valid() {
        assert_eq!(parse_socket_inode("socket:[12345]"), Some(12345));
    }

    #[test]
    fn parse_socket_inode_not_socket() {
        assert_eq!(parse_socket_inode("/dev/null"), None);
    }

    #[test]
    fn parse_socket_inode_pipe() {
        assert_eq!(parse_socket_inode("pipe:[9999]"), None);
    }

    #[test]
    fn parse_hex_port_valid() {
        assert_eq!(parse_hex_port("0100007F:0BB8"), Some(3000));
    }

    #[test]
    fn parse_hex_port_zero() {
        assert_eq!(parse_hex_port("00000000:0000"), Some(0));
    }

    #[test]
    fn parse_hex_port_invalid() {
        assert_eq!(parse_hex_port("garbage"), None);
    }
}
