//! Tests for architecture-aware seccomp ioctl constants.
//!
//! Tier 2 (Linux-only): constants are cfg-gated to target_os = "linux".

#[cfg(target_os = "linux")]
mod tests {
    use sentinel::supervisor::event_loop::{SECCOMP_IOCTL_NOTIF_RECV, SECCOMP_IOCTL_NOTIF_SEND};

    #[test]
    fn ioctl_recv_matches_kernel_header_x86_64() {
        #[cfg(target_arch = "x86_64")]
        assert_eq!(SECCOMP_IOCTL_NOTIF_RECV, 0xc050_2100);
    }

    #[test]
    fn ioctl_send_matches_kernel_header_x86_64() {
        #[cfg(target_arch = "x86_64")]
        assert_eq!(SECCOMP_IOCTL_NOTIF_SEND, 0xc018_2101);
    }

    /// Verify RECV encodes sizeof(seccomp_notif) = 80 bytes in bits 16-29.
    #[test]
    fn ioctl_recv_size_encodes_seccomp_notif() {
        let size = (SECCOMP_IOCTL_NOTIF_RECV >> 16) & 0x3FFF;
        assert_eq!(size, 80, "RECV should encode sizeof(seccomp_notif) = 80");
    }

    /// Verify SEND encodes sizeof(seccomp_notif_resp) = 24 bytes in bits 16-29.
    #[test]
    fn ioctl_send_size_encodes_seccomp_notif_resp() {
        let size = (SECCOMP_IOCTL_NOTIF_SEND >> 16) & 0x3FFF;
        assert_eq!(
            size, 24,
            "SEND should encode sizeof(seccomp_notif_resp) = 24"
        );
    }

    /// Verify both constants encode type '!' (0x21) in bits 8-15.
    #[test]
    fn ioctl_constants_encode_seccomp_type_byte() {
        let recv_type = (SECCOMP_IOCTL_NOTIF_RECV >> 8) & 0xFF;
        let send_type = (SECCOMP_IOCTL_NOTIF_SEND >> 8) & 0xFF;
        assert_eq!(recv_type, 0x21, "RECV type byte should be '!' = 0x21");
        assert_eq!(send_type, 0x21, "SEND type byte should be '!' = 0x21");
    }
}
