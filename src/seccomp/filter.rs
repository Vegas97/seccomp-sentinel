//! BPF filter creation for seccomp notify.
//!
//! Builds and installs a seccomp-BPF filter that returns `SECCOMP_RET_USER_NOTIF`
//! for specified syscall numbers and `SECCOMP_RET_ALLOW` for everything else.
//!
//! Policy enforcement (allow/deny/kill) happens in userspace via the supervisor
//! event loop, not in the kernel BPF filter.

#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;

// seccomp return action constants
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// BPF instruction components
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// seccomp_data field offsets
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

// Expected architecture constant
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

// Fallback for other architectures (e.g., macOS compilation)
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH_EXPECTED: u32 = 0;

// seccomp syscall constants (Linux-only)
#[cfg(target_os = "linux")]
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
#[cfg(target_os = "linux")]
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 8;

/// A single BPF instruction for seccomp filters.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SockFilter {
    /// Instruction opcode.
    pub code: u16,
    /// Jump-true offset.
    pub jt: u8,
    /// Jump-false offset.
    pub jf: u8,
    /// Constant / action value.
    pub k: u32,
}

/// BPF program header for `seccomp(SET_MODE_FILTER)`.
#[repr(C)]
pub struct SockFprog {
    /// Number of instructions.
    pub len: u16,
    /// Pointer to instruction array.
    pub filter: *const SockFilter,
}

/// Build a BPF filter program that returns `SECCOMP_RET_USER_NOTIF` for the
/// specified syscall numbers and `SECCOMP_RET_ALLOW` for everything else.
///
/// The BPF filter is a pure router — it decides which syscalls to forward to the
/// supervisor (USER_NOTIF) and lets all others pass through (ALLOW). Policy
/// enforcement (allow/deny/kill decisions) happens in userspace dispatch.
///
/// Includes architecture validation — kills the process on arch mismatch.
pub fn build_bpf_program(syscalls: &[i64]) -> Result<Vec<SockFilter>, String> {
    if syscalls.len() > u8::MAX as usize {
        return Err(format!(
            "too many syscalls for linear seccomp filter: {} (max {})",
            syscalls.len(),
            u8::MAX
        ));
    }

    let n = syscalls.len();
    let mut insns = Vec::with_capacity(n + 6);

    // Load architecture from seccomp_data.arch
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_ARCH_OFFSET,
    });

    // Check arch matches expected — if yes skip to nr load, if no kill process.
    // jt=1 skips the KILL instruction, jf=0 falls through to KILL.
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_EXPECTED,
    });

    // Kill on arch mismatch
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // Load syscall number from seccomp_data.nr
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: SECCOMP_DATA_NR_OFFSET,
    });

    // For each syscall: JEQ → jump to NOTIFY
    for (i, &nr) in syscalls.iter().enumerate() {
        let remaining = n - i - 1;
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (remaining + 1) as u8, // jump past remaining JEQs + default to NOTIFY
            jf: 0,                     // fall through to next JEQ
            k: nr as u32,
        });
    }

    // Non-monitored syscalls pass through — policy enforcement is in userspace
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    // NOTIFY
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_USER_NOTIF,
    });

    Ok(insns)
}

/// Install a seccomp-BPF filter targeting the given syscall numbers and return
/// the notify file descriptor.
///
/// Calls `prctl(PR_SET_NO_NEW_PRIVS)` and then
/// `seccomp(SET_MODE_FILTER, NEW_LISTENER)`.
///
/// # Errors
///
/// Returns an error if prctl or seccomp syscalls fail.
#[cfg(target_os = "linux")]
pub fn install_seccomp_filter(syscalls: &[i64]) -> std::io::Result<RawFd> {
    let filter = build_bpf_program(syscalls)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // Required before installing seccomp filters
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Install filter with NEW_LISTENER flag to get notify fd
    let notify_fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const SockFprog,
        )
    };

    if notify_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(notify_fd as RawFd)
}
