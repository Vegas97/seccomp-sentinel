//! Generic handler for the ALWAYS-FATAL CORE — the 7 dangerous syscalls with
//! zero legitimate in-service use: `kexec_load`, `kexec_file_load`, `bpf`,
//! `userfaultfd`, `process_vm_readv`, `process_vm_writev`, `pivot_root`.
//!
//! (The other 10 originally-dangerous syscalls — memfd_create, io_uring_*,
//! personality, mknod, mknodat, chroot, perf_event_open, keyctl — are
//! policy-conditional and handled by [`super::monitored`] instead, because
//! real in-sandbox workloads legitimately use them.)
//!
//! Unlike the path/argument-aware handlers (openat, connect, execve), this one
//! performs **no** inspection and reads **no** process memory: any monitored
//! call is a sentinel decision to KILL. The decision is independent of the
//! policy rule's `action` and of the execution mode — `DryRun` does NOT
//! downgrade it to `Log`. This mirrors the ptrace PID-1 invariant: a hard,
//! non-negotiable kill that does not flow through `match_event`/`apply_mode`.
//!
//! A policy rule for the syscall is still required so that
//! `collect_syscall_numbers` installs it in the BPF router as
//! `SECCOMP_RET_USER_NOTIF` (otherwise the kernel would `SECCOMP_RET_ALLOW`
//! it and this handler would never run); the rule's `action` value is
//! advisory only.

use super::HandlerResult;
use crate::policy::matcher::{PolicyMatch, SyscallEvent};
use crate::policy::schema::Action;

/// Resolve an always-fatal core syscall name to a `'static` label for the
/// `SyscallEvent` (so policy-decision logs name the exact syscall).
fn static_name(name: &str) -> &'static str {
    match name {
        "kexec_load" => "kexec_load",
        "kexec_file_load" => "kexec_file_load",
        "bpf" => "bpf",
        "userfaultfd" => "userfaultfd",
        "process_vm_readv" => "process_vm_readv",
        "process_vm_writev" => "process_vm_writev",
        "pivot_root" => "pivot_root",
        // Unreachable in practice: dispatch only routes the names above here.
        _ => "dangerous_syscall",
    }
}

/// Handle an intercepted dangerous-tier syscall.
///
/// Returns an unconditional `Action::Kill` sentinel decision (verdict ==
/// action == `Kill`). No memory is read; no policy/mode nuance is applied.
pub fn handle_dangerous(syscall_name: &str) -> HandlerResult {
    Ok((
        PolicyMatch::sentinel_decision(Action::Kill),
        SyscallEvent::new(static_name(syscall_name)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_unconditional_kill_with_named_event() {
        let (pm, ev) = handle_dangerous("bpf").unwrap();
        assert_eq!(pm.action, Action::Kill);
        assert_eq!(pm.verdict, Action::Kill);
        assert_eq!(ev.syscall, "bpf");
    }

    #[test]
    fn every_core_name_keeps_its_label() {
        for n in [
            "kexec_load",
            "kexec_file_load",
            "bpf",
            "userfaultfd",
            "process_vm_readv",
            "process_vm_writev",
            "pivot_root",
        ] {
            let (pm, ev) = handle_dangerous(n).unwrap();
            assert_eq!(pm.action, Action::Kill, "{n} must be Kill");
            assert_eq!(pm.verdict, Action::Kill, "{n} verdict must be Kill");
            assert_eq!(ev.syscall, n, "{n} label must round-trip");
        }
    }
}
