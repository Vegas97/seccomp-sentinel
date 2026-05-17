//! Generic handler for the POLICY-CONDITIONAL tier.
//!
//! A fixed set of monitored syscalls — `memfd_create`, `io_uring_setup`,
//! `io_uring_enter`, `io_uring_register`, `personality`, `mknod`, `mknodat`,
//! `chroot`, `perf_event_open`, `keyctl` — are intercepted because the policy
//! names them, but (unlike the always-fatal core in [`super::dangerous`]) they
//! have legitimate in-service uses (e.g. Bun's JSC JIT uses `memfd_create` and
//! `io_uring_*`; busybox-nc creates its request FIFO with `mknod`). Their
//! verdict therefore comes from the matched policy rule's `action`, *exactly*
//! like `ptrace` (non-PID-1), `mount`, or `socket`:
//!
//! - `action: allow`  → continue the syscall (USER_NOTIF continue)
//! - `action: deny`   → `EPERM`, child resumes
//! - `action: kill`   → `Action::Kill` (funnels into the same kill arm as the
//!   core tier and ptrace-when-kill, so Part B kill-before-resume holds)
//! - `action: log`    → allow + log
//! - no matching rule → policy `default_action`
//!
//! No process memory is read and no syscall arguments are inspected: matching
//! is by syscall name only (the policy generator names each with a bare action, no
//! `matches:` criteria), so `match_event` resolves the verdict from the rule's
//! action — and `DryRun` downgrades deny/kill to log like any other monitored
//! syscall.

use super::HandlerResult;
use crate::policy::matcher::{match_event, SyscallEvent};
use crate::policy::mode::ExecutionMode;
use crate::policy::schema::Policy;

/// Resolve a policy-conditional syscall name to a `'static` label for the
/// `SyscallEvent` (so policy-decision logs name the exact syscall and
/// `match_event` compares against the rule's `syscall` field).
fn static_name(name: &str) -> &'static str {
    match name {
        "memfd_create" => "memfd_create",
        "io_uring_setup" => "io_uring_setup",
        "io_uring_enter" => "io_uring_enter",
        "io_uring_register" => "io_uring_register",
        "personality" => "personality",
        "mknod" => "mknod",
        "mknodat" => "mknodat",
        "chroot" => "chroot",
        "perf_event_open" => "perf_event_open",
        "keyctl" => "keyctl",
        // Unreachable in practice: dispatch only routes the names above here.
        _ => "monitored_syscall",
    }
}

/// Handle an intercepted policy-conditional syscall.
///
/// Builds a name-only [`SyscallEvent`] and evaluates it against the policy via
/// [`match_event`], returning the resulting [`crate::policy::matcher::PolicyMatch`]
/// (verdict + mode-applied action). Identical resolution path to `socket` /
/// `ptrace` (non-PID-1) — no unconditional kill.
pub fn handle_monitored(syscall_name: &str, policy: &Policy, mode: ExecutionMode) -> HandlerResult {
    let event = SyscallEvent::new(static_name(syscall_name));
    let pm = match_event(policy, &event, mode);
    Ok((pm, event))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parser::load_policy;
    use crate::policy::schema::Action;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/policies")
            .join(name)
    }

    const CONDITIONAL: [&str; 10] = [
        "memfd_create",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "personality",
        "mknod",
        "mknodat",
        "chroot",
        "perf_event_open",
        "keyctl",
    ];

    #[test]
    fn allow_all_yields_allow_for_every_conditional() {
        let policy = load_policy(&fixture("allow-all.yaml")).unwrap();
        for n in CONDITIONAL {
            let (pm, ev) = handle_monitored(n, &policy, ExecutionMode::Enforce).unwrap();
            assert_eq!(pm.action, Action::Allow, "{n} under allow-all");
            assert_eq!(pm.verdict, Action::Allow, "{n} verdict under allow-all");
            assert_eq!(ev.syscall, n, "{n} label must round-trip");
        }
    }

    #[test]
    fn deny_all_yields_deny_for_every_conditional() {
        let policy = load_policy(&fixture("deny-all.yaml")).unwrap();
        for n in CONDITIONAL {
            let (pm, _) = handle_monitored(n, &policy, ExecutionMode::Enforce).unwrap();
            assert_eq!(pm.action, Action::Deny, "{n} under deny-all");
        }
    }

    #[test]
    fn kill_rule_yields_kill_and_dry_run_downgrades() {
        let policy = load_policy(&fixture("dangerous-kill-tier.yaml")).unwrap();
        for n in CONDITIONAL {
            let (pm, _) = handle_monitored(n, &policy, ExecutionMode::Enforce).unwrap();
            assert_eq!(pm.verdict, Action::Kill, "{n} verdict (rule action: kill)");
            assert_eq!(pm.action, Action::Kill, "{n} enforced kill");

            let (pm, _) = handle_monitored(n, &policy, ExecutionMode::DryRun).unwrap();
            assert_eq!(pm.verdict, Action::Kill, "{n} verdict preserved in dry-run");
            assert_eq!(
                pm.action,
                Action::Log,
                "{n}: dry-run downgrades the conditional kill to log"
            );
        }
    }
}
