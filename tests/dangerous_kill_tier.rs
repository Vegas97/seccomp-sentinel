//! Behavioral tests for the dangerous-syscall split and the Part B
//! kill-before-resume ordering invariant.
//!
//! Tier 1 (pure logic): runs on macOS + Linux. Routing in
//! `dispatch_with_responder` is driven by the `syscall_name` string argument,
//! so these tests need no `libc::SYS_*` constants and no fork.
//!
//! The 17 dangerous syscalls are split into two tiers:
//!
//!   * ALWAYS-FATAL CORE (7): kexec_load, kexec_file_load, bpf, userfaultfd,
//!     process_vm_readv, process_vm_writev, pivot_root. Routed to the generic
//!     handler that **unconditionally** returns `Action::Kill` — independent of
//!     the matched policy rule's action and of execution mode (DryRun does NOT
//!     downgrade it). A sentinel decision, not a policy match.
//!
//!   * POLICY-CONDITIONAL (10): memfd_create, io_uring_setup, io_uring_enter,
//!     io_uring_register, personality, mknod, mknodat, chroot, perf_event_open,
//!     keyctl. Their verdict comes from the matched policy rule's `action`,
//!     identical to how ptrace/mount/socket are handled (allow→continue,
//!     deny→EPERM, kill→Action::Kill, log→allow+log, no rule→default_action).
//!
//! Two properties are locked here:
//!   1. The split: the 7 core are unconditionally killed even under allow-all /
//!      deny-all / DryRun; the 10 conditional honor the policy action.
//!   2. Part B: for every `Action::Kill` outcome (the 7 core, and any of the 10
//!      whose resolved policy action is kill), `kill_process` MUST be called
//!      BEFORE `deny_syscall` (which resumes the child). The MockResponder
//!      records call order, so "kill before resume" is asserted deterministically.

use std::sync::Mutex;

use sentinel::alert::client::AlertClient;
use sentinel::alert::AlertMode;
use sentinel::cli::run::dispatch_with_responder;
use sentinel::health::counters::Counters;
use sentinel::inspect::MemoryReader;
use sentinel::logging::filter::LogLevel;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::supervisor::responder::Responder;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

/// The 7 always-fatal core syscalls — unconditional kill, policy/mode-independent.
const CORE_SYSCALLS: [&str; 7] = [
    "kexec_load",
    "kexec_file_load",
    "bpf",
    "userfaultfd",
    "process_vm_readv",
    "process_vm_writev",
    "pivot_root",
];

/// The 10 policy-conditional syscalls — verdict from the matched policy rule.
const CONDITIONAL_SYSCALLS: [&str; 10] = [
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

#[derive(Debug, Clone, PartialEq)]
enum ResponseCall {
    Continue,
    Deny,
    Kill,
}

struct MockResponder {
    calls: Mutex<Vec<ResponseCall>>,
}

impl MockResponder {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
    fn calls(&self) -> Vec<ResponseCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Responder for MockResponder {
    fn continue_syscall(&self, _notify_fd: i32, _id: u64) -> std::io::Result<()> {
        self.calls.lock().unwrap().push(ResponseCall::Continue);
        Ok(())
    }
    fn deny_syscall(&self, _notify_fd: i32, _id: u64, _errno: i32) -> std::io::Result<()> {
        self.calls.lock().unwrap().push(ResponseCall::Deny);
        Ok(())
    }
    fn validate_pre(&self, _pid: i32, _notify_fd: i32, _id: u64) -> bool {
        true
    }
    fn validate_post(&self, _notify_fd: i32, _id: u64) -> bool {
        true
    }
    fn kill_process(&self, _pid: i32) {
        self.calls.lock().unwrap().push(ResponseCall::Kill);
    }
}

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Reader factory that always fails — neither the generic core handler nor the
/// generic policy-conditional handler reads process memory, so this must never
/// actually be invoked.
fn never_called_reader() -> Box<dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>>
{
    Box::new(|_pid| panic!("generic dangerous/monitored handler must not read process memory"))
}

fn notif(pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 7,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 0, // irrelevant: routing is by syscall_name in these tests
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        },
    }
}

fn run(syscall: &str, policy_name: &str, mode: ExecutionMode, r: &MockResponder, c: &Counters) {
    let policy = load_policy(&fixture_path(policy_name)).unwrap();
    let alert = AlertClient::noop();
    dispatch_with_responder(
        &notif(1000),
        -1,
        &policy,
        mode,
        LogLevel::Error,
        AlertMode::Off,
        &alert,
        c,
        r,
        &*never_called_reader(),
        Some(syscall),
    );
}

// ── ALWAYS-FATAL CORE (7) — unconditional, policy/mode-independent ──────────

/// Every core syscall is unconditionally killed under an allow-all policy, and
/// the kill happens BEFORE the resume (Part B).
#[test]
fn core_7_kill_before_resume_under_allow_all() {
    for name in CORE_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(name, "allow-all.yaml", ExecutionMode::Enforce, &r, &c);

        let calls = r.calls();
        assert_eq!(
            calls,
            vec![ResponseCall::Kill, ResponseCall::Deny],
            "{name}: must SIGKILL while suspended, THEN best-effort deny — got {calls:?}"
        );
        let snap = c.snapshot();
        assert_eq!(snap.killed, 1, "{name}: killed counter");
        assert_eq!(snap.allowed, 0, "{name}: must not be allowed");
        assert!(
            !calls.contains(&ResponseCall::Continue),
            "{name}: must never continue (resume) the syscall"
        );
    }
}

/// Unconditional even under deny-all: the generic core handler returns Kill,
/// not the policy's default Deny.
#[test]
fn core_7_kill_even_under_deny_all() {
    for name in CORE_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(name, "deny-all.yaml", ExecutionMode::Enforce, &r, &c);
        assert_eq!(
            r.calls(),
            vec![ResponseCall::Kill, ResponseCall::Deny],
            "{name}: core must kill even when policy default is deny"
        );
        assert_eq!(c.snapshot().killed, 1, "{name}: killed counter");
    }
}

/// Unconditional even in DryRun: this is a sentinel decision (like ptrace
/// PID-1 deny), so DryRun does NOT downgrade it to Log — even when the matched
/// policy rule says `action: kill`.
#[test]
fn core_7_kill_even_in_dry_run() {
    for name in CORE_SYSCALLS {
        for policy in ["allow-all.yaml", "dangerous-kill-tier.yaml"] {
            let r = MockResponder::new();
            let c = Counters::new();
            run(name, policy, ExecutionMode::DryRun, &r, &c);
            assert_eq!(
                r.calls(),
                vec![ResponseCall::Kill, ResponseCall::Deny],
                "{name} @ {policy}: DryRun must NOT downgrade the always-fatal core"
            );
            assert_eq!(
                c.snapshot().killed,
                1,
                "{name} @ {policy}: killed in dry-run"
            );
        }
    }
}

/// Exactly one terminating decision per core dispatch (no double-response).
#[test]
fn core_7_send_one_kill_and_one_deny() {
    for name in CORE_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(name, "allow-all.yaml", ExecutionMode::Enforce, &r, &c);
        let calls = r.calls();
        assert_eq!(
            calls.iter().filter(|x| **x == ResponseCall::Kill).count(),
            1,
            "{name}: exactly one kill"
        );
        assert_eq!(
            calls.iter().filter(|x| **x == ResponseCall::Deny).count(),
            1,
            "{name}: exactly one (best-effort) deny"
        );
        assert_eq!(calls.len(), 2, "{name}: no extra responses");
    }
}

// ── POLICY-CONDITIONAL (10) — verdict from the matched policy rule ──────────

/// allow-all (default_action: allow, no rule) → the syscall PROCEEDS
/// (USER_NOTIF continue). NOT killed. This is the bug the split fixes:
/// memfd_create / io_uring_* / mknod must be allowable so Bun + busybox-nc
/// can start.
#[test]
fn conditional_10_allow_all_continues() {
    for name in CONDITIONAL_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(name, "allow-all.yaml", ExecutionMode::Enforce, &r, &c);
        assert_eq!(
            r.calls(),
            vec![ResponseCall::Continue],
            "{name}: allow-all must continue the syscall (not kill)"
        );
        let snap = c.snapshot();
        assert_eq!(snap.allowed, 1, "{name}: allowed counter");
        assert_eq!(snap.killed, 0, "{name}: must NOT be killed under allow-all");
    }
}

/// deny-all (default_action: deny, no rule) → EPERM deny, child resumes.
/// NOT killed.
#[test]
fn conditional_10_deny_all_denies() {
    for name in CONDITIONAL_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(name, "deny-all.yaml", ExecutionMode::Enforce, &r, &c);
        assert_eq!(
            r.calls(),
            vec![ResponseCall::Deny],
            "{name}: deny-all must EPERM-deny (single response), not kill"
        );
        let snap = c.snapshot();
        assert_eq!(snap.denied, 1, "{name}: denied counter");
        assert_eq!(snap.killed, 0, "{name}: must NOT be killed under deny-all");
        assert_eq!(
            snap.allowed, 0,
            "{name}: must NOT be allowed under deny-all"
        );
    }
}

/// A matched rule with `action: kill` (dangerous-kill-tier.yaml) → Action::Kill,
/// funnelling into the SAME kill arm as the core and as ptrace-when-kill, so
/// Part B (kill BEFORE resume) is preserved for the conditional kill path.
#[test]
fn conditional_10_kill_policy_kills_before_resume() {
    for name in CONDITIONAL_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(
            name,
            "dangerous-kill-tier.yaml",
            ExecutionMode::Enforce,
            &r,
            &c,
        );
        let calls = r.calls();
        assert_eq!(
            calls,
            vec![ResponseCall::Kill, ResponseCall::Deny],
            "{name}: action:kill must SIGKILL while suspended THEN best-effort deny (Part B)"
        );
        assert_eq!(c.snapshot().killed, 1, "{name}: killed counter");
    }
}

/// DryRun DOES downgrade the conditional kill verdict to log→continue — the 10
/// honor execution mode like any other monitored syscall (unlike the 7 core).
#[test]
fn conditional_10_dry_run_downgrades_kill_to_continue() {
    for name in CONDITIONAL_SYSCALLS {
        let r = MockResponder::new();
        let c = Counters::new();
        run(
            name,
            "dangerous-kill-tier.yaml",
            ExecutionMode::DryRun,
            &r,
            &c,
        );
        assert_eq!(
            r.calls(),
            vec![ResponseCall::Continue],
            "{name}: DryRun must downgrade the conditional kill to log→continue"
        );
        assert_eq!(
            c.snapshot().killed,
            0,
            "{name}: DryRun must NOT kill a policy-conditional syscall"
        );
    }
}
