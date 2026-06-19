//! Behavioral tests for dispatch_with_responder — the security decision core.
//!
//! Tests every code path in the dispatch function by injecting a MockResponder
//! and controlled handler inputs. Verifies that:
//! - Every path sends exactly one response (continue or deny)
//! - Counters are always incremented (no silent drops)
//! - Fail-closed behavior on every error path
//!
//! Tier 1 (pure logic): runs on macOS + Linux.

use std::sync::{Arc, Mutex};

use sentinel::alert::client::AlertClient;
use sentinel::cli::run::dispatch_with_responder;
use sentinel::health::counters::Counters;
use sentinel::inspect::{MemoryReader, MockMemReader};
use sentinel::logging::filter::LogLevel;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::supervisor::responder::Responder;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

// ── MockResponder ─────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
#[allow(dead_code)] // fields used for debugging, matched by variant
enum ResponseCall {
    Continue(u64),
    Deny(u64, i32),
    Kill(i32),
}

struct MockResponder {
    continue_result: Mutex<std::io::Result<()>>,
    deny_result: Mutex<std::io::Result<()>>,
    pre_toctou: bool,
    post_toctou: bool,
    calls: Mutex<Vec<ResponseCall>>,
}

impl MockResponder {
    fn new() -> Self {
        Self {
            continue_result: Mutex::new(Ok(())),
            deny_result: Mutex::new(Ok(())),
            pre_toctou: true,
            post_toctou: true,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn with_pre_toctou(mut self, pass: bool) -> Self {
        self.pre_toctou = pass;
        self
    }

    fn with_post_toctou(mut self, pass: bool) -> Self {
        self.post_toctou = pass;
        self
    }

    fn with_continue_error(self) -> Self {
        *self.continue_result.lock().unwrap() = Err(std::io::Error::other("mock error"));
        self
    }

    fn with_deny_error(self) -> Self {
        *self.deny_result.lock().unwrap() = Err(std::io::Error::other("mock error"));
        self
    }

    fn calls(&self) -> Vec<ResponseCall> {
        self.calls.lock().unwrap().clone()
    }

    fn deny_count(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| matches!(c, ResponseCall::Deny(_, _)))
            .count()
    }

    fn continue_count(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| matches!(c, ResponseCall::Continue(_)))
            .count()
    }

    fn kill_count(&self) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| matches!(c, ResponseCall::Kill(_)))
            .count()
    }
}

impl Responder for MockResponder {
    fn continue_syscall(&self, _notify_fd: i32, id: u64) -> std::io::Result<()> {
        self.calls.lock().unwrap().push(ResponseCall::Continue(id));
        // Take the result, replace with Ok(()) for subsequent calls
        std::mem::replace(&mut *self.continue_result.lock().unwrap(), Ok(()))
    }

    fn deny_syscall(&self, _notify_fd: i32, id: u64, errno: i32) -> std::io::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(ResponseCall::Deny(id, errno));
        std::mem::replace(&mut *self.deny_result.lock().unwrap(), Ok(()))
    }

    fn validate_pre(&self, _pid: i32, _notify_fd: i32, _id: u64) -> bool {
        self.pre_toctou
    }

    fn validate_post(&self, _notify_fd: i32, _id: u64) -> bool {
        self.post_toctou
    }

    fn kill_process(&self, pid: i32) {
        self.calls.lock().unwrap().push(ResponseCall::Kill(pid));
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

fn noop_alert() -> AlertClient {
    AlertClient::noop()
}

/// Reader factory that returns a MockMemReader with a string at 0x1000.
fn mock_reader_factory(
    path: &str,
) -> Box<dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>> {
    let path = path.to_string();
    Box::new(move |_pid| {
        let mut reader = MockMemReader::new();
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        reader.add_region(0x1000, bytes);
        Ok(Box::new(reader) as Box<dyn MemoryReader>)
    })
}

/// Reader factory that always fails (simulates MemReader::new error).
fn failing_reader_factory(
) -> Box<dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>> {
    Box::new(|_pid| {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "process not found",
        ))
    })
}

/// Build a notification for ptrace (simplest handler — no memory reads needed).
fn ptrace_notif(pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 42,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 101, // SYS_ptrace on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6], // PTRACE_TRACEME
        },
    }
}

/// Build a notification with an unknown syscall number.
fn unknown_notif(pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 42,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 99999,
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        },
    }
}

/// Build a connect notification pointing to 127.0.0.1:80.
fn connect_notif(pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 42,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 42, // SYS_connect on x86_64
            arch: 0,
            instruction_pointer: 0,
            // args[0]=sockfd, args[1]=addr_ptr, args[2]=addrlen
            args: [3, 0x2000, 16, 0, 0, 0],
        },
    }
}

fn dispatch(
    notif: &SeccompNotif,
    policy_name: &str,
    mode: ExecutionMode,
    responder: &MockResponder,
    reader_factory: &dyn Fn(nix::unistd::Pid) -> std::io::Result<Box<dyn MemoryReader>>,
    counters: &Counters,
    syscall_name: Option<&str>,
) {
    let policy = load_policy(&fixture_path(policy_name)).unwrap();
    let alert = noop_alert();
    dispatch_with_responder(
        notif,
        -1, // fake notify_fd — not used by MockResponder
        &policy,
        mode,
        LogLevel::Error, // suppress most logging noise
        sentinel::alert::AlertMode::Violations,
        &alert,
        counters,
        responder,
        reader_factory,
        syscall_name,
    );
}

// ── Tests ─────────────────────────────────────────────────────────────────

/// Path 1: PID > i32::MAX → fail-closed deny.
#[test]
fn pid_validation_failure_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    let notif = SeccompNotif {
        pid: u32::MAX, // > i32::MAX
        ..ptrace_notif(1000)
    };
    dispatch(
        &notif,
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/bin/sh"),
        &counters,
        Some("ptrace"),
    );
    assert_eq!(responder.deny_count(), 1, "should send exactly one deny");
    assert_eq!(
        counters.snapshot().denied,
        1,
        "should increment denied counter"
    );
    assert_eq!(responder.continue_count(), 0, "should not continue");
}

/// Path 2: Pre-TOCTOU check fails → fail-closed deny.
#[test]
fn pre_toctou_failure_denies() {
    let responder = MockResponder::new().with_pre_toctou(false);
    let counters = Counters::new();
    dispatch(
        &ptrace_notif(1000),
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/bin/sh"),
        &counters,
        Some("ptrace"),
    );
    assert_eq!(responder.deny_count(), 1);
    assert_eq!(counters.snapshot().denied, 1);
}

/// Path 3: Unknown syscall number → fail-closed deny.
#[test]
fn unknown_syscall_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    dispatch(
        &unknown_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/bin/sh"),
        &counters,
        None, // unknown syscall
    );
    assert_eq!(responder.deny_count(), 1);
    assert_eq!(counters.snapshot().denied, 1);
}

/// Path 4: Handler error (MemReader creation fails) → fail-closed deny.
#[test]
fn handler_error_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    dispatch(
        &connect_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*failing_reader_factory(),
        &counters,
        Some("connect"),
    );
    assert_eq!(responder.deny_count(), 1);
    assert_eq!(counters.snapshot().denied, 1);
}

/// Path 5: Post-TOCTOU check fails → fail-closed deny.
#[test]
fn post_toctou_failure_denies() {
    let responder = MockResponder::new().with_post_toctou(false);
    let counters = Counters::new();
    // ptrace handler doesn't need MemReader, so it will succeed
    // but post-TOCTOU will fail
    dispatch(
        &ptrace_notif(1000),
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/bin/sh"),
        &counters,
        Some("ptrace"),
    );
    assert_eq!(responder.deny_count(), 1);
    assert_eq!(counters.snapshot().denied, 1);
}

/// Path 6: Allow action → continue_syscall called, allowed counter incremented.
#[test]
fn allow_action_continues() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    // socket handler doesn't need MemReader. allow-all policy → Action::Allow
    let mut notif = ptrace_notif(1000);
    notif.data.nr = 41; // SYS_socket
    notif.data.args = [2, 1, 0, 0, 0, 0]; // AF_INET, SOCK_STREAM
    dispatch(
        &notif,
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("socket"),
    );
    assert_eq!(
        responder.continue_count(),
        1,
        "should call continue_syscall"
    );
    assert_eq!(counters.snapshot().allowed, 1, "should increment allowed");
    assert_eq!(responder.deny_count(), 0, "should not deny");
}

/// Path 6-err: continue_syscall fails → counter STILL incremented (bug fix).
#[test]
fn continue_failure_counts_as_denied() {
    let responder = MockResponder::new().with_continue_error();
    let counters = Counters::new();
    let mut notif = ptrace_notif(1000);
    notif.data.nr = 41; // SYS_socket
    notif.data.args = [2, 1, 0, 0, 0, 0]; // AF_INET, SOCK_STREAM
    dispatch(
        &notif,
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("socket"),
    );
    // continue_syscall was attempted
    assert_eq!(responder.continue_count(), 1);
    // Bug fix: failed continue should count as denied for accountability
    assert_eq!(
        counters.snapshot().denied,
        1,
        "continue_syscall failure must increment denied counter"
    );
    assert_eq!(
        counters.snapshot().allowed,
        0,
        "should not count as allowed"
    );
}

/// Path 7: Deny action → deny_syscall with EPERM.
#[test]
fn deny_action_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    // ptrace with deny-all → Action::Deny
    dispatch(
        &ptrace_notif(1000),
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("ptrace"),
    );
    // Post-TOCTOU deny + policy deny = could be 2 denies if post-TOCTOU passes
    // Actually: deny-all has no rules, so ptrace goes to default_action: deny
    // Pre-TOCTOU passes, handler runs (ptrace returns Deny), post-TOCTOU passes,
    // then policy deny sends deny_syscall
    let snap = counters.snapshot();
    assert!(snap.denied >= 1, "should increment denied");
    assert_eq!(snap.allowed, 0, "should not allow");
}

/// Path 8: Kill action → SIGKILL (while suspended) THEN best-effort deny +
/// increment_killed. Part B invariant: the child must NOT be resumed before
/// the kill, so `kill_process` is recorded before `deny_syscall`.
#[test]
fn kill_action_denies_and_kills() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    // production-strict has "ptrace: kill" rule
    dispatch(
        &ptrace_notif(1000),
        "production-strict.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("ptrace"),
    );
    assert_eq!(responder.kill_count(), 1, "kill sends SIGKILL");
    assert_eq!(
        responder.deny_count(),
        1,
        "kill still sends a best-effort deny (ok if ENOENT)"
    );
    assert_eq!(counters.snapshot().killed, 1, "should increment killed");

    // Part B: SIGKILL must land while the child is still suspended at the
    // USER_NOTIF wait — i.e. kill BEFORE the EPERM deny that resumes it.
    let calls = responder.calls();
    let kill_idx = calls
        .iter()
        .position(|c| matches!(c, ResponseCall::Kill(_)))
        .expect("expected a Kill call");
    let deny_idx = calls
        .iter()
        .position(|c| matches!(c, ResponseCall::Deny(_, _)))
        .expect("expected a Deny call");
    assert!(
        kill_idx < deny_idx,
        "kill-before-resume invariant violated: kill must precede deny, got {calls:?}"
    );
}

/// Log action shares the Allow arm → calls continue_syscall.
#[test]
fn log_action_continues() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    let mut notif = ptrace_notif(1000);
    notif.data.nr = 41; // SYS_socket
    notif.data.args = [2, 1, 0, 0, 0, 0]; // AF_INET, SOCK_STREAM
                                          // dry-run-monitor has default_action: log
    dispatch(
        &notif,
        "dry-run-monitor.yaml",
        ExecutionMode::DryRun,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("socket"),
    );
    assert_eq!(
        responder.continue_count(),
        1,
        "Log action should call continue_syscall"
    );
}

/// deny_syscall response error on deny path → counter still incremented.
#[test]
fn deny_response_error_still_counts() {
    let responder = MockResponder::new().with_deny_error();
    let counters = Counters::new();
    dispatch(
        &ptrace_notif(1000),
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory(""),
        &counters,
        Some("ptrace"),
    );
    // deny_syscall was called (even though it errored)
    assert_eq!(responder.deny_count(), 1);
    // Counter should still be incremented (response is best-effort)
    assert!(counters.snapshot().denied >= 1);
}

/// Every dispatch sends exactly one response (no zero, no double).
#[test]
fn every_path_sends_exactly_one_response() {
    // Path 1: PID overflow
    let r = MockResponder::new();
    let c = Counters::new();
    let mut notif = ptrace_notif(1000);
    notif.pid = u32::MAX;
    dispatch(
        &notif,
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &c,
        Some("ptrace"),
    );
    assert_eq!(r.calls().len(), 1, "PID overflow: exactly 1 response");

    // Path 2: Pre-TOCTOU fail
    let r = MockResponder::new().with_pre_toctou(false);
    let c = Counters::new();
    dispatch(
        &ptrace_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &c,
        Some("ptrace"),
    );
    assert_eq!(r.calls().len(), 1, "Pre-TOCTOU: exactly 1 response");

    // Path 3: Unknown syscall
    let r = MockResponder::new();
    let c = Counters::new();
    dispatch(
        &unknown_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &c,
        None,
    );
    assert_eq!(r.calls().len(), 1, "Unknown syscall: exactly 1 response");

    // Path 6: Allow
    let r = MockResponder::new();
    let c = Counters::new();
    let mut notif = ptrace_notif(1000);
    notif.data.nr = 41;
    notif.data.args = [2, 1, 0, 0, 0, 0];
    dispatch(
        &notif,
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &c,
        Some("socket"),
    );
    assert_eq!(r.calls().len(), 1, "Allow: exactly 1 response");
}

/// After multiple dispatches, total = allowed + denied + killed.
#[test]
fn counter_totals_consistent() {
    let counters = Arc::new(Counters::new());

    // 1: allow (socket with allow-all)
    let r = MockResponder::new();
    let mut notif = ptrace_notif(1000);
    notif.data.nr = 41;
    notif.data.args = [2, 1, 0, 0, 0, 0];
    dispatch(
        &notif,
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &counters,
        Some("socket"),
    );

    // 2: deny (ptrace with deny-all)
    let r = MockResponder::new();
    dispatch(
        &ptrace_notif(1000),
        "deny-all.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &counters,
        Some("ptrace"),
    );

    // 3: kill (ptrace with production-strict)
    let r = MockResponder::new();
    dispatch(
        &ptrace_notif(1000),
        "production-strict.yaml",
        ExecutionMode::Enforce,
        &r,
        &*mock_reader_factory(""),
        &counters,
        Some("ptrace"),
    );

    let snap = counters.snapshot();
    let total = snap.allowed + snap.denied + snap.killed;
    assert_eq!(
        snap.syscalls_total, total,
        "syscalls_total ({}) must equal allowed ({}) + denied ({}) + killed ({})",
        snap.syscalls_total, snap.allowed, snap.denied, snap.killed
    );
    assert!(snap.allowed >= 1, "should have at least 1 allowed");
    assert!(snap.denied >= 1, "should have at least 1 denied");
    assert!(snap.killed >= 1, "should have at least 1 killed");
}

// ── fchmodat dispatch tests ──────────────────────────────────────────────

/// Build a notification for fchmodat(AT_FDCWD, pathname, mode, flags).
fn fchmodat_notif(pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 42,
        pid,
        flags: 0,
        data: SeccompData {
            nr: 268, // SYS_fchmodat on x86_64
            arch: 0,
            instruction_pointer: 0,
            // args: [AT_FDCWD, pathname_ptr=0x1000, mode=0o755, flags=0, ...]
            args: [libc::AT_FDCWD as u64, 0x1000, 0o755, 0, 0, 0],
        },
    }
}

/// fchmodat with deny-fchmodat policy → deny_syscall called.
#[test]
fn fchmodat_deny_policy_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    dispatch(
        &fchmodat_notif(1000),
        "deny-fchmodat.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/tmp/test-file"),
        &counters,
        Some("fchmodat"),
    );
    assert_eq!(responder.deny_count(), 1, "should deny fchmodat");
    assert_eq!(counters.snapshot().denied, 1);
    assert_eq!(responder.continue_count(), 0);
}

/// fchmodat with allow-all policy → continue_syscall called.
#[test]
fn fchmodat_allow_policy_continues() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    dispatch(
        &fchmodat_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*mock_reader_factory("/tmp/test-file"),
        &counters,
        Some("fchmodat"),
    );
    assert_eq!(
        responder.continue_count(),
        1,
        "should continue fchmodat with allow-all"
    );
    assert_eq!(counters.snapshot().allowed, 1);
}

/// fchmodat with reader failure → fail-closed deny.
#[test]
fn fchmodat_reader_failure_denies() {
    let responder = MockResponder::new();
    let counters = Counters::new();
    dispatch(
        &fchmodat_notif(1000),
        "allow-all.yaml",
        ExecutionMode::Enforce,
        &responder,
        &*failing_reader_factory(),
        &counters,
        Some("fchmodat"),
    );
    assert_eq!(responder.deny_count(), 1, "reader failure → deny");
    assert_eq!(counters.snapshot().denied, 1);
}
