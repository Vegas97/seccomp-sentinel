//! End-to-end fork + seccomp proof that a POLICY-CONDITIONAL syscall
//! (`personality`, one of the 10) honors the matched policy rule's action —
//! and that when that action resolves to kill, Part B (kill-before-resume)
//! still holds exactly as for the always-fatal core and ptrace-when-kill.
//!
//! Tier 2 (fork + real seccomp + real `dispatch_with_responder` +
//! `RealResponder`): Linux-only. The three phases fork sequentially and each
//! child is fully reaped before the next, so this stays single-threaded.
//!
//! `personality` is chosen because it is cross-arch (`libc::SYS_personality`
//! exists on x86_64 and aarch64), is never called during normal startup, and
//! `personality(0xffffffff)` is the canonical "query current persona" form:
//!   * allowed  → kernel runs it, returns the current persona (>= 0)
//!   * denied   → sentinel returns EPERM, the raw syscall returns -1
//!   * killed   → child SIGKILLed while suspended; the syscall never returns
//!
//! Phases:
//!   A. `dangerous-kill-tier.yaml` (personality → action: kill)  → SIGKILL,
//!      child never resumes (Part B), killed counter = 1.
//!   B. `allow-all.yaml`  (default allow)  → child resumes, r >= 0, exits 0,
//!      allowed counter = 1, NOT killed.
//!   C. `deny-all.yaml`   (default deny)   → child resumes with r == -1
//!      (EPERM), exits 0, denied counter = 1, NOT killed.

#![cfg(target_os = "linux")]

mod harness;

use harness::seccomp_setup::fork_with_seccomp;
use std::os::unix::io::RawFd;

use nix::sys::wait::{waitpid, WaitStatus};
use sentinel::alert::client::AlertClient;
use sentinel::alert::AlertMode;
use sentinel::cli::run::dispatch_with_responder;
use sentinel::health::counters::Counters;
use sentinel::inspect::MemoryReader;
use sentinel::logging::filter::LogLevel;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::supervisor::event_loop::SupervisorLoop;
use sentinel::supervisor::responder::RealResponder;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

struct PhaseOutcome {
    status: WaitStatus,
    /// `Some(raw personality return)` if the child resumed and wrote it;
    /// `None` if the child was killed before it could write (EOF).
    syscall_ret: Option<i64>,
    killed: u64,
    allowed: u64,
    denied: u64,
}

/// Fork a child trapped on `personality`, run exactly one real dispatch under
/// `policy_fixture`, reap the child, and report what happened.
fn run_phase(policy_fixture: &str) -> PhaseOutcome {
    // Pipe: child writes the 8-byte raw personality() return iff it resumes.
    let mut fds = [0 as RawFd; 2];
    assert_eq!(
        unsafe { libc::pipe(fds.as_mut_ptr()) },
        0,
        "pipe() failed: {}",
        std::io::Error::last_os_error()
    );
    let (ret_r, ret_w) = (fds[0], fds[1]);

    let child_fn = move || {
        // Suspends here at the USER_NOTIF wait. Killed → never returns.
        // Allowed → kernel runs it (returns current persona >= 0).
        // Denied → sentinel EPERM → returns -1.
        let r = unsafe { libc::syscall(libc::SYS_personality, 0xffff_ffff_u64) } as i64;
        let bytes = r.to_ne_bytes();
        unsafe {
            libc::write(ret_w, bytes.as_ptr() as *const libc::c_void, bytes.len());
        }
    };

    let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_personality], child_fn);

    // Parent drops the write end so a read sees EOF (0 bytes) if the child was
    // killed before writing.
    unsafe { libc::close(ret_w) };

    let policy = load_policy(&fixture(policy_fixture)).unwrap();
    let counters = Counters::new();
    let alert = AlertClient::noop();
    let reader_factory = |_pid: nix::unistd::Pid| -> std::io::Result<Box<dyn MemoryReader>> {
        panic!("generic policy-conditional handler must not read process memory")
    };

    let mut supervisor = SupervisorLoop::new(notify_fd).expect("supervisor loop");
    supervisor
        .run_once(|n| {
            dispatch_with_responder(
                n,
                notify_fd,
                &policy,
                ExecutionMode::Enforce,
                LogLevel::Error,
                AlertMode::Off,
                &alert,
                &counters,
                &RealResponder,
                &reader_factory,
                Some("personality"),
            );
            Ok(())
        })
        .expect("run_once");

    let status = waitpid(child_pid, None).expect("waitpid");

    // Read the child's reported syscall return (if any). 8 bytes < PIPE_BUF so
    // the write is atomic; 0 bytes means the child never resumed.
    let syscall_ret = unsafe {
        let mut buf = [0u8; 8];
        let n = libc::read(ret_r, buf.as_mut_ptr() as *mut libc::c_void, buf.len());
        libc::close(ret_r);
        if n == 8 {
            Some(i64::from_ne_bytes(buf))
        } else {
            None
        }
    };

    let snap = counters.snapshot();
    PhaseOutcome {
        status,
        syscall_ret,
        killed: snap.killed,
        allowed: snap.allowed,
        denied: snap.denied,
    }
}

#[test]
fn policy_conditional_personality_kill_allow_deny_split() {
    // ── Phase A: action:kill → SIGKILL while suspended, Part B determinism ──
    let a = run_phase("dangerous-kill-tier.yaml");
    match a.status {
        WaitStatus::Signaled(_, nix::sys::signal::Signal::SIGKILL, _) => {}
        other => panic!("kill phase: expected SIGKILL while suspended, got {other:?}"),
    }
    assert_eq!(
        a.syscall_ret, None,
        "kill phase: child resumed and reported {:?} — Part B violated \
         (it must die before the syscall ever returns)",
        a.syscall_ret
    );
    assert_eq!(a.killed, 1, "kill phase: killed counter must be 1");
    assert_eq!(a.allowed, 0, "kill phase: must not be allowed");

    // ── Phase B: allow-all → child resumes, syscall proceeds, NOT killed ──
    let b = run_phase("allow-all.yaml");
    match b.status {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("allow phase: expected clean exit(0), got {other:?}"),
    }
    let ret_b = b
        .syscall_ret
        .expect("allow phase: child must have resumed and reported a return value");
    assert!(
        ret_b >= 0,
        "allow phase: personality() ran in-kernel, expected current persona (>= 0), got {ret_b}"
    );
    assert_eq!(b.allowed, 1, "allow phase: allowed counter must be 1");
    assert_eq!(
        b.killed, 0,
        "allow phase: a policy-conditional syscall must NOT be killed under allow-all"
    );

    // ── Phase C: deny-all → child resumes with EPERM (-1), NOT killed ──
    let c = run_phase("deny-all.yaml");
    match c.status {
        WaitStatus::Exited(_, 0) => {}
        other => panic!("deny phase: expected clean exit(0), got {other:?}"),
    }
    let ret_c = c
        .syscall_ret
        .expect("deny phase: child must have resumed (deny resumes the child via EPERM)");
    assert_eq!(
        ret_c, -1,
        "deny phase: sentinel returned EPERM, so the raw syscall must return -1, got {ret_c}"
    );
    assert_eq!(c.denied, 1, "deny phase: denied counter must be 1");
    assert_eq!(
        c.killed, 0,
        "deny phase: a policy-conditional syscall must NOT be killed under deny-all"
    );
}
