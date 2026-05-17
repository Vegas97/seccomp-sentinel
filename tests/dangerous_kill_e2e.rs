//! Part B determinism for the ALWAYS-FATAL CORE — end-to-end fork + seccomp
//! proof that the unconditional core-kill SIGKILLs the child *while it is
//! still suspended* at the USER_NOTIF wait, so it can never observe an EPERM
//! resume — even under an allow-all policy.
//!
//! Tier 2 (fork + real seccomp + real `dispatch_with_responder` +
//! `RealResponder`): Linux-only.
//!
//! Setup: trap `bpf` (one of the 7 always-fatal core syscalls — never called
//! during normal startup, killed regardless of policy action). The child calls
//! `bpf(...)` and, if it were ever resumed, would write `BLOCKED` to a pipe and
//! exit(0). The parent runs the real dispatch under `allow-all.yaml`. We assert
//! the child died by SIGKILL and `BLOCKED` was never written — proving the core
//! tier is unconditional AND Part B (kill-before-resume) holds.

#![cfg(target_os = "linux")]

mod harness;

use harness::seccomp_setup::fork_with_seccomp;
use std::os::unix::io::RawFd;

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

/// Always-fatal core (`bpf`) under allow-all: child dies by SIGKILL while
/// suspended, and the "resumed" sentinel value is never emitted.
#[test]
fn core_kill_is_deterministic_child_never_resumes() {
    // Pipe the child writes to ONLY if its trapped syscall is resumed.
    let mut fds = [0 as RawFd; 2];
    assert_eq!(
        unsafe { libc::pipe(fds.as_mut_ptr()) },
        0,
        "pipe() failed: {}",
        std::io::Error::last_os_error()
    );
    let (blocked_r, blocked_w) = (fds[0], fds[1]);

    let child_fn = move || {
        // Child blocks here at the USER_NOTIF wait. If Part B holds, SIGKILL
        // lands now and we never return from this syscall.
        unsafe {
            libc::syscall(libc::SYS_bpf, 0, 0, 0);
        }
        // Reaching here means the syscall was RESUMED (Part B violated).
        let msg = b"BLOCKED";
        unsafe {
            libc::write(blocked_w, msg.as_ptr() as *const libc::c_void, msg.len());
        }
    };

    let (notify_fd, child_pid) = fork_with_seccomp(&[libc::SYS_bpf], child_fn);

    // Parent no longer needs the write end — closing it lets a (defensive)
    // read see EOF instead of blocking.
    unsafe { libc::close(blocked_w) };

    // Run exactly one real dispatch against the pending notification.
    let policy = load_policy(&fixture("allow-all.yaml")).unwrap();
    let counters = Counters::new();
    let alert = AlertClient::noop();
    let reader_factory = |_pid: nix::unistd::Pid| -> std::io::Result<Box<dyn MemoryReader>> {
        panic!("generic core handler must not read process memory")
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
                Some("bpf"),
            );
            Ok(())
        })
        .expect("run_once");

    // The child must have died by SIGKILL (it was suspended; the kill landed
    // before any resume).
    let status = nix::sys::wait::waitpid(child_pid, None).expect("waitpid");
    match status {
        nix::sys::wait::WaitStatus::Signaled(_, nix::sys::signal::Signal::SIGKILL, _) => {}
        other => panic!("expected child SIGKILLed while suspended, got {other:?}"),
    }

    // "BLOCKED" must never have been written — the child never resumed.
    unsafe {
        let mut buf = [0u8; 16];
        let n = libc::read(blocked_r, buf.as_mut_ptr() as *mut libc::c_void, buf.len());
        assert_eq!(
            n,
            0,
            "child wrote {n} bytes ({:?}) — it was resumed before the kill (Part B violated)",
            &buf[..n.max(0) as usize]
        );
        libc::close(blocked_r);
    }

    assert_eq!(counters.snapshot().killed, 1, "killed counter must be 1");
}
