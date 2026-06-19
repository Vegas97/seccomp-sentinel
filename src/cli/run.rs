//! Main execution flow — load policy, fork, install seccomp, supervise.
//!
//! Orchestrates the full sentinel lifecycle: parse CLI → load + validate policy
//! → fork child → install seccomp filter → run supervisor loop → exit with
//! child's exit code.

use crate::cli::args::Cli;
use crate::policy::mode::ExecutionMode;
use crate::policy::parser::load_policy;

/// Serializes the normal-path SIGKILL so two concurrent draining workers (B-2)
/// cannot SIGKILL a recycled PID. Held only around `kill_process` and the
/// following best-effort `deny_syscall` in the normal-path `Action::Kill` arm
/// of `dispatch_with_responder`. The B-1 post-handler branch never kills, so it
/// needs no guard. Harmless on the serial path (single contender) and in tests.
static KILL_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Validate that a u32 PID fits in the i32 range required by POSIX APIs.
///
/// Linux PIDs are always positive i32 values. A u32 PID above `i32::MAX`
/// indicates a corrupted notification or PID namespace overflow and must
/// be rejected to prevent silent truncation.
pub fn validate_pid(pid: u32) -> Result<i32, &'static str> {
    i32::try_from(pid).map_err(|_| "PID exceeds i32::MAX — possible namespace overflow")
}

/// Run sentinel with the given CLI arguments and execution mode.
///
/// Loads and validates the policy, then dispatches to the platform-specific
/// supervisor flow (Linux) or exits with an error (non-Linux).
pub fn run(cli: &Cli, mode: ExecutionMode) -> Result<i32, Box<dyn std::error::Error>> {
    let command = match cli.command {
        Some(crate::cli::args::Command::DryRun { ref command }) => command,
        _ => &cli.run_command,
    };

    if command.is_empty() {
        return Err("no command specified — use: sentinel --policy P -- CMD [ARGS...]".into());
    }

    let policy = load_policy(&cli.policy)?;

    run_supervised(cli, &policy, mode, command)
}

/// Linux supervisor path — fork, install filter, pass notify fd, supervise.
///
/// Uses SCM_RIGHTS to pass the seccomp notify fd from child to parent.
/// The parent runs the supervisor event loop, dispatching intercepted
/// syscalls to handlers and enforcing policy decisions.
#[cfg(target_os = "linux")]
fn run_supervised(
    cli: &Cli,
    policy: &crate::policy::schema::Policy,
    mode: ExecutionMode,
    command: &[String],
) -> Result<i32, Box<dyn std::error::Error>> {
    use crate::alert::client::AlertClient;
    use crate::health::counters::Counters;
    use crate::health::handler::HealthState;
    use crate::health::server::HealthServer;
    use crate::logging::filter::{should_log, LogLevel};
    use crate::logging::schema::{LogEvent, LogEventType};
    use crate::supervisor::event_loop::SupervisorLoop;
    use crate::supervisor::pid1::{install_signal_handlers, wait_for_child_exit};
    use crate::supervisor::response::SeccompNotif;
    use crate::supervisor::worker_pool::{spawn_worker_pool, WorkerPoolCtx};
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd as _, FromRawFd};

    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    // Determine syscall numbers to intercept based on policy rules
    let syscalls = collect_syscall_numbers(policy)?;

    // Parse log level
    let log_level = parse_log_level(&cli.log_level)?;

    // Pre-build argv before fork — allocations are not async-signal-safe
    let program = CString::new(command[0].as_str())?;
    let c_args: Vec<CString> = command
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<Result<Vec<CString>, _>>()
        .map_err(|e| format!("invalid null byte in command argument: {e}"))?;

    // Only create socket pair and barrier when we have syscalls to intercept.
    // With no rules (e.g. deny-all), the seccomp filter would block sendmsg,
    // preventing SCM_RIGHTS fd passing from child to parent.
    let has_syscalls = !syscalls.is_empty();

    let sock_pair = if has_syscalls {
        Some(UnixStream::pair()?)
    } else {
        None
    };

    // Create pipe barrier: parent writes when ready, child waits
    let (barrier_read, barrier_write) = if has_syscalls {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        unsafe {
            (
                Some(std::fs::File::from_raw_fd(fds[0])),
                Some(std::fs::File::from_raw_fd(fds[1])),
            )
        }
    } else {
        (None, None)
    };

    // Fork (no background threads yet — process is single-threaded)
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    if child_pid == 0 {
        // === CHILD ===
        if has_syscalls {
            let sock_child = match sock_pair {
                Some((_, child)) => child,
                None => unsafe { libc::_exit(1) },
            };
            drop(barrier_write);

            // Install seccomp filter — wrap fd in OwnedFd immediately for RAII safety
            let notify_fd = match crate::seccomp::filter::install_seccomp_filter(&syscalls) {
                Ok(fd) => unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
                Err(_) => unsafe { libc::_exit(1) }, // intentional: child process, no async-signal-safe logging available
            };

            // Send notify fd to parent via SCM_RIGHTS
            if send_fd(&sock_child, notify_fd.as_raw_fd()).is_err() {
                unsafe { libc::_exit(1) };
            }
            drop(sock_child);

            // Close child's copy of notify fd — parent has its own copy via SCM_RIGHTS.
            // OwnedFd::drop closes the fd automatically.
            drop(notify_fd);

            // Wait for parent to signal readiness — with timeout to prevent
            // indefinite hang if parent crashes before writing barrier byte.
            let mut barrier_read = match barrier_read {
                Some(r) => r,
                None => unsafe { libc::_exit(1) },
            };
            {
                use std::os::fd::AsRawFd;
                let barrier_raw = barrier_read.as_raw_fd();
                let mut pfd = libc::pollfd {
                    fd: barrier_raw,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // 10-second timeout — retry on EINTR
                let timeout_ms: i32 = 10_000;
                loop {
                    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                    if ret < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        // poll() failed — exit child
                        unsafe { libc::_exit(1) };
                    }
                    if ret == 0 {
                        // Timeout — parent didn't signal within 10s
                        let _ = std::io::Write::write_all(
                            // intentional: best-effort stderr before _exit
                            &mut std::io::stderr(),
                            b"sentinel: barrier timeout - parent did not signal readiness\n",
                        );
                        unsafe { libc::_exit(1) };
                    }
                    // POLLHUP means parent closed write end without writing
                    if pfd.revents & libc::POLLHUP != 0 && pfd.revents & libc::POLLIN == 0 {
                        let _ = std::io::Write::write_all(
                            // intentional: best-effort stderr before _exit
                            &mut std::io::stderr(),
                            b"sentinel: parent closed barrier pipe - aborting child\n",
                        );
                        unsafe { libc::_exit(1) };
                    }
                    break;
                }
            }
            let mut buf = [0u8; 1];
            if barrier_read.read_exact(&mut buf).is_err() {
                unsafe { libc::_exit(1) };
            }
            drop(barrier_read);
        }

        // Exec the command — on failure, _exit (never return after fork)
        if nix::unistd::execvp(&program, &c_args).is_err() {
            unsafe { libc::_exit(127) };
        }
        // execvp on success replaces the process image and never returns
        unsafe { libc::_exit(126) };
    }

    // === PARENT ===
    let child = nix::unistd::Pid::from_raw(child_pid);

    let notify_fd: Option<std::os::fd::OwnedFd> = if has_syscalls {
        let sock_parent = match sock_pair {
            Some((parent, _)) => parent,
            None => {
                return Err("internal error: sock_pair missing when has_syscalls is true".into())
            }
        };
        drop(barrier_read);

        // Receive notify fd from child via SCM_RIGHTS — wrap in OwnedFd for RAII
        let fd = recv_fd(&sock_parent)?;
        drop(sock_parent);
        Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
    } else {
        None
    };

    // Set up counters and alert client (after fork — thread spawning is safe now)
    let counters = Arc::new(Counters::new());
    let alert_mode = crate::alert::AlertMode::from_str_opt(&cli.alert_mode)
        .unwrap_or(crate::alert::AlertMode::Violations);
    let alert_client = match &cli.alert_url {
        Some(url) => AlertClient::new(
            url,
            std::time::Duration::from_secs(5),
            Some(counters.clone()),
        ),
        None => AlertClient::noop(),
    };

    let exit_status = Arc::new(AtomicI32::new(-1));
    let shutdown = Arc::new(AtomicBool::new(false));

    install_signal_handlers(child, exit_status.clone());

    // Start health server
    let health_state = Arc::new(HealthState::with_counters(
        child_pid,
        policy.rules.len(),
        counters.clone(),
    ));
    let _health_handle =
        HealthServer::start(cli.health_port, shutdown.clone(), health_state.clone());

    // Log startup
    if should_log(LogLevel::Info, log_level) {
        let event =
            LogEvent::new(LogLevel::Info, LogEventType::Startup).with_details(serde_json::json!({
                "policy": cli.policy.display().to_string(),
                "command": command,
                "mode": format!("{mode}"),
                "pid": child.as_raw(),
            }));
        let json = serde_json::to_string(&event)?;
        emit_log(&json);
        // Startup alerts honor AlertMode: only AlertMode::All POSTs lifecycle
        // events; Violations sends only deny/kill verdicts, and Off sends nothing.
        if matches!(alert_mode, crate::alert::AlertMode::All) {
            alert_client.send(event);
        }
    }

    // Create supervisor loop BEFORE releasing child — ensures epoll is ready.
    // OwnedFd stays alive until end of scope — auto-closes notify_fd on all paths.
    let mut supervisor = if let Some(ref fd) = notify_fd {
        Some(SupervisorLoop::new(fd.as_raw_fd())?)
    } else {
        None
    };

    // Signal child that parent is ready — supervisor loop is set up
    if let Some(mut bw) = barrier_write {
        bw.write_all(&[1u8])?;
        drop(bw);
    }

    // B-2 concurrent-draining gate. Unset or `1` = today's PROVEN serial path
    // (byte-identical). `>= 2` = the new worker pool. Parsed value is clamped to
    // a sane 1..=128 range; anything unparseable falls back to the serial path.
    let num_workers: usize = std::env::var("HIVE_SENTINEL_WORKERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 128);

    // Run supervisor loop
    if let Some(ref mut supervisor) = supervisor {
        if let Some(ref fd) = notify_fd {
            let raw_fd = fd.as_raw_fd();

            if num_workers == 1 {
                // ── SERIAL PATH (default) — byte-identical to pre-B-2 ──────────
                let policy_ref = policy.clone();

                // The event loop runs until the child exits (notify fd closes → EPOLLHUP)
                // or the shutdown flag is set.
                if let Err(e) = supervisor.run_with_shutdown(&shutdown, |notif| {
                    dispatch_notification(
                        notif,
                        raw_fd,
                        &policy_ref,
                        mode,
                        log_level,
                        alert_mode,
                        &alert_client,
                        &counters,
                    );
                    Ok(())
                }) {
                    // intentional: supervisor error is logged below as a SupervisorError event
                    if should_log(LogLevel::Warn, log_level) {
                        let log_event =
                            LogEvent::new(LogLevel::Warn, LogEventType::SupervisorError)
                                .with_details(serde_json::json!({
                                    "error": e.to_string()
                                }));
                        if let Ok(json) = serde_json::to_string(&log_event) {
                            emit_log(&json);
                        }
                    }
                }
            } else {
                // ── POOL PATH (B-2, HIVE_SENTINEL_WORKERS >= 2) ────────────────
                // The receiver (run_with_pool) owns NOTIF_RECV and pushes into an
                // UNBOUNDED channel; the worker pool drains it concurrently.
                let ctx = WorkerPoolCtx {
                    notify_fd: raw_fd,
                    policy: Arc::new(policy.clone()),
                    mode,
                    log_level,
                    alert_mode,
                    // AlertClient is not Clone; move it into the Arc. Its last
                    // by-value use (the startup-alert `send`) already ran above.
                    alert_client: Arc::new(alert_client),
                    counters: counters.clone(),
                };
                let (sender, receiver) = mpsc::channel::<SeccompNotif>();
                let rx = Arc::new(Mutex::new(receiver));
                let workers = spawn_worker_pool(num_workers, rx, ctx);

                // The receiver loop runs until the child exits (notify fd closes →
                // EPOLLHUP) or the shutdown flag is set. `sender` is moved in and
                // dropped on return, which lets every worker's `recv` return Err.
                if let Err(e) = supervisor.run_with_pool(&shutdown, sender) {
                    // intentional: supervisor error is logged below as a SupervisorError event
                    if should_log(LogLevel::Warn, log_level) {
                        let log_event =
                            LogEvent::new(LogLevel::Warn, LogEventType::SupervisorError)
                                .with_details(serde_json::json!({
                                    "error": e.to_string()
                                }));
                        if let Ok(json) = serde_json::to_string(&log_event) {
                            emit_log(&json);
                        }
                    }
                }

                // (Blocker #2) Join EVERY worker BEFORE the notify fd is closed
                // below (drop(supervisor) closes epoll_fd; drop(notify_fd) closes
                // the kernel notify fd that workers NOTIF_SEND through). The sender
                // was already dropped on run_with_pool's return, so each worker's
                // `recv` returns Err and its loop breaks — join() terminates.
                for w in workers {
                    let _ = w.join(); // intentional: a panicked worker must not abort the join sweep — every handle is still drained so the notify fd is safe to close
                }
            }
        }
    }

    // Supervisor loop has exited — mark enforcement as stopped
    health_state.set_supervisor_alive(false);

    // Drop supervisor first (closes epoll_fd), then OwnedFd closes notify_fd
    drop(supervisor);
    drop(notify_fd);

    // Wait for child to exit
    let code = wait_for_child_exit(child, &exit_status);

    // Signal health server to shut down
    shutdown.store(true, Ordering::SeqCst);

    // Log shutdown
    if should_log(LogLevel::Info, log_level) {
        let event =
            LogEvent::new(LogLevel::Info, LogEventType::Shutdown).with_details(serde_json::json!({
                "exit_code": code,
            }));
        let json = serde_json::to_string(&event)?;
        emit_log(&json);
    }

    Ok(code)
}

/// Dispatch a seccomp notification to the appropriate handler.
///
/// Maps the syscall number to the correct handler, runs it against the
/// policy, sends the allow/deny response, and logs the decision.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_notification(
    notif: &crate::supervisor::response::SeccompNotif,
    notify_fd: std::os::unix::io::RawFd,
    policy: &crate::policy::schema::Policy,
    mode: ExecutionMode,
    log_level: crate::logging::filter::LogLevel,
    alert_mode: crate::alert::AlertMode,
    alert_client: &crate::alert::client::AlertClient,
    counters: &crate::health::counters::Counters,
) {
    use crate::inspect::MemReader;
    use crate::supervisor::responder::RealResponder;

    let syscall_name = syscall_number_to_name(notif.data.nr as i64);
    dispatch_with_responder(
        notif,
        notify_fd,
        policy,
        mode,
        log_level,
        alert_mode,
        alert_client,
        counters,
        &RealResponder,
        &|pid| Ok(Box::new(MemReader::new(pid)?)),
        syscall_name,
    )
}

/// Testable core of dispatch_notification.
///
/// Takes a `Responder` trait object for kernel ioctls (continue/deny/validate)
/// and a `reader_factory` closure for constructing memory readers. This allows
/// injection of mocks for behavioral testing on any platform.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_with_responder(
    notif: &crate::supervisor::response::SeccompNotif,
    notify_fd: i32,
    policy: &crate::policy::schema::Policy,
    mode: ExecutionMode,
    log_level: crate::logging::filter::LogLevel,
    alert_mode: crate::alert::AlertMode,
    alert_client: &crate::alert::client::AlertClient,
    counters: &crate::health::counters::Counters,
    responder: &dyn crate::supervisor::responder::Responder,
    reader_factory: &dyn Fn(
        nix::unistd::Pid,
    ) -> std::io::Result<Box<dyn crate::inspect::MemoryReader>>,
    syscall_name: Option<&str>,
) {
    use crate::handlers;
    use crate::logging::filter::{should_log, LogLevel};
    use crate::logging::schema::{LogEvent, LogEventType};
    use crate::policy::schema::Action;

    // Validate PID fits in i32 before any use in POSIX APIs
    let pid_i32 = match validate_pid(notif.pid) {
        Ok(p) => p,
        Err(e) => {
            if should_log(LogLevel::Warn, log_level) {
                let log_event = LogEvent::new(LogLevel::Warn, LogEventType::PidValidationError)
                    .with_pid(notif.pid)
                    .with_action(Action::Deny)
                    .with_details(serde_json::json!({ "error": e }));
                if let Ok(json) = serde_json::to_string(&log_event) {
                    emit_log(&json);
                }
            }
            let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: fail-closed deny, response is best-effort
            counters.increment_denied();
            return;
        }
    };
    let pid = nix::unistd::Pid::from_raw(pid_i32);

    // Pre-handler TOCTOU check: reject stale notifications early to avoid wasted work.
    // A second check after the handler (post-handler) closes the real TOCTOU window.
    if !responder.validate_pre(pid_i32, notify_fd, notif.id) {
        // Notification expired (process exited/exec'd) — fail-closed
        if should_log(LogLevel::Warn, log_level) {
            let log_event = LogEvent::new(LogLevel::Warn, LogEventType::ToctouFailure)
                .with_pid(notif.pid)
                .with_action(Action::Deny)
                .with_details(serde_json::json!({
                    "error": "notification expired -- process exited or exec'd"
                }));
            if let Some(name) = syscall_name {
                let log_event = log_event.with_syscall(name);
                if let Ok(json) = serde_json::to_string(&log_event) {
                    emit_log(&json);
                }
            } else if let Ok(json) = serde_json::to_string(&log_event) {
                emit_log(&json);
            }
        }
        let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: fail-closed deny, response is best-effort
        counters.increment_denied();
        return;
    }

    // Run the appropriate handler
    let result = match syscall_name {
        Some("connect") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::connect::handle_connect(notif, &*reader, policy, mode)),
        Some("execve") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::execve::handle_execve(notif, &*reader, policy, mode)),
        Some("execveat") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::execveat::handle_execveat(notif, &*reader, policy, mode)),
        Some("openat") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::openat::handle_openat(notif, &*reader, policy, mode)),
        Some("bind") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::bind::handle_bind(notif, &*reader, policy, mode)),
        Some("mount") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::mount::handle_mount(notif, &*reader, policy, mode)),
        Some("fchmodat") => reader_factory(pid)
            .map_err(handlers::HandlerError::MemoryRead)
            .and_then(|reader| handlers::fchmodat::handle_fchmodat(notif, &*reader, policy, mode)),
        Some("socket") => handlers::socket::handle_socket(notif, policy, mode),
        Some("setsockopt") => handlers::setsockopt::handle_setsockopt(notif, policy, mode),
        Some("listen") => {
            let sockfd = notif.data.args[0];
            let bound_port =
                crate::inspect::socket_info::lookup_bound_port(notif.pid, sockfd).unwrap_or(None);
            handlers::listen::handle_listen(notif, bound_port, policy, mode)
        }
        Some("ptrace") => handlers::ptrace::handle_ptrace(notif, policy, mode),
        // ALWAYS-FATAL CORE (7): zero legitimate in-service use. Routed to the
        // generic handler that UNCONDITIONALLY returns Action::Kill — verdict
        // independent of the matched rule's action and of execution mode
        // (DryRun does NOT downgrade it). A sentinel decision, like the ptrace
        // PID-1 invariant.
        Some(
            name @ ("kexec_load" | "kexec_file_load" | "bpf" | "userfaultfd" | "process_vm_readv"
            | "process_vm_writev" | "pivot_root"),
        ) => handlers::dangerous::handle_dangerous(name),
        // POLICY-CONDITIONAL (10): have legitimate in-service uses (Bun's JSC
        // JIT / async I/O, busybox-nc's request FIFO). Verdict comes from the
        // matched policy rule's action via match_event — identical to how
        // ptrace (non-PID-1) / mount / socket resolve. When that action is
        // kill, it funnels into the SAME Action::Kill arm below, so Part B
        // (kill-before-resume) is preserved for the conditional kill path too.
        Some(
            name @ ("memfd_create" | "io_uring_setup" | "io_uring_enter" | "io_uring_register"
            | "personality" | "mknod" | "mknodat" | "chroot" | "perf_event_open" | "keyctl"),
        ) => handlers::monitored::handle_monitored(name, policy, mode),
        _ => {
            // Unknown syscall — fail-closed: deny
            if should_log(LogLevel::Warn, log_level) {
                let log_event = LogEvent::new(LogLevel::Warn, LogEventType::HandlerError)
                    .with_pid(notif.pid)
                    .with_action(Action::Deny)
                    .with_details(serde_json::json!({
                        "error": format!("unknown syscall number: {}", notif.data.nr)
                    }));
                if let Ok(json) = serde_json::to_string(&log_event) {
                    emit_log(&json);
                }
            }
            let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: fail-closed deny, response is best-effort
            counters.increment_denied();
            return;
        }
    };

    let (pm, event) = match result {
        Ok(pair) => pair,
        Err(e) => {
            // Handler error — fail-closed: deny, but log with context
            if should_log(LogLevel::Warn, log_level) {
                let log_event = LogEvent::new(LogLevel::Warn, LogEventType::HandlerError)
                    .with_pid(notif.pid)
                    .with_action(Action::Deny)
                    .with_details(serde_json::json!({
                        "error": e.to_string()
                    }));
                if let Some(name) = syscall_name {
                    let log_event = log_event.with_syscall(name);
                    if let Ok(json) = serde_json::to_string(&log_event) {
                        emit_log(&json);
                    }
                } else if let Ok(json) = serde_json::to_string(&log_event) {
                    emit_log(&json);
                }
            }
            let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: fail-closed deny, response is best-effort
            counters.increment_denied();
            return;
        }
    };

    // Post-handler TOCTOU check: verify notification is still valid AFTER the handler
    // read process memory and BEFORE sending the response. This is the critical window
    // per kernel docs — detects exec/exit between the memory read and the response.
    // The pre-handler check above is an optimization; this check is the security gate.
    if !responder.validate_post(notify_fd, notif.id) {
        // B-1 verdict-aware TOCTOU (was: unconditional fail-closed EPERM).
        //
        // A post-handler validation failure means the notification id is no longer
        // valid — the target exited/exec'd, OR its identity could not be confirmed
        // (e.g. a pidfd_open false-negative on a worker thread under burst). Fail
        // CLOSED only for verdicts that BLOCK (Deny/Kill). For permissive verdicts
        // (Allow/Log) the syscall was going to be allowed anyway, so injecting EPERM
        // here is a *spurious* denial — it is what crashes callers like Bun's parallel
        // module resolver ("EPERM reading .../index.js"). continue_syscall on a
        // genuinely-stale id is a harmless no-op (ENOENT swallowed); on a still-valid
        // id it correctly completes the syscall.
        //
        // We deliberately do NOT kill_process here even for Kill: validate_post has no
        // pidfd pin, so the PID may be recycled and SIGKILL could hit the wrong
        // process. deny (a no-op on a stale id) is sufficient fail-closed behavior.
        match pm.action {
            Action::Allow | Action::Log => {
                if should_log(LogLevel::Info, log_level) {
                    let log_event = LogEvent::new(LogLevel::Info, LogEventType::ToctouFailure)
                        .with_pid(notif.pid)
                        .with_action(pm.action)
                        .with_details(serde_json::json!({
                            "note": "post-handler TOCTOU expiry on permissive verdict — continuing, not EPERM (B-1)",
                            "verdict": format!("{:?}", pm.action)
                        }));
                    if let Some(name) = syscall_name {
                        let log_event = log_event.with_syscall(name);
                        if let Ok(json) = serde_json::to_string(&log_event) {
                            emit_log(&json);
                        }
                    } else if let Ok(json) = serde_json::to_string(&log_event) {
                        emit_log(&json);
                    }
                }
                let _ = responder.continue_syscall(notify_fd, notif.id); // best-effort; no-op on a stale id
                counters.increment_allowed();
                return;
            }
            Action::Deny | Action::Kill => {
                if should_log(LogLevel::Warn, log_level) {
                    let log_event = LogEvent::new(LogLevel::Warn, LogEventType::ToctouFailure)
                        .with_pid(notif.pid)
                        .with_action(Action::Deny)
                        .with_details(serde_json::json!({
                            "error": "post-handler TOCTOU: notification expired after memory read",
                            "original_action": format!("{:?}", pm.action)
                        }));
                    if let Some(name) = syscall_name {
                        let log_event = log_event.with_syscall(name);
                        if let Ok(json) = serde_json::to_string(&log_event) {
                            emit_log(&json);
                        }
                    } else if let Ok(json) = serde_json::to_string(&log_event) {
                        emit_log(&json);
                    }
                }
                let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: fail-closed TOCTOU deny
                counters.increment_denied();
                return;
            }
        }
    }

    // Send response based on policy decision
    let action = pm.action;
    match action {
        Action::Allow | Action::Log => {
            if let Err(e) = responder.continue_syscall(notify_fd, notif.id) {
                if let Ok(json) = serde_json::to_string(&serde_json::json!({
                    "level": "error",
                    "msg": format!("continue_syscall failed: {e}")
                })) {
                    emit_log(&json);
                }
                counters.increment_denied(); // response failed — count as denied for accountability
                return;
            }
            counters.increment_allowed();
        }
        Action::Deny => {
            let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM); // intentional: policy deny response is best-effort
            counters.increment_denied();
        }
        Action::Kill => {
            // Part B — kill-before-resume invariant: SIGKILL the child while
            // it is STILL suspended at the USER_NOTIF wait. `deny_syscall`
            // sends EPERM with flags=0, which does NOT run the syscall but
            // DOES resume the suspended child — so it must come AFTER the
            // kill, never before. A thread blocked in the seccomp-notify wait
            // is reliably killable by SIGKILL; the pending notification then
            // becomes moot and the later best-effort response may fail with
            // ENOENT (already swallowed in `send_response`).
            {
                // (Blocker #1) Serialize SIGKILL vs PID-recycle across pool
                // workers: two concurrent workers must not SIGKILL a recycled
                // PID. Guard held only around the kill + its best-effort cleanup
                // deny (which resumes the suspended child). No-op cost on the
                // serial path. Recover from poisoning (a worker panicking while
                // holding the guard) instead of panicking: the guarded data is
                // (), so the lock state itself is always safe to take over.
                let _kill_guard = KILL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
                responder.kill_process(pid_i32); // SIGKILL while child still suspended
                let _ = responder.deny_syscall(notify_fd, notif.id, libc::EPERM);
                // intentional: best-effort cleanup after kill; ok if ENOENT (child already gone)
            }
            counters.increment_killed();
        }
    }

    // Log policy decision
    if should_log(LogLevel::Info, log_level) {
        let log_event = LogEvent::new(LogLevel::Info, LogEventType::PolicyDecision)
            .with_syscall(event.syscall)
            .with_pid(notif.pid)
            .with_action(pm.action)
            .with_verdict(pm.verdict)
            .with_mode(&mode.to_string())
            .with_details(serde_json::json!({
                "binary": event.binary,
                "path": event.path,
                "address": event.address.as_ref().map(|a| format!("{a:?}")),
                "port": event.port,
                "domain": event.domain,
                "socket_type": event.socket_type,
            }));
        if let Ok(json) = serde_json::to_string(&log_event) {
            emit_log(&json);
        }
        let should_alert = match alert_mode {
            crate::alert::AlertMode::Off => false,
            crate::alert::AlertMode::Violations => {
                matches!(pm.verdict, Action::Deny | Action::Kill)
            }
            crate::alert::AlertMode::All => true,
        };
        if should_alert {
            alert_client.send(log_event);
        }
    }
}

/// Linux syscall number for `kexec_file_load`, resolved per target.
///
/// libc 0.2 does **not** expose `SYS_kexec_file_load` on
/// aarch64-unknown-linux-musl (it is present on aarch64-gnu and on
/// x86_64-musl). The kernel syscall exists regardless; on the aarch64
/// generic syscall ABI its number is `294` (asm-generic `__NR_kexec_file_load`,
/// same value libc reports on aarch64-gnu). It must stay **distinct** from
/// `kexec_load` (aarch64 `104`) — folding the two would silently leave real
/// `kexec_file_load` calls unmonitored in the kill tier.
#[cfg(target_os = "linux")]
fn sys_kexec_file_load() -> i64 {
    #[cfg(all(target_arch = "aarch64", target_env = "musl"))]
    {
        294
    }
    #[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
    {
        libc::SYS_kexec_file_load
    }
}

/// Convert a syscall number back to its name for handler dispatch.
#[cfg(target_os = "linux")]
fn syscall_number_to_name(nr: i64) -> Option<&'static str> {
    // `mknod` is a distinct syscall only on x86_64; aarch64 has no SYS_mknod
    // (the libc mknod() wrapper invokes mknodat there). Guard the const
    // reference so this still compiles on aarch64-unknown-linux-musl.
    #[cfg(target_arch = "x86_64")]
    if nr == libc::SYS_mknod {
        return Some("mknod");
    }

    // `kexec_file_load`: const absent on aarch64-musl (see
    // `sys_kexec_file_load`). Resolve the number per-target and match it
    // here so it stays distinct from `kexec_load`.
    if nr == sys_kexec_file_load() {
        return Some("kexec_file_load");
    }

    if nr == libc::SYS_connect {
        Some("connect")
    } else if nr == libc::SYS_execve {
        Some("execve")
    } else if nr == libc::SYS_openat {
        Some("openat")
    } else if nr == libc::SYS_bind {
        Some("bind")
    } else if nr == libc::SYS_socket {
        Some("socket")
    } else if nr == libc::SYS_ptrace {
        Some("ptrace")
    } else if nr == libc::SYS_mount {
        Some("mount")
    } else if nr == libc::SYS_execveat {
        Some("execveat")
    } else if nr == libc::SYS_fchmodat {
        Some("fchmodat")
    } else if nr == libc::SYS_setsockopt {
        Some("setsockopt")
    } else if nr == libc::SYS_listen {
        Some("listen")
    } else if nr == libc::SYS_memfd_create {
        Some("memfd_create")
    } else if nr == libc::SYS_io_uring_setup {
        Some("io_uring_setup")
    } else if nr == libc::SYS_io_uring_enter {
        Some("io_uring_enter")
    } else if nr == libc::SYS_io_uring_register {
        Some("io_uring_register")
    } else if nr == libc::SYS_personality {
        Some("personality")
    } else if nr == libc::SYS_mknodat {
        Some("mknodat")
    } else if nr == libc::SYS_pivot_root {
        Some("pivot_root")
    } else if nr == libc::SYS_chroot {
        Some("chroot")
    } else if nr == libc::SYS_userfaultfd {
        Some("userfaultfd")
    } else if nr == libc::SYS_bpf {
        Some("bpf")
    } else if nr == libc::SYS_process_vm_readv {
        Some("process_vm_readv")
    } else if nr == libc::SYS_process_vm_writev {
        Some("process_vm_writev")
    } else if nr == libc::SYS_perf_event_open {
        Some("perf_event_open")
    } else if nr == libc::SYS_keyctl {
        Some("keyctl")
    } else if nr == libc::SYS_kexec_load {
        Some("kexec_load")
    } else {
        // `kexec_file_load` is handled by the early return above.
        None
    }
}

/// Send a file descriptor over a Unix socket using SCM_RIGHTS.
#[cfg(target_os = "linux")]
fn send_fd(
    sock: &std::os::unix::net::UnixStream,
    fd: std::os::unix::io::RawFd,
) -> std::io::Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd;

    let iov = [IoSlice::new(&[0u8])];
    let fds = [fd];
    let cmsg = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(sock.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
        .map(|_| ())
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
}

/// Receive a file descriptor over a Unix socket using SCM_RIGHTS.
#[cfg(target_os = "linux")]
fn recv_fd(sock: &std::os::unix::net::UnixStream) -> std::io::Result<std::os::unix::io::RawFd> {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    use std::io::IoSliceMut;
    use std::os::unix::io::AsRawFd;

    let mut buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg_buf = nix::cmsg_space!(std::os::unix::io::RawFd);
    let msg = recvmsg::<()>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_buf),
        MsgFlags::empty(),
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;

    msg.cmsgs()
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?
        .find_map(|cmsg| match cmsg {
            ControlMessageOwned::ScmRights(fds) => fds.into_iter().next(),
            _ => None,
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no fd received via SCM_RIGHTS",
            )
        })
}

use crate::logging::emit::emit_log;

/// Non-Linux stub — sentinel requires Linux seccomp.
#[cfg(not(target_os = "linux"))]
fn run_supervised(
    _cli: &Cli,
    _policy: &crate::policy::schema::Policy,
    _mode: ExecutionMode,
    _command: &[String],
) -> Result<i32, Box<dyn std::error::Error>> {
    Err("sentinel requires Linux with seccomp notify support (kernel 5.5+)".into())
}

/// Map syscall names in policy rules to Linux syscall numbers.
///
/// This is the pre-fork gate: any rule whose syscall name is unknown to
/// [`syscall_name_to_number`] is a hard error here (the sentinel refuses to
/// start). Names that map are installed in the BPF router as
/// `SECCOMP_RET_USER_NOTIF`; everything else is `SECCOMP_RET_ALLOW`. Returned
/// numbers are de-duplicated, so e.g. `mknod`/`mknodat` collapsing to one
/// number on aarch64 yields a single entry.
#[cfg(target_os = "linux")]
pub fn collect_syscall_numbers(
    policy: &crate::policy::schema::Policy,
) -> Result<Vec<i64>, Box<dyn std::error::Error>> {
    let mut numbers = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for rule in &policy.rules {
        let nr = syscall_name_to_number(&rule.syscall)
            .ok_or_else(|| format!("unsupported syscall in policy: {:?}", rule.syscall))?;
        if seen.insert(nr) {
            numbers.push(nr);
        }
    }

    Ok(numbers)
}

/// Convert a syscall name to its Linux x86_64/aarch64 number.
#[cfg(target_os = "linux")]
fn syscall_name_to_number(name: &str) -> Option<i64> {
    match name {
        "connect" => Some(libc::SYS_connect),
        "execve" => Some(libc::SYS_execve),
        "openat" => Some(libc::SYS_openat),
        "bind" => Some(libc::SYS_bind),
        "socket" => Some(libc::SYS_socket),
        "ptrace" => Some(libc::SYS_ptrace),
        "mount" => Some(libc::SYS_mount),
        "execveat" => Some(libc::SYS_execveat),
        "fchmodat" => Some(libc::SYS_fchmodat),
        "setsockopt" => Some(libc::SYS_setsockopt),
        "listen" => Some(libc::SYS_listen),

        // ── Generic KILL tier: 17 dangerous syscalls ──────────────────────
        "memfd_create" => Some(libc::SYS_memfd_create),
        "io_uring_setup" => Some(libc::SYS_io_uring_setup),
        "io_uring_enter" => Some(libc::SYS_io_uring_enter),
        "io_uring_register" => Some(libc::SYS_io_uring_register),
        "personality" => Some(libc::SYS_personality),
        // `mknod` is a distinct syscall only on x86_64. On aarch64 there is
        // no SYS_mknod (referencing it would be a build error); the libc
        // mknod() wrapper invokes mknodat(2) instead, so map the name to
        // mknodat there. The de-dup in `collect_syscall_numbers` collapses
        // this against an explicit `mknodat` rule.
        #[cfg(target_arch = "x86_64")]
        "mknod" => Some(libc::SYS_mknod),
        #[cfg(not(target_arch = "x86_64"))]
        "mknod" => Some(libc::SYS_mknodat),
        "mknodat" => Some(libc::SYS_mknodat),
        "pivot_root" => Some(libc::SYS_pivot_root),
        "chroot" => Some(libc::SYS_chroot),
        "userfaultfd" => Some(libc::SYS_userfaultfd),
        "bpf" => Some(libc::SYS_bpf),
        "process_vm_readv" => Some(libc::SYS_process_vm_readv),
        "process_vm_writev" => Some(libc::SYS_process_vm_writev),
        "perf_event_open" => Some(libc::SYS_perf_event_open),
        "keyctl" => Some(libc::SYS_keyctl),
        "kexec_load" => Some(libc::SYS_kexec_load),
        // libc 0.2 omits SYS_kexec_file_load on aarch64-musl; resolve via
        // helper so it stays a DISTINCT monitored entry (not folded onto
        // kexec_load) on every target.
        "kexec_file_load" => Some(sys_kexec_file_load()),

        _ => None,
    }
}

/// Parse a log level string into a LogLevel enum value.
pub fn parse_log_level(
    s: &str,
) -> Result<crate::logging::filter::LogLevel, Box<dyn std::error::Error>> {
    use crate::logging::filter::LogLevel;
    match s.to_lowercase().as_str() {
        "trace" => Ok(LogLevel::Trace),
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(format!(
            "invalid log level: {other:?} (expected trace/debug/info/warn/error)"
        )
        .into()),
    }
}
