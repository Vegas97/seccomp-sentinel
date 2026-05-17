# Security Policy

## Reporting Security Issues

If you discover a security vulnerability in seccomp-sentinel, please report it
responsibly:

1. **Preferred:** Use [GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability) to report privately.
2. **Alternative:** Email maintainers directly.

Do not include exploit details in public issues.

## Threat Model

seccomp-sentinel intercepts syscalls via `SECCOMP_RET_USER_NOTIF` and enforces
policy decisions from userspace. It is designed to run as PID 1 inside a
lightweight VM (e.g., libkrun), supervising a single untrusted workload.

**What sentinel protects against:**
- Unauthorized network connections (connect, bind)
- Unauthorized binary execution (execve)
- Unauthorized filesystem access (openat, mount)
- Process debugging escape attempts (ptrace targeting PID 1)
- Dangerous socket creation (raw sockets, packet sockets)

**What sentinel does NOT protect against:**
- Kernel exploits that bypass seccomp entirely
- Attacks on syscalls not in the 7 monitored set
- Attacks that do not require syscalls (e.g., Spectre, Rowhammer)

## Known Limitations (v0.1.0)

These are architectural limitations that are documented, accepted, and
tracked for future releases.

### Handler Inspection Gaps

1. **`mount` handler matches target path only.** Source device, filesystem type,
   and mount flags are not inspected. Policy cannot distinguish `mount -t proc`
   from `mount -t ext4`. All mount decisions are based on the target path.

2. **`openat` handler does not inspect flags.** `O_RDONLY` and
   `O_WRONLY|O_CREAT|O_TRUNC` receive the same policy treatment. Policy cannot
   distinguish read from write access.

3. **`ptrace` handler only blocks PID 1 targets.** The ptrace request type
   (PTRACE_ATTACH vs PTRACE_POKETEXT vs PTRACE_CONT) is not inspected. Policy
   cannot distinguish benign ptrace operations from dangerous ones.

4. **`socket` handler does not inspect the protocol field.** `IPPROTO_TCP` and
   `IPPROTO_RAW` are not distinguished. Policy matches on domain + type only.

5. **`execve` handler matches pathname only.** Command-line arguments (argv) are
   not inspected. Policy cannot deny `sh -c "malicious_command"` based on the
   `-c` argument — only the pathname `/bin/sh` is evaluated.

### Operational Limitations

6. **No policy hot-reload.** Changing the policy requires restarting sentinel,
   which terminates the supervised child process. Planned for v1.1 via SIGHUP.

7. **No graceful drain on shutdown.** In-flight notifications are abandoned when
   sentinel receives SIGTERM. The kernel eventually times out, but supervised
   processes may hang briefly.

8. **Single-threaded supervisor.** Blocking operations (e.g., `readlink` for
   relative path resolution in the openat handler) stall all notification
   processing. Under high syscall load, this creates a latency bottleneck.

9. **Health endpoint has no authentication.** The `/health` HTTP endpoint is
   accessible to the supervised process. A compromised workload could probe it
   to discover monitoring or DoS the health server.

### Security Model Limitations

10. **Path-only binary matching.** The execve handler matches on the filesystem
    path, not on a binary hash or signature. A compromised binary at an allowed
    path (e.g., `/usr/local/bin/bun`) is invisible to sentinel.

11. **AF_UNIX sockaddr path not capped at 108 bytes.** The kernel's
    `struct sockaddr_un` limits `sun_path` to 108 bytes, but the sockaddr
    parser does not enforce this limit. Pathological inputs could produce
    oversized path strings for policy matching.

## TOCTOU Mitigation

Sentinel implements a two-phase TOCTOU (time-of-check-to-time-of-use)
mitigation using `SECCOMP_IOCTL_NOTIF_ID_VALID` and `pidfd_open`:

1. **Pre-handler check:** Rejects stale notifications before reading memory
   (optimization to avoid wasted work).
2. **Post-handler check:** Validates notification is still active AFTER reading
   process memory and BEFORE sending the response (security-critical gate per
   kernel docs).

On kernels >= 5.6, `pidfd_open()` is used to pin process identity and prevent
PID recycling between checks.
