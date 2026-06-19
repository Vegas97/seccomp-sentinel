# B-2 — Concurrent-Draining Worker Pool (PARKED, opt-in — NOT the openat crash fix)

> **This branch parks an experiment so the Landlock (Tier-1) work can start from a
> clean known-good base.** It is preserved here, off the critical path, and must
> not be relied on as a fix.

## What this is

An opt-in concurrent worker pool for the seccomp-sentinel supervisor. Instead of
the single serial loop that drains seccomp `USER_NOTIF` notifications one at a
time, B-2 spawns N workers that drain them in parallel.

- **Gate:** the `HIVE_SENTINEL_WORKERS` environment variable.
  - unset or `1` → today's **proven serial path** (byte-identical behavior).
  - `>= 2` → the new worker pool (parsed value clamped to a small max).
- **Default behavior is unchanged** — the pool is dormant unless explicitly enabled.

Touches: `src/cli/run.rs`, `src/supervisor/{event_loop,mod,responder}.rs`,
`src/supervisor/worker_pool.rs` (new), `tests/{dangerous_kill_tier,dispatch,worker_pool}.rs`.

## Status: green, but PROVEN not to fix the crash

B-2 was implemented, tested green, and verified active (`num_workers=4`). It was an
attempt to fix the real-Bun `openat` cold-start crash by draining notifications
faster than Bun's short-lived module-resolver worker threads expire.

**It does not work — and structurally cannot.** The root cause is not supervisor
throughput; it is the seccomp-unotify **round-trip itself**. A Bun worker issues
`openat`, blocks in the notify round-trip (~0.5 ms), and is recycled in ~0.1 ms —
faster than any supervisor can answer, serial or concurrent. The kernel then
reports the notification expired and the sentinel must fail-closed (`EPERM`),
aborting Bun.

The crash reproduced across **6 live configurations**, including an all-allow
policy with concurrent draining active. See `ARCHITECTURE-CONTRACT.md` §2
("Proof that supervisor-side fixes can't work — do NOT re-attempt") in the Hive
`plan-landlock-openat-enforcement` plan.

## The actual fix (why this is parked, not merged)

- **Tier-0** — drop `openat` from the seccomp monitored set → the kernel
  `SECCOMP_RET_ALLOW`s it directly, no round-trip, Bun boots. (Shipped.)
- **Tier-1** — Landlock: confine `openat` paths **in-kernel** with no userspace
  round-trip. (The sentinel Landlock module — the work this branch was parked to
  make room for.)

## How to resume / evaluate

Kept as **no-regression** material. If concurrent draining is ever wanted for
*other* high-syscall-rate paths (e.g. busybox infra VMs that still monitor several
syscalls), branch from here, re-validate against the then-current supervisor, and
prove a measured need first.

**INVARIANT:** never reintroduce `openat` to the seccomp `USER_NOTIF` set — that
is the absolute plan invariant and the source of the crash.
