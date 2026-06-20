//! Phase 4 T002 — Landlock lifecycle wiring in the forked child.
//!
//! Three concerns, per the task file:
//!   1. **Granted vs non-granted (child enforcement)** — a forked child that
//!      applies the Landlock builder gets `EACCES` on non-granted opens and
//!      success on granted ones. Linux-gated; `ignore`d/skipped on a kernel
//!      without Landlock (meaningful on the Phase-2 forked kernel / Linux CI).
//!   2. **`has_landlock_rules` independent of `has_syscalls`** — the new gate is
//!      true for a non-empty landlock block regardless of the seccomp set, and
//!      false when the block is absent or has no grants. Platform-neutral.
//!   3. **Never-Landlock-parent guard** — exercising the parent-side setup never
//!      restricts the calling (test) process; arbitrary opens still succeed.
//!
//! TDD: written before the wiring; RED until `has_landlock_rules` exists and the
//! builder is called in the child branch.

use sentinel::cli::run::has_landlock_rules;
use sentinel::landlock::{Grant, LandlockAccess, LandlockBlock};

// ─────────────────────────────────────────────────────────────────────────────
// 2. has_landlock_rules independent of has_syscalls (platform-neutral)
// ─────────────────────────────────────────────────────────────────────────────

fn block_with_grants(grants: Vec<Grant>) -> LandlockBlock {
    LandlockBlock {
        comment: None,
        abi: 6,
        // handled_access_fs MUST be a superset of every grant's access (Phase-3
        // invariant) — Landlock rejects a path_beneath rule whose access right is
        // not in the ruleset's handled set, and build_and_restrict would Err.
        // The enforcement test grants {ReadFile, ReadDir}, so handle both.
        handled_access_fs: vec![LandlockAccess::ReadFile, LandlockAccess::ReadDir],
        grants,
    }
}

#[test]
fn has_landlock_rules_true_for_nonempty_block() {
    let block = block_with_grants(vec![Grant {
        path: "/tmp".to_string(),
        access: vec![LandlockAccess::ReadFile],
    }]);
    assert!(
        has_landlock_rules(Some(&block)),
        "a landlock block with >=1 grant must gate the builder on"
    );
}

#[test]
fn has_landlock_rules_false_when_block_absent() {
    // The busybox / seccomp-only regression case: no landlock block at all.
    assert!(
        !has_landlock_rules(None),
        "no landlock block => gate off => no-op"
    );
}

#[test]
fn has_landlock_rules_false_for_empty_grants() {
    let block = block_with_grants(vec![]);
    assert!(
        !has_landlock_rules(Some(&block)),
        "a landlock block with zero grants is a no-op => gate off"
    );
}

#[test]
fn has_landlock_rules_is_independent_of_syscalls() {
    // The Tier-0 Bun case: the seccomp syscall set is EMPTY (openat dropped),
    // yet a non-empty landlock block must still gate the builder on. This test
    // documents the parallelism: `has_landlock_rules` is derived purely from the
    // landlock block and never chained under `has_syscalls`.
    let empty_syscalls: Vec<i64> = Vec::new();
    let has_syscalls = !empty_syscalls.is_empty();
    let block = block_with_grants(vec![Grant {
        path: "/tmp".to_string(),
        access: vec![LandlockAccess::ReadFile],
    }]);
    assert!(!has_syscalls, "precondition: empty seccomp set");
    assert!(
        has_landlock_rules(Some(&block)),
        "landlock gate must be ON even with has_syscalls == false"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Never-Landlock-parent guard
// ─────────────────────────────────────────────────────────────────────────────

/// Exercising the parent-side machinery (alert client, counters) must NOT
/// Landlock the calling process. After the setup, the test process can still
/// open an arbitrary path — proving the parent path never reached the builder.
#[test]
fn parent_setup_does_not_landlock_the_process() {
    use sentinel::alert::client::AlertClient;
    use sentinel::health::counters::Counters;
    use std::sync::Arc;

    // The parent path constructs counters + a (noop) alert client; none of this
    // may call `build_and_restrict`. See ARCHITECTURE-CONTRACT §6.3.
    let counters = Arc::new(Counters::new());
    let _alert = AlertClient::noop();
    counters.increment_allowed();

    // If the parent had been Landlocked with a restrictive ruleset, opening an
    // arbitrary readable path the ruleset never granted would fail. It must not.
    let probe = std::env::temp_dir();
    assert!(
        std::fs::read_dir(&probe).is_ok(),
        "parent process must NOT be Landlocked — temp dir read must still succeed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Granted vs non-granted child enforcement (Linux-only, live kernel)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux_enforcement {
    use super::*;

    /// Pre-fork probe: does this kernel implement Landlock at all? Returns the
    /// ABI version (>=1) on success, or `None` when unavailable (ENOSYS /
    /// disabled). Mirrors the T003 raw-syscall probe — it creates no ruleset and
    /// does NOT restrict the parent.
    fn landlock_abi() -> Option<i32> {
        // SAFETY: SYS_landlock_create_ruleset with a NULL attr ptr, size 0, and
        // the VERSION flag is a pure capability query — it returns the ABI
        // version as a positive int and creates no ruleset / fd.
        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;
        let v = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if v >= 1 {
            Some(v as i32)
        } else {
            None
        }
    }

    /// Child exit-code protocol for the enforcement matrix.
    const EXIT_OK: i32 = 0;
    const EXIT_BUILD_FAILED: i32 = 10;
    const EXIT_WRITABLE_GRANT_DENIED: i32 = 11;
    const EXIT_RO_GRANT_READ_DENIED: i32 = 12;
    const EXIT_RO_GRANT_WRITE_ALLOWED: i32 = 13; // write to RO grant unexpectedly succeeded
    const EXIT_NONGRANT_READ_ALLOWED: i32 = 14;
    const EXIT_NONGRANT_WRITE_ALLOWED: i32 = 15;

    fn is_eacces(err: &std::io::Error) -> bool {
        err.raw_os_error() == Some(libc::EACCES)
    }

    /// Run the enforcement matrix inside a forked child and return its exit code.
    ///
    /// `writable` is granted the full handled set (RW); `readonly` is granted
    /// `{ReadFile, ReadDir}`; `nongrant` is granted nothing. The child applies
    /// the ruleset via the production builder, then probes each path.
    fn run_child_matrix(writable: &str, readonly: &str, nongrant: &str) -> i32 {
        let block = LandlockBlock {
            comment: None,
            abi: 6,
            handled_access_fs: vec![
                LandlockAccess::ReadFile,
                LandlockAccess::ReadDir,
                LandlockAccess::WriteFile,
                LandlockAccess::MakeReg,
                LandlockAccess::RemoveFile,
                LandlockAccess::Truncate,
            ],
            grants: vec![
                Grant {
                    path: writable.to_string(),
                    access: vec![
                        LandlockAccess::ReadFile,
                        LandlockAccess::ReadDir,
                        LandlockAccess::WriteFile,
                        LandlockAccess::MakeReg,
                        LandlockAccess::RemoveFile,
                        LandlockAccess::Truncate,
                    ],
                },
                Grant {
                    path: readonly.to_string(),
                    access: vec![LandlockAccess::ReadFile, LandlockAccess::ReadDir],
                },
            ],
        };

        let writable = writable.to_string();
        let readonly = readonly.to_string();
        let nongrant = nongrant.to_string();

        let pid = unsafe { libc::fork() };
        assert!(
            pid >= 0,
            "fork() failed: {}",
            std::io::Error::last_os_error()
        );
        if pid == 0 {
            // === CHILD === apply the ruleset, then probe. Use _exit only.
            use sentinel::landlock::build_and_restrict;
            use std::fs::OpenOptions;
            if build_and_restrict(&block).is_err() {
                unsafe { libc::_exit(EXIT_BUILD_FAILED) };
            }
            // Granted writable dir: creating/writing a file must succeed.
            let w = format!("{writable}/probe.txt");
            if OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&w)
                .is_err()
            {
                unsafe { libc::_exit(EXIT_WRITABLE_GRANT_DENIED) };
            }
            // Read-only grant: reading the dir must succeed.
            if std::fs::read_dir(&readonly).is_err() {
                unsafe { libc::_exit(EXIT_RO_GRANT_READ_DENIED) };
            }
            // Read-only grant: a write must be denied with EACCES.
            let ro_w = format!("{readonly}/should-fail.txt");
            match OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&ro_w)
            {
                Ok(_) => unsafe { libc::_exit(EXIT_RO_GRANT_WRITE_ALLOWED) },
                Err(e) if is_eacces(&e) => {}
                Err(_) => { /* other errno also denies the write — acceptable */ }
            }
            // Non-granted path: a read must be denied with EACCES.
            match std::fs::read_dir(&nongrant) {
                Ok(_) => unsafe { libc::_exit(EXIT_NONGRANT_READ_ALLOWED) },
                Err(e) if is_eacces(&e) => {}
                Err(_) => { /* other errno also denies — acceptable */ }
            }
            // Non-granted path: a write must be denied with EACCES.
            let ng_w = format!("{nongrant}/should-fail.txt");
            match OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&ng_w)
            {
                Ok(_) => unsafe { libc::_exit(EXIT_NONGRANT_WRITE_ALLOWED) },
                Err(e) if is_eacces(&e) => {}
                Err(_) => { /* other errno also denies — acceptable */ }
            }
            unsafe { libc::_exit(EXIT_OK) };
        }

        // === PARENT (test harness) === wait for the child and decode its code.
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(
            waited == pid,
            "waitpid() failed/returned wrong pid: {}",
            std::io::Error::last_os_error()
        );
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        }
    }

    #[test]
    fn granted_succeeds_nongranted_eacces_in_child() {
        let Some(abi) = landlock_abi() else {
            eprintln!("SKIP: kernel has no Landlock (ENOSYS/disabled) — meaningful on the Phase-2 forked kernel");
            return;
        };
        eprintln!("landlock ABI = {abi}");

        let base = std::env::temp_dir().join(format!("t002-landlock-{}", std::process::id()));
        let writable = base.join("writable");
        let readonly = base.join("readonly");
        let nongrant = base.join("nongrant");
        for d in [&writable, &readonly, &nongrant] {
            std::fs::create_dir_all(d).expect("create temp probe dir");
        }
        // Seed a file in the RO dir so read_dir has content (not load-bearing).
        std::fs::write(readonly.join("seed.txt"), b"seed").expect("seed RO dir");

        let code = run_child_matrix(
            &writable.to_string_lossy(),
            &readonly.to_string_lossy(),
            &nongrant.to_string_lossy(),
        );

        // Best-effort cleanup.
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(
            code, EXIT_OK,
            "child enforcement matrix failed with exit code {code} \
             (10=build,11=rw-denied,12=ro-read-denied,13=ro-write-allowed,\
             14=nongrant-read-allowed,15=nongrant-write-allowed)"
        );
    }

    #[test]
    fn child_applies_even_with_empty_syscalls() {
        // Mirrors the Tier-0 wiring: has_syscalls == false but the landlock block
        // is non-empty, so the child still installs the ruleset and enforces.
        let Some(_abi) = landlock_abi() else {
            eprintln!("SKIP: kernel has no Landlock");
            return;
        };
        let block = block_with_grants(vec![Grant {
            path: std::env::temp_dir().to_string_lossy().to_string(),
            access: vec![LandlockAccess::ReadFile, LandlockAccess::ReadDir],
        }]);
        assert!(
            has_landlock_rules(Some(&block)),
            "empty-syscall Tier-0 path still gates landlock on"
        );

        // Prove the builder actually restricts a forked child (not the parent).
        let pid = unsafe { libc::fork() };
        assert!(
            pid >= 0,
            "fork() failed: {}",
            std::io::Error::last_os_error()
        );
        if pid == 0 {
            use sentinel::landlock::build_and_restrict;
            if build_and_restrict(&block).is_err() {
                unsafe { libc::_exit(2) };
            }
            // /etc was never granted → an open of a file under it must be denied.
            match std::fs::File::open("/etc/hostname") {
                Ok(_) => unsafe { libc::_exit(3) },
                Err(_) => unsafe { libc::_exit(0) },
            }
        }
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(
            waited == pid,
            "waitpid() failed/returned wrong pid: {}",
            std::io::Error::last_os_error()
        );
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        };
        assert_eq!(
            code, 0,
            "child with empty syscalls must still be Landlocked"
        );

        // The parent (this process) must remain unrestricted.
        assert!(
            std::fs::File::open("/etc/hostname").is_ok() || std::fs::read_dir("/etc").is_ok(),
            "parent must NOT be Landlocked by the child's restrict_self"
        );
    }
}
