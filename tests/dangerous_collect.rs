//! The 17 dangerous syscalls must be recognized by `collect_syscall_numbers`
//! (no pre-fork hard fail) and routed through the BPF filter as
//! `SECCOMP_RET_USER_NOTIF` — NOT left to the `SECCOMP_RET_ALLOW` default.
//!
//! `collect_syscall_numbers` is `#[cfg(target_os = "linux")]`, so this whole
//! binary is Linux-only (Tier 2 — pure logic but Linux syscall numbers).

#![cfg(target_os = "linux")]

use sentinel::cli::run::collect_syscall_numbers;
use sentinel::policy::parser::load_policy;
use sentinel::seccomp::filter::build_bpf_program;

const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// Every dangerous-tier name maps to a syscall number — `collect_syscall_numbers`
/// must NOT hard-fail with "unsupported syscall in policy".
#[test]
fn dangerous_tier_policy_collects_without_pre_fork_failure() {
    let policy = load_policy(&fixture("dangerous-kill-tier.yaml"))
        .expect("dangerous-kill-tier.yaml must parse + validate");
    let numbers =
        collect_syscall_numbers(&policy).expect("all 17 dangerous names must map to a number");

    // 17 names listed. `mknod` is a distinct syscall only on x86_64; on
    // aarch64 it folds onto `mknodat`, so the de-duped set is 16 there.
    let expected = if cfg!(target_arch = "x86_64") { 17 } else { 16 };
    assert_eq!(
        numbers.len(),
        expected,
        "expected {expected} distinct dangerous syscall numbers, got {numbers:?}"
    );
    assert!(
        numbers.iter().all(|&n| n >= 0),
        "syscall numbers must be valid, got {numbers:?}"
    );
}

/// The collected numbers are wired as USER_NOTIF in the BPF router, not left
/// to the ALLOW default — i.e. they are actually monitored.
#[test]
fn dangerous_tier_syscalls_are_user_notif_monitored() {
    let policy = load_policy(&fixture("dangerous-kill-tier.yaml")).unwrap();
    let numbers = collect_syscall_numbers(&policy).unwrap();
    let prog = build_bpf_program(&numbers).expect("BPF program must build (N well under 255)");

    // Router tail: [.. , default=ALLOW, NOTIFY].
    let notify = &prog[prog.len() - 1];
    let default = &prog[prog.len() - 2];
    assert_eq!(notify.code, BPF_RET_K);
    assert_eq!(
        notify.k, SECCOMP_RET_USER_NOTIF,
        "last instruction must return USER_NOTIF"
    );
    assert_eq!(default.code, BPF_RET_K);
    assert_eq!(
        default.k, SECCOMP_RET_ALLOW,
        "non-monitored syscalls still pass (ALLOW default)"
    );

    // Each dangerous syscall has a JEQ that diverts it AWAY from the ALLOW
    // default and into the USER_NOTIF return.
    for &nr in &numbers {
        let has_jeq = prog
            .iter()
            .any(|insn| insn.code == BPF_JMP_JEQ_K && insn.k == nr as u32);
        assert!(
            has_jeq,
            "syscall {nr} must have a JEQ→NOTIFY arm (monitored, not ALLOWed)"
        );
    }
}
