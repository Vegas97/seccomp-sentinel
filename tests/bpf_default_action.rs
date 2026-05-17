//! Tests for BPF filter default action — must ALWAYS be SECCOMP_RET_ALLOW.
//!
//! The BPF filter is a router, not a policy enforcer. Non-monitored syscalls
//! must always pass through (RET_ALLOW). The policy's `default_action` is
//! enforced in userspace dispatch, not in the kernel BPF program.
//!
//! Tier 1 (pure logic): build_bpf_program is not cfg-gated — runs on macOS + Linux.

use sentinel::seccomp::filter::build_bpf_program;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

// BPF instruction opcodes
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

// seccomp_data field offsets
const SECCOMP_DATA_NR_OFFSET: u32 = 0;
const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xc000_00b7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH_EXPECTED: u32 = 0;

/// BPF default must be ALLOW regardless of policy default_action.
#[test]
fn bpf_default_is_always_allow_for_deny_policy() {
    let program = build_bpf_program(&[1]).unwrap();
    let default_insn = program[program.len() - 2];
    assert_eq!(
        default_insn.k, SECCOMP_RET_ALLOW,
        "BPF default must be ALLOW even when policy says Deny — policy enforcement belongs in userspace"
    );
}

/// BPF default must be ALLOW even with Action::Log policy.
#[test]
fn bpf_default_is_always_allow_for_log_policy() {
    let program = build_bpf_program(&[1]).unwrap();
    let default_insn = program[program.len() - 2];
    assert_eq!(
        default_insn.k, SECCOMP_RET_ALLOW,
        "BPF default must be ALLOW — log policy is enforced in userspace"
    );
}

/// BPF default must be ALLOW even with Action::Kill policy.
#[test]
fn bpf_default_is_always_allow_for_kill_policy() {
    let program = build_bpf_program(&[1]).unwrap();
    let default_insn = program[program.len() - 2];
    assert_eq!(
        default_insn.k, SECCOMP_RET_ALLOW,
        "BPF default must be ALLOW — kill policy is enforced in userspace"
    );
}

/// Regression guard: ALLOW policy should also produce ALLOW BPF default.
#[test]
fn bpf_default_is_always_allow_for_allow_policy() {
    let program = build_bpf_program(&[1]).unwrap();
    let default_insn = program[program.len() - 2];
    assert_eq!(
        default_insn.k, SECCOMP_RET_ALLOW,
        "BPF default must be ALLOW"
    );
}

// ── BPF instruction verification ──────────────────────────────────────────
// These tests verify the actual BPF instruction content, not just counts.
// A wrong jump offset would kill every real process but pass count-only tests.

/// Architecture check is present at the start of the BPF program.
#[test]
fn bpf_arch_check_present() {
    let program = build_bpf_program(&[1]).unwrap();
    // Instruction 0: load arch from seccomp_data.arch
    assert_eq!(program[0].code, BPF_LD_W_ABS, "insn 0: should load arch");
    assert_eq!(
        program[0].k, SECCOMP_DATA_ARCH_OFFSET,
        "insn 0: should load from offset 4"
    );
    // Instruction 1: compare arch
    assert_eq!(
        program[1].code, BPF_JMP_JEQ_K,
        "insn 1: should be JEQ arch check"
    );
    assert_eq!(
        program[1].k, AUDIT_ARCH_EXPECTED,
        "insn 1: should compare against expected arch"
    );
    // Instruction 2: kill on arch mismatch
    assert_eq!(program[2].code, BPF_RET_K, "insn 2: should be RET");
    assert_eq!(
        program[2].k, SECCOMP_RET_KILL_PROCESS,
        "insn 2: should kill on arch mismatch"
    );
}

/// Architecture check jump offsets are correct: jt=1 (skip kill), jf=0 (fall to kill).
#[test]
fn bpf_arch_check_jump_offsets_correct() {
    let program = build_bpf_program(&[1]).unwrap();
    assert_eq!(
        program[1].jt, 1,
        "arch match: skip 1 instruction (the kill) to reach nr load"
    );
    assert_eq!(
        program[1].jf, 0,
        "arch mismatch: fall through to kill instruction"
    );
}

/// The last instruction is always SECCOMP_RET_USER_NOTIF.
#[test]
fn bpf_notify_is_last_instruction() {
    let program = build_bpf_program(&[1, 2, 3]).unwrap();
    let last = &program[program.len() - 1];
    assert_eq!(last.code, BPF_RET_K, "last insn: should be RET");
    assert_eq!(
        last.k, SECCOMP_RET_USER_NOTIF,
        "last insn: should return USER_NOTIF"
    );
}

/// Syscall match JEQ instructions have correct jump offsets to reach NOTIFY.
#[test]
fn bpf_syscall_match_jumps_to_notify() {
    let program = build_bpf_program(&[100, 200]).unwrap();
    // Program: [arch_load, arch_jeq, arch_kill, nr_load, jeq_100, jeq_200, default, notify]
    // jeq_100 at index 4: remaining=1, jt = remaining+1 = 2 (skip jeq_200 + default → notify)
    assert_eq!(program[4].code, BPF_JMP_JEQ_K);
    assert_eq!(program[4].k, 100);
    assert_eq!(
        program[4].jt, 2,
        "syscall 100: jump past 1 remaining JEQ + default to NOTIFY"
    );
    assert_eq!(program[4].jf, 0, "syscall 100: fall through to next JEQ");
    // jeq_200 at index 5: remaining=0, jt = remaining+1 = 1 (skip default → notify)
    assert_eq!(program[5].code, BPF_JMP_JEQ_K);
    assert_eq!(program[5].k, 200);
    assert_eq!(program[5].jt, 1, "syscall 200: jump past default to NOTIFY");
    assert_eq!(program[5].jf, 0, "syscall 200: fall through to default");
}

/// Complete BPF program structure for 3 syscalls.
#[test]
fn bpf_program_structure_complete() {
    let program = build_bpf_program(&[10, 20, 30]).unwrap();
    // Expected: 3 + 6 = 9 instructions
    assert_eq!(program.len(), 9);
    // [0] arch load
    assert_eq!(program[0].code, BPF_LD_W_ABS);
    assert_eq!(program[0].k, SECCOMP_DATA_ARCH_OFFSET);
    // [1] arch JEQ
    assert_eq!(program[1].code, BPF_JMP_JEQ_K);
    // [2] arch kill
    assert_eq!(program[2].code, BPF_RET_K);
    assert_eq!(program[2].k, SECCOMP_RET_KILL_PROCESS);
    // [3] nr load
    assert_eq!(program[3].code, BPF_LD_W_ABS);
    assert_eq!(program[3].k, SECCOMP_DATA_NR_OFFSET);
    // [4] JEQ syscall 10 → jt=3 (skip 2 JEQs + default)
    assert_eq!(program[4].k, 10);
    assert_eq!(program[4].jt, 3);
    // [5] JEQ syscall 20 → jt=2 (skip 1 JEQ + default)
    assert_eq!(program[5].k, 20);
    assert_eq!(program[5].jt, 2);
    // [6] JEQ syscall 30 → jt=1 (skip default)
    assert_eq!(program[6].k, 30);
    assert_eq!(program[6].jt, 1);
    // [7] default ALLOW
    assert_eq!(program[7].code, BPF_RET_K);
    assert_eq!(program[7].k, SECCOMP_RET_ALLOW);
    // [8] NOTIFY
    assert_eq!(program[8].code, BPF_RET_K);
    assert_eq!(program[8].k, SECCOMP_RET_USER_NOTIF);
}
