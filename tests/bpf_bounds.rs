//! Tests for BPF program builder bounds checking.
//!
//! Tier 1 (pure logic): BPF program construction — runs on macOS + Linux.

use sentinel::seccomp::filter::build_bpf_program;

/// 256+ syscalls should return Err, not panic via assert.
#[test]
fn too_many_syscalls_returns_error() {
    let syscalls: Vec<i64> = (0..256).collect();
    let result = build_bpf_program(&syscalls);
    assert!(result.is_err(), "256 syscalls should return Err, not panic");
}

/// Exactly 255 syscalls should succeed.
#[test]
fn max_syscalls_accepted() {
    let syscalls: Vec<i64> = (0..255).collect();
    let result = build_bpf_program(&syscalls);
    assert!(result.is_ok(), "255 syscalls should succeed");
    let program = result.unwrap();
    // N=255, expected: 255 + 6 = 261 instructions
    assert_eq!(program.len(), 261);
}

/// Zero syscalls should produce a valid minimal BPF program.
#[test]
fn empty_syscalls_accepted() {
    let result = build_bpf_program(&[]);
    assert!(result.is_ok(), "empty syscalls should succeed");
    let program = result.unwrap();
    assert_eq!(program.len(), 6);
}

/// 300 syscalls returns a clear error (not panic, not truncation).
#[test]
fn large_syscall_list_returns_error_with_message() {
    let syscalls: Vec<i64> = (0..300).collect();
    let result = build_bpf_program(&syscalls);
    let err = result.unwrap_err();
    assert!(
        err.contains("too many syscalls"),
        "error should mention limit, got: {err}"
    );
}
