//! Tests for PID bounds validation on u32→i32 casts.
//!
//! Tier 1 (pure logic): runs on macOS + Linux.

use sentinel::cli::run::validate_pid;

#[test]
fn pid_within_i32_range_accepted() {
    assert_eq!(validate_pid(12345), Ok(12345));
}

#[test]
fn pid_at_i32_max_accepted() {
    assert_eq!(validate_pid(i32::MAX as u32), Ok(i32::MAX));
}

#[test]
fn pid_above_i32_max_rejected() {
    assert!(validate_pid(i32::MAX as u32 + 1).is_err());
}

#[test]
fn pid_at_u32_max_rejected() {
    assert!(validate_pid(u32::MAX).is_err());
}
