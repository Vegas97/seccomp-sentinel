//! Execution mode — enforce vs dry-run behavior.
//!
//! In dry-run mode, deny and kill actions are downgraded to log actions,
//! allowing the policy to be tested without blocking syscalls.

use super::schema::Action;
use std::fmt;

/// Execution mode for the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Normal enforcement — actions are applied as written.
    Enforce,
    /// Dry-run mode — deny/kill become log, allow/log unchanged.
    DryRun,
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enforce => write!(f, "enforce"),
            Self::DryRun => write!(f, "dry-run"),
        }
    }
}

/// Apply execution mode to an action.
///
/// In `Enforce` mode, the action is returned unchanged.
/// In `DryRun` mode, `Deny` and `Kill` are downgraded to `Log`.
pub fn apply_mode(mode: ExecutionMode, action: Action) -> Action {
    match mode {
        ExecutionMode::Enforce => action,
        ExecutionMode::DryRun => match action {
            Action::Deny | Action::Kill => Action::Log,
            other => other,
        },
    }
}
