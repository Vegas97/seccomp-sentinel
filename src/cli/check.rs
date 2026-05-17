//! Policy validation subcommand — `sentinel check --policy PATH`.
//!
//! Loads and validates the policy file, printing the result and
//! exiting with 0 (valid) or 1 (invalid).

use crate::policy::parser::load_policy;
use crate::policy::validator::validate_policy;
use std::path::Path;

/// Validate a policy file and print the result.
///
/// Returns 0 if valid, 1 if invalid or unreadable.
pub fn check(policy_path: &Path) -> i32 {
    let policy = match load_policy(policy_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("sentinel check: error loading policy: {e}");
            return 1;
        }
    };

    match validate_policy(&policy) {
        Ok(()) => {
            let count = policy.rules.len();
            println!("Policy valid: {count} rules loaded");
            0
        }
        Err(e) => {
            eprintln!("sentinel check: validation error: {e}");
            1
        }
    }
}
