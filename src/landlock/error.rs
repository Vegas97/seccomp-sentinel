//! Error type for the Landlock module.
//!
//! Plain enum + manual `Display`/`Error` impls, mirroring the crate convention
//! (`handlers::HandlerError`). The crate-wide no-panic invariant requires every
//! fallible Landlock call to map into this type — never `unwrap`/`expect`.

use std::fmt;

/// Errors raised while building or applying a Landlock ruleset.
///
/// On the Linux path the `landlock` crate's fallible calls (`handle_access`,
/// `create`, `add_rules`, `restrict_self`) all return `RulesetError`; those are
/// carried as a string in [`LandlockError::Ruleset`] so this enum stays
/// platform-neutral (the `landlock` crate is not a dependency on non-Linux
/// hosts). The remaining variants cover the explicit `prctl`/guard/stub paths.
#[derive(Debug)]
pub enum LandlockError {
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1, ..)` returned a non-zero / negative status.
    NoNewPrivs(std::io::Error),
    /// A `landlock` crate ruleset operation failed (`RulesetError`).
    ///
    /// This includes the genuine fail-closed case where `restrict_self()`
    /// returns `Err(RestrictSelfError::RestrictSelfCall)` — the kernel reported
    /// Landlock as available but the syscall itself failed.
    Ruleset(String),
    /// `restrict_self()` returned `Ok(NotEnforced)` while the kernel reported
    /// Landlock as `Available` — a should-not-happen divergence. The pre-fork
    /// probe already decided INSTALL, so the child reaching this is a guard
    /// violation, treated as a hard error (fail-closed).
    UnexpectedNotEnforced,
    /// Landlock enforcement was requested on a platform without kernel support
    /// at compile time (the non-Linux stub). Never reached in production, which
    /// only invokes the builder inside the Linux-only forked child.
    Unsupported,
}

impl fmt::Display for LandlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNewPrivs(e) => write!(f, "prctl(PR_SET_NO_NEW_PRIVS) failed: {e}"),
            Self::Ruleset(msg) => write!(f, "landlock ruleset operation failed: {msg}"),
            Self::UnexpectedNotEnforced => write!(
                f,
                "landlock reported NotEnforced while available — divergence guard (fail-closed)"
            ),
            Self::Unsupported => {
                write!(f, "landlock enforcement is not supported on this platform")
            }
        }
    }
}

impl std::error::Error for LandlockError {}
