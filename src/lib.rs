//! seccomp-sentinel library crate.
//!
//! Production code (this crate) contains zero `unwrap()`, `expect()`, `panic!()`,
//! or `unreachable!()` calls. All error paths use graceful `Result` returns or
//! `_exit()` in post-fork child contexts.

pub mod alert;
pub mod cli;
pub mod handlers;
pub mod health;
pub mod inspect;
pub mod landlock;
pub mod logging;
pub mod policy;
pub mod seccomp;
pub mod supervisor;
