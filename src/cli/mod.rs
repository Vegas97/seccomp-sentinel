//! CLI interface for the sentinel daemon.
//!
//! Provides argument parsing, main execution flow, policy checking,
//! and dry-run mode via clap derive.

pub mod args;
pub mod check;
pub mod dry_run;
pub mod run;
