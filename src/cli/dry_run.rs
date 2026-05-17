//! Dry-run mode — `sentinel dry-run --policy PATH -- CMD`.
//!
//! Reuses the main execution flow from [`super::run`] but passes
//! [`ExecutionMode::DryRun`] to the supervisor, which downgrades
//! deny/kill actions to log-only.

// Dry-run is handled by `run::run()` with `ExecutionMode::DryRun`.
// This module exists for future dry-run-specific logic (e.g. summary output).
