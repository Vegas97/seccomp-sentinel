//! CLI argument definitions using clap derive.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Lightweight seccomp notify enforcement daemon.
#[derive(Debug, Parser)]
#[command(name = "sentinel", version, about)]
pub struct Cli {
    /// Path to the policy file (YAML or JSON).
    #[arg(long, required = true)]
    pub policy: PathBuf,

    /// URL for HTTP alert output (e.g. http://localhost:8080/alerts).
    #[arg(long)]
    pub alert_url: Option<String>,

    /// Port for the health HTTP endpoint.
    #[arg(long, default_value_t = 9999)]
    pub health_port: u16,

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "info")]
    pub log_level: String,

    /// Maximum number of alerts per batch.
    #[arg(long)]
    pub alert_batch_size: Option<usize>,

    /// Maximum alert queue size before dropping oldest.
    #[arg(long)]
    pub alert_queue_size: Option<usize>,

    /// Alert dispatch mode: which events to POST to --alert-url.
    /// "violations" (default): deny/kill verdicts only.
    /// "all": every policy evaluation.
    /// "off": no alerts.
    #[arg(long, default_value = "violations")]
    pub alert_mode: String,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Command to run under supervision (after --).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub run_command: Vec<String>,
}

/// Available subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Validate a policy file without starting supervision.
    Check,
    /// Run supervision in dry-run mode (log-only, no blocking).
    DryRun {
        /// Command and arguments to execute.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
}
