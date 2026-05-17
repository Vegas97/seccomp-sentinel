//! Tier 1 CLI argument parsing tests — run on macOS + Linux.

use clap::Parser;
use sentinel::cli::args::{Cli, Command};

#[test]
fn parse_run_with_policy_and_command() {
    let cli = Cli::try_parse_from(["sentinel", "--policy", "p.yaml", "--", "/bin/sh"]).unwrap();
    assert_eq!(cli.policy.to_str().unwrap(), "p.yaml");
    assert!(cli.command.is_none());
    assert_eq!(cli.run_command, vec!["/bin/sh"]);
}

#[test]
fn parse_check_subcommand() {
    let cli = Cli::try_parse_from(["sentinel", "--policy", "p.yaml", "check"]).unwrap();
    assert!(matches!(cli.command, Some(Command::Check)));
}

#[test]
fn missing_policy_is_error() {
    let result = Cli::try_parse_from(["sentinel", "--", "/bin/sh"]);
    assert!(result.is_err());
}

#[test]
fn health_port_zero_accepted() {
    let cli = Cli::try_parse_from([
        "sentinel",
        "--policy",
        "p.yaml",
        "--health-port",
        "0",
        "--",
        "/bin/sh",
    ])
    .unwrap();
    assert_eq!(cli.health_port, 0);
}

#[test]
fn alert_url_before_dryrun_is_parsed() {
    let cli = Cli::try_parse_from([
        "sentinel",
        "--policy",
        "p.yaml",
        "--alert-url",
        "http://localhost:4000/alerts",
        "dry-run",
        "--",
        "/bin/sh",
    ])
    .unwrap();
    assert!(matches!(cli.command, Some(Command::DryRun { .. })));
    assert_eq!(
        cli.alert_url.as_deref(),
        Some("http://localhost:4000/alerts")
    );
}

#[test]
fn alert_url_after_dryrun_is_swallowed() {
    // When --alert-url appears after dry-run, clap's trailing_var_arg
    // swallows it into the command vec. This is the bug that CLI
    // guardrails in main.rs catch at runtime.
    let cli = Cli::try_parse_from([
        "sentinel",
        "--policy",
        "p.yaml",
        "dry-run",
        "--alert-url",
        "http://localhost:4000/alerts",
        "--",
        "/bin/sh",
    ])
    .unwrap();
    assert!(
        cli.alert_url.is_none(),
        "alert_url should be None when placed after dry-run"
    );
    // The flag ends up in the DryRun command vec
    if let Some(Command::DryRun { ref command }) = cli.command {
        assert!(
            command.iter().any(|a| a == "--alert-url"),
            "misplaced --alert-url should be in DryRun.command"
        );
    }
}

#[test]
fn alert_mode_default_is_violations() {
    let cli = Cli::try_parse_from(["sentinel", "--policy", "p.yaml", "--", "/bin/sh"]).unwrap();
    assert_eq!(cli.alert_mode, "violations");
}

#[test]
fn alert_mode_all_accepted() {
    let cli = Cli::try_parse_from([
        "sentinel",
        "--policy",
        "p.yaml",
        "--alert-mode",
        "all",
        "--",
        "/bin/sh",
    ])
    .unwrap();
    assert_eq!(cli.alert_mode, "all");
}

#[test]
fn alert_mode_off_accepted() {
    let cli = Cli::try_parse_from([
        "sentinel",
        "--policy",
        "p.yaml",
        "--alert-mode",
        "off",
        "--",
        "/bin/sh",
    ])
    .unwrap();
    assert_eq!(cli.alert_mode, "off");
}
