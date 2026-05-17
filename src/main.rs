//! sentinel — lightweight seccomp notify enforcement daemon.

use clap::Parser;
use sentinel::alert::AlertMode;
use sentinel::cli::args::{Cli, Command};
use sentinel::cli::run::run;
use sentinel::policy::mode::ExecutionMode;

/// Sentinel flags that must appear before any subcommand.
///
/// If these end up inside `DryRun.command` or `run_command`, the user
/// misordered their arguments and sentinel would silently ignore the flag.
const SENTINEL_FLAGS: &[&str] = &[
    "--alert-url",
    "--health-port",
    "--log-level",
    "--alert-batch-size",
    "--alert-queue-size",
    "--alert-mode",
];

fn main() {
    let cli = Cli::parse();

    // Validate --alert-mode value
    if AlertMode::from_str_opt(&cli.alert_mode).is_none() {
        eprintln!(
            "sentinel: error: invalid --alert-mode '{}' — expected: violations, all, off",
            cli.alert_mode
        );
        std::process::exit(1);
    }

    // Guard against flags swallowed by trailing_var_arg
    if let Some(Command::DryRun { ref command }) = cli.command {
        if let Some(flag) = find_misplaced_flag(command) {
            eprintln!(
                "sentinel: error: '{flag}' must appear BEFORE 'dry-run'\n\
                 \n\
                 correct:  sentinel {flag} <value> --policy <path> dry-run -- <command>\n\
                 got:      sentinel dry-run ... {flag} ...\n\
                 \n\
                 All sentinel flags must come before the subcommand."
            );
            std::process::exit(1);
        }
    }
    if let Some(flag) = find_misplaced_flag(&cli.run_command) {
        eprintln!(
            "sentinel: error: '{flag}' appeared after '--' and was not parsed\n\
             \n\
             correct:  sentinel {flag} <value> --policy <path> -- <command>\n\
             got:      sentinel --policy <path> -- ... {flag} ...\n\
             \n\
             All sentinel flags must come before '--'."
        );
        std::process::exit(1);
    }

    let exit_code = match &cli.command {
        Some(Command::Check) => sentinel::cli::check::check(&cli.policy),
        Some(Command::DryRun { .. }) => match run(&cli, ExecutionMode::DryRun) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("sentinel: error: {e}");
                1
            }
        },
        None => {
            if cli.run_command.is_empty() {
                eprintln!("sentinel: error: no command specified — use: sentinel --policy P -- CMD [ARGS...]");
                1
            } else {
                match run(&cli, ExecutionMode::Enforce) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("sentinel: error: {e}");
                        1
                    }
                }
            }
        }
    };

    std::process::exit(exit_code);
}

/// Check if any sentinel flags appear in a command vector (where they'd be
/// silently ignored by clap's trailing_var_arg).
fn find_misplaced_flag(args: &[String]) -> Option<&'static str> {
    for arg in args {
        for &flag in SENTINEL_FLAGS {
            if arg == flag || arg.starts_with(&format!("{flag}=")) {
                return Some(flag);
            }
        }
    }
    None
}
