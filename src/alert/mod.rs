//! Alert output — HTTP POST sender for policy violation events.

pub mod client;
pub mod queue;
pub mod retry;

pub use client::AlertClient;

use std::fmt;

/// Controls which events are POSTed to `--alert-url`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertMode {
    /// POST events where verdict is deny or kill (default).
    Violations,
    /// POST every policy evaluation.
    All,
    /// No alerts — `--alert-url` is effectively ignored.
    Off,
}

impl AlertMode {
    /// Parse from a CLI string. Returns `None` for invalid input.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "violations" => Some(Self::Violations),
            "all" => Some(Self::All),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

impl fmt::Display for AlertMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violations => write!(f, "violations"),
            Self::All => write!(f, "all"),
            Self::Off => write!(f, "off"),
        }
    }
}
