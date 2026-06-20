//! Policy file schema — serde structs for policy format.
//!
//! A policy file defines a `version`, a `default_action`, and an ordered list
//! of `rules`. Each rule specifies a syscall name, an action, and optional
//! match criteria (path globs, CIDR addresses, ports, binary names).

use serde::{Deserialize, Serialize};

/// Action to take when a rule matches a syscall event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Allow the syscall to proceed.
    Allow,
    /// Deny the syscall with EPERM.
    Deny,
    /// Kill the target process.
    Kill,
    /// Allow the syscall but flag it for logging.
    Log,
}

/// Returns the default action (deny) for fail-closed behavior.
fn default_deny() -> Action {
    Action::Deny
}

/// Top-level policy definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Schema version — `"1"` (seccomp-only) or `"2"` (adds the optional
    /// `landlock` block; version-gating handled by the validator / T003).
    pub version: String,
    /// Action when no rule matches. Defaults to deny (fail-closed).
    #[serde(default = "default_deny")]
    pub default_action: Action,
    /// Ordered list of rules. First match wins.
    pub rules: Vec<Rule>,
    /// Optional Phase-4 coarse-grant Landlock block (`version:"2"`). Absent for
    /// every busybox / seccomp-only policy → `None` → `has_landlock_rules` is
    /// false → the Landlock builder is a no-op (regression-safe). The forked
    /// child consumes this in `run_supervised`; it is NEVER applied to the
    /// parent (ARCHITECTURE-CONTRACT §6.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock: Option<crate::landlock::LandlockBlock>,
}

/// A single policy rule binding a syscall to an action with optional match criteria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Syscall name (e.g. "connect", "openat", "execve").
    pub syscall: String,
    /// Action to take when this rule matches.
    pub action: Action,
    /// Optional match criteria. If absent, the rule matches all events for this syscall.
    pub matches: Option<Matches>,
}

/// Match criteria for a rule.
///
/// All specified fields must match for the rule to apply. Fields that are
/// `None` are not checked (wildcard).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matches {
    /// Glob pattern for file paths (openat, mount).
    pub path: Option<String>,
    /// CIDR notation for IP addresses (connect, bind).
    pub address: Option<String>,
    /// Exact port number (connect, bind).
    pub port: Option<u16>,
    /// Exact binary path (execve).
    pub binary: Option<String>,
    /// Socket domain (e.g. "AF_INET", "AF_UNIX") — used by socket handler.
    pub domain: Option<String>,
    /// Socket type (e.g. "SOCK_STREAM") — used by socket handler.
    #[serde(rename = "type")]
    pub socket_type: Option<String>,
    /// Socket option level (e.g. "SOL_SOCKET") — used by setsockopt handler.
    pub level: Option<String>,
    /// Socket option name (e.g. "SO_REUSEPORT") — used by setsockopt handler.
    pub optname: Option<String>,

    /// Pre-compiled CIDR pattern (compiled from `address` field at parse time).
    #[serde(skip)]
    pub compiled_address: Option<ipnet::IpNet>,

    /// Pre-compiled glob pattern (compiled from `path` field at parse time).
    #[serde(skip)]
    pub compiled_path: Option<glob::Pattern>,

    /// Pre-compiled glob pattern (compiled from `binary` field at parse time).
    #[serde(skip)]
    pub compiled_binary: Option<glob::Pattern>,
}

impl PartialEq for Matches {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.address == other.address
            && self.port == other.port
            && self.binary == other.binary
            && self.domain == other.domain
            && self.socket_type == other.socket_type
            && self.level == other.level
            && self.optname == other.optname
    }
}

impl Eq for Matches {}

/// Compile string patterns in a policy into their typed representations.
///
/// Called once after deserialization to avoid per-event parsing overhead.
/// Populates `compiled_address` (from CIDR string) and `compiled_path`
/// (from glob string) on each rule's match criteria.
pub fn compile_policy(policy: &mut Policy) {
    for rule in &mut policy.rules {
        if let Some(ref mut matches) = rule.matches {
            if let Some(ref addr_str) = matches.address {
                // intentional: graceful fallback, rule won't match on address if parse fails
                matches.compiled_address = addr_str.parse::<ipnet::IpNet>().ok();
            }
            if let Some(ref path_str) = matches.path {
                // intentional: graceful fallback, rule won't match on path if parse fails
                matches.compiled_path = glob::Pattern::new(path_str).ok();
            }
            if let Some(ref binary_str) = matches.binary {
                // intentional: graceful fallback, rule won't match on binary if parse fails
                matches.compiled_binary = glob::Pattern::new(binary_str).ok();
            }
        }
    }
}
