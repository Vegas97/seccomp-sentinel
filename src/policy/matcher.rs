//! Rule matching engine — evaluates syscall events against policy rules.
//!
//! Uses first-match-wins semantics: rules are evaluated in order, and the
//! first rule that matches all criteria determines the action. If no rule
//! matches, the policy's `default_action` is returned.

use super::mode::{apply_mode, ExecutionMode};
use super::schema::{Action, Policy, Rule};
use crate::inspect::sockaddr::SockAddr;
use std::net::IpAddr;

/// Glob match options: `*` must NOT match `/` (directory separator).
///
/// Without this, a rule like `path: "/app/*"` would match `/app/sub/secret`,
/// which is almost never the operator's intent. With `require_literal_separator`,
/// operators must use `**` or multiple rules for recursive matching.
const GLOB_OPTS: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

/// A syscall event with extracted arguments, ready for policy matching.
#[derive(Debug, Clone)]
pub struct SyscallEvent {
    /// Syscall name (e.g. "connect", "openat").
    pub syscall: &'static str,
    /// Parsed socket address (for connect/bind).
    pub address: Option<SockAddr>,
    /// File path (for openat/mount).
    pub path: Option<String>,
    /// Port number (for connect/bind).
    pub port: Option<u16>,
    /// Binary path (for execve).
    pub binary: Option<String>,
    /// Socket domain name (e.g. "AF_INET", "AF_UNIX") — for socket handler.
    pub domain: Option<String>,
    /// Socket type name (e.g. "SOCK_STREAM", "SOCK_DGRAM") — for socket handler.
    pub socket_type: Option<String>,
    /// Socket option level name (e.g. "SOL_SOCKET") — for setsockopt handler.
    pub level: Option<String>,
    /// Socket option name (e.g. "SO_REUSEPORT") — for setsockopt handler.
    pub optname: Option<String>,
}

impl SyscallEvent {
    /// Create a new event with the given syscall name and all fields defaulted to None.
    pub fn new(syscall: &'static str) -> Self {
        Self {
            syscall,
            address: None,
            path: None,
            port: None,
            binary: None,
            domain: None,
            socket_type: None,
            level: None,
            optname: None,
        }
    }
}

/// Result of policy evaluation — carries both the raw verdict and the
/// mode-applied action so callers can distinguish "what the policy said"
/// from "what sentinel actually did."
#[derive(Debug, Clone, Copy)]
pub struct PolicyMatch {
    /// Raw policy decision before dry-run downgrade (deny, kill, allow, log).
    pub verdict: Action,
    /// What sentinel actually does after applying the execution mode.
    pub action: Action,
}

impl PolicyMatch {
    /// Create a `PolicyMatch` where verdict and action are identical.
    ///
    /// Used for sentinel-internal decisions (NULL pointer deny, fail-closed)
    /// that aren't policy evaluations.
    pub fn sentinel_decision(action: Action) -> Self {
        Self {
            verdict: action,
            action,
        }
    }
}

/// Match a syscall event against a policy, returning both the raw verdict
/// and the mode-applied action.
///
/// Evaluates rules in order (first match wins). A rule matches if:
/// 1. Its `syscall` field matches the event's syscall name
/// 2. All specified match criteria are satisfied
///
/// If no rule matches, returns `policy.default_action`.
///
/// The `mode` parameter controls enforcement behavior: in `DryRun` mode,
/// deny and kill actions are downgraded to log.
pub fn match_event(policy: &Policy, event: &SyscallEvent, mode: ExecutionMode) -> PolicyMatch {
    let verdict = raw_match(policy, event);
    let action = apply_mode(mode, verdict);
    PolicyMatch { verdict, action }
}

/// Match without applying execution mode — returns the raw policy action.
fn raw_match(policy: &Policy, event: &SyscallEvent) -> Action {
    for rule in &policy.rules {
        if rule.syscall == event.syscall && rule_matches(rule, event) {
            return rule.action;
        }
    }
    policy.default_action
}

/// Check whether all specified match criteria in a rule are satisfied by an event.
fn rule_matches(rule: &Rule, event: &SyscallEvent) -> bool {
    let Some(ref matches) = rule.matches else {
        // No match criteria → matches everything for this syscall
        return true;
    };

    // CIDR address matching (uses pre-compiled pattern from policy load)
    if matches.address.is_some() {
        if let Some(ref cidr) = matches.compiled_address {
            let event_ip = event.address.as_ref().and_then(sockaddr_to_ip);
            match event_ip {
                Some(ip) if cidr.contains(&ip) => {}
                _ => return false,
            }
        } else {
            // compiled_address is None → pattern failed to parse at load time; fail-closed
            return false;
        }
    }

    // Glob path matching (uses pre-compiled pattern from policy load)
    if matches.path.is_some() {
        if let Some(ref pattern) = matches.compiled_path {
            match event.path.as_deref() {
                Some(path) if pattern.matches_with(path, GLOB_OPTS) => {}
                _ => return false,
            }
        } else {
            // compiled_path is None → pattern failed to parse at load time; fail-closed
            return false;
        }
    }

    // Exact port matching
    if let Some(rule_port) = matches.port {
        match event.port {
            Some(p) if p == rule_port => {}
            _ => return false,
        }
    }

    // Glob binary matching (uses pre-compiled pattern from policy load)
    if matches.binary.is_some() {
        if let Some(ref pattern) = matches.compiled_binary {
            match event.binary.as_deref() {
                Some(b) if pattern.matches_with(b, GLOB_OPTS) => {}
                _ => return false,
            }
        } else {
            // compiled_binary is None → pattern failed to parse at load time; fail-closed
            return false;
        }
    }

    // Exact domain matching (e.g. "AF_INET", "AF_UNIX")
    if let Some(ref rule_domain) = matches.domain {
        match event.domain.as_deref() {
            Some(d) if d == rule_domain.as_str() => {}
            _ => return false,
        }
    }

    // Exact socket type matching (e.g. "SOCK_STREAM", "SOCK_DGRAM")
    if let Some(ref rule_type) = matches.socket_type {
        match event.socket_type.as_deref() {
            Some(t) if t == rule_type.as_str() => {}
            _ => return false,
        }
    }

    // Exact level matching (e.g. "SOL_SOCKET")
    if let Some(ref rule_level) = matches.level {
        match event.level.as_deref() {
            Some(l) if l == rule_level.as_str() => {}
            _ => return false,
        }
    }

    // Exact optname matching (e.g. "SO_REUSEPORT", "SO_REUSEADDR")
    if let Some(ref rule_optname) = matches.optname {
        match event.optname.as_deref() {
            Some(o) if o == rule_optname.as_str() => {}
            _ => return false,
        }
    }

    true
}

/// Extract an IP address from a parsed SockAddr.
fn sockaddr_to_ip(addr: &SockAddr) -> Option<IpAddr> {
    match addr {
        SockAddr::V4(ip, _) => Some(IpAddr::V4(*ip)),
        SockAddr::V6(ip, _) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}
