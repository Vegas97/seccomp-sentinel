//! Semantic validation for loaded policies.
//!
//! Checks constraints that serde cannot enforce: version compatibility,
//! valid CIDR notation in address fields, valid glob patterns, and
//! semantic correctness (match fields must align with what each syscall
//! handler actually populates).

use super::schema::Policy;

/// Fields that each syscall handler populates on `SyscallEvent`.
///
/// Used by `lint_policy()` to reject rules with match fields that the
/// handler for that syscall never sets — such rules are dead code.
fn valid_fields_for_syscall(syscall: &str) -> &'static [&'static str] {
    match syscall {
        "connect" => &["address", "port", "path"],
        "bind" => &["address", "port"],
        "execve" | "execveat" => &["binary"],
        "openat" => &["path"],
        "fchmodat" => &["path"],
        "mount" => &["path"],
        "socket" => &["domain", "type"],
        "setsockopt" => &["level", "optname"],
        "listen" => &["port"],
        "ptrace" => &[],
        _ => &[],
    }
}

/// Validate a parsed policy for semantic correctness.
///
/// Checks:
/// - `version` must be `"1"` (seccomp-only) or `"2"` (adds the optional
///   `landlock` block); any other value (e.g. `"3"`, `"99"`) is rejected.
/// - A `landlock` block REQUIRES `version:"2"` (cross-field rule). The block is
///   optional under `"2"`; present under `"1"` it is a contract violation.
/// - All `address` fields must be valid CIDR notation (parsed by `ipnet`)
/// - All `path` and `binary` fields must be valid glob patterns
/// - All match fields must be valid for the rule's syscall (semantic lint)
///
/// # Errors
///
/// Returns a descriptive error for the first validation failure found.
pub fn validate_policy(policy: &Policy) -> Result<(), Box<dyn std::error::Error>> {
    // Version check: accept the known set {"1","2"}; reject unknown high versions
    // (e.g. "3") rather than silently accepting them (fail-closed at startup).
    match policy.version.as_str() {
        "1" | "2" => {}
        other => {
            return Err(
                format!("unsupported policy version {other:?} (expected \"1\" or \"2\")").into(),
            );
        }
    }

    // Cross-field rule: a Landlock block requires version:"2". A block under
    // version:"1" is a contract violation (the seccomp-only schema has no
    // landlock concept) and is rejected, not silently honored.
    if policy.landlock.is_some() && policy.version != "2" {
        return Err(format!(
            "a landlock block requires policy version \"2\" (found version {:?})",
            policy.version
        )
        .into());
    }

    // Validate each rule's match criteria
    for (i, rule) in policy.rules.iter().enumerate() {
        if let Some(ref matches) = rule.matches {
            // Validate CIDR addresses
            if let Some(ref addr) = matches.address {
                addr.parse::<ipnet::IpNet>()
                    .map_err(|e| format!("rule {i}: invalid CIDR address {addr:?}: {e}"))?;
            }

            // Validate glob patterns for path
            if let Some(ref path) = matches.path {
                glob::Pattern::new(path)
                    .map_err(|e| format!("rule {i}: invalid glob pattern {path:?}: {e}"))?;
            }

            // Validate glob patterns for binary
            if let Some(ref binary) = matches.binary {
                glob::Pattern::new(binary).map_err(|e| {
                    format!("rule {i}: invalid binary glob pattern {binary:?}: {e}")
                })?;
            }

            // Semantic lint: reject match fields the handler never populates
            let valid = valid_fields_for_syscall(&rule.syscall);
            if matches.address.is_some() && !valid.contains(&"address") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'address' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.port.is_some() && !valid.contains(&"port") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'port' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.path.is_some() && !valid.contains(&"path") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'path' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.binary.is_some() && !valid.contains(&"binary") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'binary' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.domain.is_some() && !valid.contains(&"domain") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'domain' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.socket_type.is_some() && !valid.contains(&"type") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'type' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.level.is_some() && !valid.contains(&"level") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'level' match field",
                    rule.syscall
                )
                .into());
            }
            if matches.optname.is_some() && !valid.contains(&"optname") {
                return Err(format!(
                    "rule {i}: syscall {:?} does not support 'optname' match field",
                    rule.syscall
                )
                .into());
            }
        }
    }

    Ok(())
}
