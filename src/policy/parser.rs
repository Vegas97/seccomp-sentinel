//! Policy file loading — auto-detects JSON vs YAML by file extension.

use super::schema::{compile_policy, Policy};
use super::validator::validate_policy;
use std::path::Path;

/// Load a policy from a file path.
///
/// Detects the format by file extension:
/// - `.yaml` or `.yml` → YAML
/// - `.json` → JSON
///
/// After deserialization, pre-compiles CIDR and glob patterns so that
/// per-event matching does not repeat the parsing work.
///
/// # Errors
///
/// Returns an error if the file cannot be read, the extension is unsupported,
/// or the contents fail to deserialize.
pub fn load_policy(path: &Path) -> Result<Policy, Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(path)?;

    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    let mut policy: Policy = match ext {
        "yaml" | "yml" => serde_yaml_ng::from_str(&content)?,
        "json" => serde_json::from_str(&content)?,
        other => return Err(format!("unsupported policy file extension: {other:?}").into()),
    };

    validate_policy(&policy)?;
    compile_policy(&mut policy);
    Ok(policy)
}
