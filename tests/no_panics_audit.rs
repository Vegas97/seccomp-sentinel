//! Audit tests ensuring zero panic paths in production code.
//!
//! Tier 1 (pure logic): runs on macOS + Linux.

/// Verify that the health server Content-Type header is constructed safely.
#[test]
fn health_server_header_construction_never_panics() {
    // tiny_http::Header::from_bytes returns Result — verify it succeeds
    let result = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]);
    assert!(
        result.is_ok(),
        "static Content-Type header should always be valid"
    );
}

/// Meta-test: grep src/ for unwrap()/expect() outside #[cfg(test)] blocks.
/// This test fails if any production code contains panic-able calls.
#[test]
fn grep_audit_no_unwrap_expect_in_src() {
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut violations = Vec::new();

    fn scan_file(path: &std::path::Path, violations: &mut Vec<String>) {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return,
        };

        let mut in_test_module = false;
        for (line_num, line) in content.lines().enumerate() {
            let trimmed = line.trim();

            // Track #[cfg(test)] module boundaries (simple heuristic)
            if trimmed == "#[cfg(test)]" {
                in_test_module = true;
                continue;
            }

            // Skip lines inside test modules
            if in_test_module {
                continue;
            }

            // Skip comments and doc comments
            if trimmed.starts_with("//") || trimmed.starts_with("///") {
                continue;
            }

            // Check for panic-able patterns
            if line.contains(".unwrap()")
                || line.contains(".expect(")
                || line.contains("panic!(")
                || line.contains("unreachable!(")
                || line.contains("todo!(")
                || line.contains("unimplemented!(")
                || line.contains("assert!(")
                || line.contains("assert_eq!(")
                || line.contains("assert_ne!(")
            {
                // Allow debug_assert (removed in release builds)
                if !line.contains("debug_assert") {
                    violations.push(format!("{}:{}: {}", path.display(), line_num + 1, trimmed));
                }
            }
        }
    }

    fn walk_dir(dir: &std::path::Path, violations: &mut Vec<String>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk_dir(&path, violations);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    scan_file(&path, violations);
                }
            }
        }
    }

    walk_dir(&src_dir, &mut violations);
    assert!(
        violations.is_empty(),
        "found panic-able calls in production code:\n{}",
        violations.join("\n")
    );
}
