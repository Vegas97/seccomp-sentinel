//! Phase 14 T003 — silent failure audit meta-tests (Tier 1).
//!
//! Greps src/ for error-discard patterns and verifies each has either
//! structured logging or a documented `// intentional:` justification.

use std::path::Path;

/// Read all `.rs` files under a directory recursively.
fn collect_rs_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()));
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|e| panic!("failed to read entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

/// Every `let _ =` in src/ that discards a Result must have a `// intentional:` comment
/// on the same line or the preceding line.
#[test]
fn audit_no_bare_underscore_error_discard() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let mut violations = Vec::new();

    for file in &files {
        let contents = std::fs::read_to_string(file).expect("read source file");
        let lines: Vec<&str> = contents.lines().collect();

        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();

            // Skip comment-only lines
            if trimmed.starts_with("//") || trimmed.starts_with("/*") {
                continue;
            }

            // Match `let _ =` pattern (discarding a value)
            if !trimmed.contains("let _ =") {
                continue;
            }

            // Check if this line, preceding line, or next line has `// intentional:` comment
            // (rustfmt may move inline comments to the next line inside multi-line expressions)
            let has_justification = line.contains("// intentional:")
                || (i > 0 && lines[i - 1].trim().starts_with("// intentional:"))
                || (i + 1 < lines.len() && lines[i + 1].trim().starts_with("// intentional:"));

            // Also accept if the line has a log/emit call nearby (within 5 lines before)
            let has_logging = (i.saturating_sub(5)..i).any(|j| {
                let prev = lines[j].trim();
                prev.contains("emit_log") || prev.contains("eprintln!")
            });

            if !has_justification && !has_logging {
                let rel_path = file
                    .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                    .unwrap_or(file);
                violations.push(format!("{}:{}: {}", rel_path.display(), i + 1, trimmed));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Found `let _ =` patterns without `// intentional:` comment or nearby logging:\n{}",
        violations.join("\n")
    );
}

/// Every `Err(_)` or `Err(_e)` match arm in src/cli/run.rs must contain a log call
/// or an `// intentional:` comment.
#[test]
fn audit_all_error_branches_log() {
    let run_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/run.rs");
    let contents = std::fs::read_to_string(&run_rs).expect("read run.rs");
    let lines: Vec<&str> = contents.lines().collect();

    let mut violations = Vec::new();

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();

        // Match any `Err(...)` in error-handling positions (match arms, if-let).
        // Skip error *construction* lines: `return Err(`, `=> Err(`, bare `Err("`.
        if !trimmed.contains("Err(") {
            continue;
        }
        if trimmed.contains("return Err(")
            || trimmed.contains("=> Err(")
            || trimmed.starts_with("Err(")
        {
            continue;
        }

        // Skip comment-only lines
        if trimmed.starts_with("//") {
            continue;
        }

        // Look within 15 lines after for logging or intentional comment
        // (if-let with multi-line closures can push the handler block further down)
        let window_end = (i + 15).min(lines.len());
        let has_logging = (i..window_end).any(|j| {
            let l = lines[j].trim();
            l.contains("emit_log")
                || l.contains("eprintln!")
                || l.contains("LogEvent")
                || l.contains("// intentional:")
        });

        if !has_logging {
            violations.push(format!("src/cli/run.rs:{}: {}", i + 1, trimmed));
        }
    }

    assert!(
        violations.is_empty(),
        "Found Err match arms in run.rs without logging or justification:\n{}",
        violations.join("\n")
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit-fixes: verify critical error handling patterns exist in source
// ─────────────────────────────────────────────────────────────────────────────

/// The supervisor event loop must handle EINTR from epoll_wait (signal interruption)
/// by continuing the loop, not by propagating the error.
#[test]
fn audit_event_loop_handles_eintr() {
    let event_loop_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/supervisor/event_loop.rs");
    let contents = std::fs::read_to_string(&event_loop_rs).expect("read event_loop.rs");
    assert!(
        contents.contains("EINTR"),
        "event_loop.rs must handle EINTR from epoll_wait"
    );
    assert!(
        contents.contains("EPOLLHUP") && contents.contains("EPOLLERR"),
        "event_loop.rs must handle EPOLLHUP and EPOLLERR for fd closure"
    );
}
