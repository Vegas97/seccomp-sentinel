//! Shared stderr writer for structured log output.

/// Write a log line to stderr under lock.
///
/// Prevents interleaving with other Rust writers; relies on
/// small payloads completing in a single OS write for practical
/// atomicity against the child process.
pub fn emit_log(line: &str) {
    use std::io::Write;
    let mut buf = String::with_capacity(line.len() + 1);
    buf.push_str(line);
    buf.push('\n');
    let _ = std::io::stderr().lock().write_all(buf.as_bytes()); // intentional: logging output is best-effort
}
