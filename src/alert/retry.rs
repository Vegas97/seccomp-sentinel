//! Exponential backoff retry logic for HTTP alert delivery.

use std::fmt;
use std::time::{Duration, SystemTime};

/// Configuration for retry behavior.
#[derive(Debug, Clone)]
pub struct RetryConfig {
    /// Maximum number of retries (excluding the initial attempt).
    pub max_retries: u32,
    /// Base delay between retries (doubled each attempt).
    pub base_delay: Duration,
    /// Maximum delay cap.
    pub max_delay: Duration,
    /// HTTP request timeout per attempt.
    pub timeout: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 5,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
        }
    }
}

/// Error returned when all retry attempts are exhausted.
#[derive(Debug)]
pub struct AlertError {
    /// Description of the last failure.
    pub message: String,
}

impl fmt::Display for AlertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "alert delivery failed: {}", self.message)
    }
}

impl std::error::Error for AlertError {}

/// Send an HTTP POST with retry and exponential backoff.
///
/// Makes one initial attempt plus up to `config.max_retries` retries.
/// Retries on connection errors, timeouts, and 5xx responses.
/// Returns `Ok(())` on success (2xx) or `Err(AlertError)` when all retries
/// are exhausted.
pub fn send_with_retry(url: &str, body: &str, config: &RetryConfig) -> Result<(), AlertError> {
    // MUST NOT be Landlocked — see ARCHITECTURE-CONTRACT §6.3. This runs on the
    // PARENT/supervisor path, which performs outbound HTTP egress to deliver
    // alerts. Landlocking the parent would not block network syscalls (Landlock
    // is filesystem-only) but the parent must remain entirely unrestricted so
    // its enforcement machinery keeps working.
    let total_attempts = config.max_retries.saturating_add(1);
    let mut last_error = String::new();

    for attempt in 0..total_attempts {
        if attempt > 0 {
            let delay = compute_delay(attempt - 1, config);
            emit_retry_log(attempt, total_attempts, &last_error, delay.as_millis());
            std::thread::sleep(delay);
        }

        match ureq::post(url)
            .timeout(config.timeout)
            .set("Content-Type", "application/json")
            .send_string(body)
        {
            Ok(response) => {
                let status = response.status();
                if (200..300).contains(&status) {
                    return Ok(());
                }
                // ureq v2 routes 4xx/5xx to Err(Status); this handles unexpected 1xx/3xx
                last_error = format!("HTTP {status}");
                continue;
            }
            Err(ureq::Error::Status(status, _)) => {
                if status >= 500 {
                    last_error = format!("HTTP {status}");
                    continue;
                }
                return Err(AlertError {
                    message: format!("HTTP {status} (not retryable)"),
                });
            }
            Err(e) => {
                last_error = e.to_string();
                continue;
            }
        }
    }

    Err(AlertError {
        message: format!("exhausted {total_attempts} attempts, last error: {last_error}"),
    })
}

/// Emit a structured debug log for a retry attempt.
fn emit_retry_log(attempt: u32, total: u32, last_error: &str, backoff_ms: u128) {
    use crate::logging::emit::emit_log;
    use crate::logging::filter::LogLevel;
    use crate::logging::schema::{LogEvent, LogEventType};

    let event =
        LogEvent::new(LogLevel::Debug, LogEventType::AlertSent).with_details(serde_json::json!({
            "retry": format!("{attempt}/{total}"),
            "last_error": last_error,
            "backoff_ms": backoff_ms,
        }));
    if let Ok(json) = serde_json::to_string(&event) {
        emit_log(&json);
    }
}

/// Compute delay with exponential backoff and ±20% jitter.
///
/// Uses timestamp-based jitter to avoid requiring a `rand` crate.
fn compute_delay(attempt: u32, config: &RetryConfig) -> Duration {
    let base_ms = config.base_delay.as_millis() as u64;
    let max_ms = config.max_delay.as_millis() as u64;

    // Exponential: base * 2^attempt, capped at max
    let exp = attempt.min(63);
    let delay_ms = base_ms.saturating_mul(1u64 << exp).min(max_ms);

    // Jitter: ±20% using system time nanoseconds
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;

    // Map nanos to range [0.8, 1.2] — multiply by 800..1200 then divide by 1000
    let jitter_factor = 800 + (nanos % 401); // 800..=1200
    let jittered_ms = delay_ms.saturating_mul(jitter_factor) / 1000;

    Duration::from_millis(jittered_ms)
}
