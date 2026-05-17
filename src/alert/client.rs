//! HTTP POST alert client — sends log events to a configurable URL.
//!
//! Non-blocking design: the supervisor sends events into an mpsc channel,
//! and a background thread consumes them and POSTs JSON to the alert URL.

use crate::alert::queue::AlertQueue;
use crate::alert::retry::{send_with_retry, RetryConfig};
use crate::health::counters::Counters;
use crate::logging::emit::emit_log;
use crate::logging::filter::LogLevel;
use crate::logging::schema::{LogEvent, LogEventType};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Default queue capacity.
const DEFAULT_QUEUE_CAPACITY: usize = 1000;

/// Batch collection window.
const BATCH_WINDOW: Duration = Duration::from_millis(100);

/// Non-blocking HTTP alert client.
///
/// Wraps an mpsc channel sender. Events are serialized and POSTed
/// to the configured URL by a background thread.
pub struct AlertClient {
    sender: Option<mpsc::SyncSender<LogEvent>>,
}

impl AlertClient {
    /// Create an alert client that POSTs events to `url`.
    ///
    /// Spawns a background sender thread with the given HTTP timeout.
    /// If `counters` is provided, `alerts_sent` and `alerts_failed`
    /// are incremented after each batch delivery attempt.
    pub fn new(url: &str, timeout: Duration, counters: Option<Arc<Counters>>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<LogEvent>(DEFAULT_QUEUE_CAPACITY);
        let url = url.to_string();

        thread::spawn(move || {
            sender_loop(&url, timeout, rx, counters);
        });

        Self { sender: Some(tx) }
    }

    /// Create a no-op client that silently drops all events.
    ///
    /// Used when no `--alert-url` is configured.
    pub fn noop() -> Self {
        Self { sender: None }
    }

    /// Send a log event to the alert endpoint (non-blocking).
    ///
    /// If the channel is full or disconnected, the event is silently dropped.
    pub fn send(&self, event: LogEvent) {
        if let Some(ref tx) = self.sender {
            let _ = tx.try_send(event); // intentional: queue full or disconnected, event is best-effort
        }
    }
}

/// Background sender loop — collects events into a queue and sends batches.
///
/// Blocks on the first event, then drains the channel for up to `BATCH_WINDOW`
/// to collect a batch. Sends the batch as a JSON array with retry.
fn sender_loop(
    url: &str,
    timeout: Duration,
    rx: mpsc::Receiver<LogEvent>,
    counters: Option<Arc<Counters>>,
) {
    let retry_config = RetryConfig {
        timeout,
        ..RetryConfig::default()
    };
    let mut queue = AlertQueue::new(DEFAULT_QUEUE_CAPACITY);

    while let Ok(event) = rx.recv() {
        queue.push(event);

        // Collect more events within the batch window
        let deadline = std::time::Instant::now() + BATCH_WINDOW;
        while let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) {
            match rx.recv_timeout(remaining) {
                Ok(event) => {
                    queue.push(event);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        let dropped = queue.dropped_count();
        let batch = queue.drain();
        if batch.is_empty() {
            continue;
        }

        if dropped > 0 {
            let event = LogEvent::new(LogLevel::Warn, LogEventType::AlertDeliveryFailure)
                .with_details(serde_json::json!({
                    "message": "alert queue overflow, events dropped",
                    "dropped": dropped,
                }));
            if let Ok(json) = serde_json::to_string(&event) {
                emit_log(&json);
            }
        }

        let batch_size = batch.len();
        let body = match serde_json::to_string(&batch) {
            Ok(b) => b,
            Err(_) => continue, // intentional: batch serialization failure is non-fatal, skip batch
        };

        match send_with_retry(url, &body, &retry_config) {
            Ok(()) => {
                let event = LogEvent::new(LogLevel::Debug, LogEventType::AlertSent).with_details(
                    serde_json::json!({
                        "url": url,
                        "batch_size": batch_size,
                    }),
                );
                if let Ok(json) = serde_json::to_string(&event) {
                    emit_log(&json);
                }
                if let Some(ref c) = counters {
                    c.increment_alerts_sent();
                }
            }
            Err(e) => {
                let event = LogEvent::new(LogLevel::Warn, LogEventType::AlertDeliveryFailure)
                    .with_details(serde_json::json!({
                        "url": url,
                        "batch_size": batch_size,
                        "error": e.to_string(),
                    }));
                if let Ok(json) = serde_json::to_string(&event) {
                    emit_log(&json);
                }
                if let Some(ref c) = counters {
                    c.increment_alerts_failed();
                }
            }
        }
    }
}
