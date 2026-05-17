//! Bounded alert queue with overflow tracking.
//!
//! Buffers log events for batched HTTP delivery. When the queue is full,
//! the oldest event is dropped and a warning counter is incremented.

use crate::logging::schema::LogEvent;
use std::collections::VecDeque;

/// Bounded in-memory queue for alert events.
///
/// Events are pushed into the queue and periodically drained as a batch
/// for HTTP delivery. If the queue exceeds capacity, the oldest events
/// are dropped.
pub struct AlertQueue {
    buffer: VecDeque<LogEvent>,
    capacity: usize,
    dropped: u64,
}

impl AlertQueue {
    /// Create a new queue with the given maximum capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            buffer: VecDeque::with_capacity(capacity),
            capacity,
            dropped: 0,
        }
    }

    /// Push an event into the queue.
    ///
    /// If the queue is at capacity, the oldest event is dropped.
    /// Returns `true` if an event was dropped (overflow), `false` otherwise.
    pub fn push(&mut self, event: LogEvent) -> bool {
        let overflow = if self.buffer.len() >= self.capacity {
            self.buffer.pop_front();
            self.dropped += 1;
            true
        } else {
            false
        };
        self.buffer.push_back(event);
        overflow
    }

    /// Drain all queued events as a batch, resetting the drop counter.
    pub fn drain(&mut self) -> Vec<LogEvent> {
        self.dropped = 0;
        self.buffer.drain(..).collect()
    }

    /// Number of events dropped since the last drain.
    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Current number of events in the queue.
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}
