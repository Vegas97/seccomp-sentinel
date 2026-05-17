//! Process memory inspection for syscall argument extraction.
//!
//! Provides the [`MemoryReader`] trait for reading process memory, with a
//! real implementation ([`MemReader`]) using `/proc/pid/mem` and a mock
//! implementation for Tier 1 unit tests.

mod memory_reader;
pub mod sockaddr;
pub mod socket_info;
pub mod strings;

#[cfg(target_os = "linux")]
mod mem_reader;
#[cfg(target_os = "linux")]
pub mod toctou;

#[cfg(target_os = "linux")]
pub use mem_reader::MemReader;
pub use memory_reader::FailingMemReader;
pub use memory_reader::MemoryReader;
pub use memory_reader::MockMemReader;
