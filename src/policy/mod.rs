//! Policy engine for syscall enforcement decisions.
//!
//! Parses policy files (JSON/YAML), validates rules, and matches incoming
//! syscall events against the rule set to produce allow/deny/kill/log decisions.

pub mod matcher;
pub mod mode;
pub mod parser;
pub mod schema;
pub mod validator;
