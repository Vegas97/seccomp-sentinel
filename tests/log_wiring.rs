//! Phase 5 T003 — Event serialization wiring tests (Tier 1).
//!
//! Verifies that handlers return both Action and SyscallEvent, and that
//! the event can be serialized into a LogEvent JSON line.

use sentinel::handlers::connect::handle_connect;
use sentinel::inspect::MockMemReader;
use sentinel::logging::filter::LogLevel;
use sentinel::logging::schema::{LogEvent, LogEventType};
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

fn connect_notif(addr_ptr: u64, addrlen: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 42,
            arch: 0,
            instruction_pointer: 0,
            args: [3, addr_ptr, addrlen, 0, 0, 0],
        },
    }
}

fn make_sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let family = (libc::AF_INET as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    let mut sa = vec![0u8; 16];
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = port_bytes[0];
    sa[3] = port_bytes[1];
    sa[4] = ip[0];
    sa[5] = ip[1];
    sa[6] = ip[2];
    sa[7] = ip[3];
    sa
}

/// Handler returns (Action, SyscallEvent), and event can produce valid LogEvent JSON.
#[test]
fn handler_output_produces_valid_log_json() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();
    let sa = make_sockaddr_v4([127, 0, 0, 1], 8080);
    let addr: u64 = 0x1000;

    let mut reader = MockMemReader::new();
    reader.add_region(addr, sa.clone());

    let notif = connect_notif(addr, sa.len() as u64);
    let (action, event) = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();

    assert_eq!(action.action, Action::Allow);
    assert_eq!(event.syscall, "connect");
    assert!(event.port.is_some());

    // Build a LogEvent from the handler output
    let mut details = serde_json::Map::new();
    if let Some(port) = event.port {
        details.insert("port".to_string(), serde_json::Value::from(port));
    }

    let log_event = LogEvent::new(LogLevel::Info, LogEventType::PolicyDecision)
        .with_syscall(event.syscall)
        .with_pid(notif.pid)
        .with_action(action.action)
        .with_details(serde_json::Value::Object(details));

    let json = serde_json::to_string(&log_event).expect("serialize");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    assert_eq!(parsed["syscall"], "connect");
    assert_eq!(parsed["pid"], 1000);
    assert_eq!(parsed["action"], "allow");
    assert_eq!(parsed["details"]["port"], 8080);
}

/// Multiple handler calls produce independent events.
#[test]
fn multiple_handler_calls_produce_independent_events() {
    let policy = load_policy(&fixture_path("allow-local-only.yaml")).unwrap();

    // First call: loopback
    let sa1 = make_sockaddr_v4([127, 0, 0, 1], 8080);
    let mut reader1 = MockMemReader::new();
    reader1.add_region(0x1000, sa1.clone());
    let notif1 = connect_notif(0x1000, sa1.len() as u64);
    let (action1, event1) =
        handle_connect(&notif1, &reader1, &policy, ExecutionMode::Enforce).unwrap();

    // Second call: external
    let sa2 = make_sockaddr_v4([8, 8, 8, 8], 53);
    let mut reader2 = MockMemReader::new();
    reader2.add_region(0x2000, sa2.clone());
    let notif2 = connect_notif(0x2000, sa2.len() as u64);
    let (action2, event2) =
        handle_connect(&notif2, &reader2, &policy, ExecutionMode::Enforce).unwrap();

    assert_eq!(action1.action, Action::Allow);
    assert_eq!(event1.syscall, "connect");

    assert_eq!(action2.action, Action::Deny);
    assert_eq!(event2.syscall, "connect");

    // Events are independent
    assert_ne!(
        format!("{:?}", event1.address),
        format!("{:?}", event2.address)
    );
}
