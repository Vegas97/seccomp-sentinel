//! Concurrent handler stress tests (audit-fixes Phase 3 T004).
//!
//! Verifies that handlers are truly stateless and safe to call from
//! multiple threads simultaneously. Uses MockMemReader (Tier 1, runs on macOS).

use sentinel::handlers::connect::handle_connect;
use sentinel::handlers::execve::handle_execve;
use sentinel::handlers::openat::handle_openat;
use sentinel::inspect::MockMemReader;
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

fn make_notif(syscall_nr: i32, args: [u64; 6], pid: u32) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid,
        flags: 0,
        data: SeccompData {
            nr: syscall_nr,
            arch: 0,
            instruction_pointer: 0,
            args,
        },
    }
}

fn make_sockaddr_v4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 16];
    let family = (libc::AF_INET as u16).to_ne_bytes();
    buf[0] = family[0];
    buf[1] = family[1];
    buf[2] = (port >> 8) as u8;
    buf[3] = (port & 0xff) as u8;
    buf[4..8].copy_from_slice(&ip);
    buf
}

/// 10 threads calling handle_connect() concurrently — no panics, correct results.
#[test]
fn concurrent_connect_handlers_no_race() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();

    let handles: Vec<_> = (0..10)
        .map(|i| {
            let policy = policy.clone();
            std::thread::spawn(move || {
                let sa = make_sockaddr_v4([127, 0, 0, 1], 3000 + i as u16);
                let addr: u64 = 0x1000 + (i as u64 * 0x100);

                let mut reader = MockMemReader::new();
                reader.add_region(addr, sa.clone());

                let notif = make_notif(42, [3, addr, sa.len() as u64, 0, 0, 0], 1000 + i);
                let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
                assert!(result.is_ok(), "thread {i} connect handler failed");
                result.unwrap().0
            })
        })
        .collect();

    for (i, h) in handles.into_iter().enumerate() {
        let action = h.join().unwrap_or_else(|_| panic!("thread {i} panicked"));
        assert_eq!(
            action.action,
            Action::Allow,
            "thread {i} should allow localhost connect"
        );
    }
}

/// Mixed handlers (connect, execve, openat) running concurrently — no panics.
#[test]
fn concurrent_mixed_handlers_no_race() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();

    let mut handles = Vec::new();

    // 5 connect threads
    for i in 0..5 {
        let policy = policy.clone();
        handles.push(std::thread::spawn(move || {
            let sa = make_sockaddr_v4([127, 0, 0, 1], 8080);
            let addr: u64 = 0x2000 + (i as u64 * 0x100);

            let mut reader = MockMemReader::new();
            reader.add_region(addr, sa.clone());

            let notif = make_notif(42, [3, addr, sa.len() as u64, 0, 0, 0], 2000 + i);
            let result = handle_connect(&notif, &reader, &policy, ExecutionMode::Enforce);
            assert!(result.is_ok(), "connect thread {i} failed");
        }));
    }

    // 5 execve threads
    for i in 0..5 {
        let policy = policy.clone();
        handles.push(std::thread::spawn(move || {
            let path = b"/usr/local/bin/bun\0";
            let addr: u64 = 0x3000 + (i as u64 * 0x100);

            let mut reader = MockMemReader::new();
            reader.add_region(addr, path.to_vec());

            let notif = make_notif(59, [addr, 0, 0, 0, 0, 0], 3000 + i);
            let result = handle_execve(&notif, &reader, &policy, ExecutionMode::Enforce);
            assert!(result.is_ok(), "execve thread {i} failed");
        }));
    }

    // 5 openat threads
    for i in 0..5 {
        let policy = policy.clone();
        handles.push(std::thread::spawn(move || {
            let path = b"/app/data/file.txt\0";
            let addr: u64 = 0x4000 + (i as u64 * 0x100);

            let mut reader = MockMemReader::new();
            reader.add_region(addr, path.to_vec());

            // openat(AT_FDCWD, path, flags, mode)
            let at_fdcwd = (-100i64) as u64;
            let notif = make_notif(257, [at_fdcwd, addr, 0, 0, 0, 0], 4000 + i);
            let result = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce);
            assert!(result.is_ok(), "openat thread {i} failed");
        }));
    }

    for (i, h) in handles.into_iter().enumerate() {
        h.join().unwrap_or_else(|_| panic!("thread {i} panicked"));
    }
}
