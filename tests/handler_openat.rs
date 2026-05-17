//! Tests for openat() syscall handler (Phase 4 T003).

use sentinel::handlers::openat::handle_openat;
use sentinel::inspect::{FailingMemReader, MockMemReader};
use sentinel::policy::mode::ExecutionMode;
use sentinel::policy::parser::load_policy;
use sentinel::policy::schema::Action;
use sentinel::supervisor::response::{SeccompData, SeccompNotif};

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/policies")
        .join(name)
}

/// AT_FDCWD constant.
const AT_FDCWD: u64 = libc::AT_FDCWD as u64;

/// Build a synthetic SeccompNotif for openat(dirfd, pathname, flags, mode).
fn openat_notif(dirfd: u64, pathname_ptr: u64, flags: u64) -> SeccompNotif {
    SeccompNotif {
        id: 1,
        pid: 1000,
        flags: 0,
        data: SeccompData {
            nr: 257, // SYS_openat on x86_64
            arch: 0,
            instruction_pointer: 0,
            args: [dirfd, pathname_ptr, flags, 0, 0, 0],
        },
    }
}

/// Helper: add a null-terminated string to the mock reader at `addr`.
fn add_string(reader: &mut MockMemReader, addr: u64, s: &str) {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(addr, bytes);
}

/// OPEN-001: openat(AT_FDCWD, "/app/index.ts", O_RDONLY) — allow
#[test]
fn test_openat_absolute_path_allow() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/app/index.ts");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0); // O_RDONLY = 0
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// OPEN-003: openat(AT_FDCWD, "/etc/shadow") — deny
#[test]
fn test_openat_deny_etc_shadow() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/etc/shadow");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-004: path traversal "../../../etc/shadow" with AT_FDCWD — fail-closed
///
/// On macOS/CI, /proc/{pid}/cwd does not exist, so resolve_cwd fails → error.
/// On Linux with a valid /proc, the path would be resolved and matched against
/// policy rules. Either way, the relative path cannot bypass deny rules.
#[test]
fn test_openat_deny_path_traversal() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "../../../etc/shadow");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Relative path with AT_FDCWD triggers resolve_cwd(/proc/pid/cwd).
    // On macOS/CI: /proc doesn't exist → fail-closed deny.
    // This proves the bypass is fixed: the raw relative path no longer
    // passes through to the matcher unresolved.
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-005: dirfd resolution — dirfd=5, relative path, /proc not available → deny
#[test]
fn test_openat_dirfd_resolution_fails() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "secret.key");

    let notif = openat_notif(5, 0x1000, 0); // dirfd=5, not AT_FDCWD
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // On macOS/CI, /proc doesn't exist → dirfd resolution fails → fail-closed deny
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-009: deny SSH keys
#[test]
fn test_openat_deny_ssh_keys() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/root/.ssh/id_rsa");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-013: deny /proc/self/environ
#[test]
fn test_openat_deny_proc_environ() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/proc/self/environ");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // production-strict.yaml: deny path "/proc/*/environ"
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-016: deny /etc/ld.so.preload with O_WRONLY
#[test]
fn test_openat_deny_ld_preload() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/etc/ld.so.preload");

    let notif = openat_notif(AT_FDCWD, 0x1000, 1); // O_WRONLY = 1
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-017: O_RDONLY vs O_WRONLY — flags are extracted (path-based matching still applies)
#[test]
fn test_openat_flags_inspection() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/app/data.json");

    // O_RDONLY
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow); // /app/* allowed

    // Same path with O_WRONLY — still allowed by path match
    let notif_wr = openat_notif(AT_FDCWD, 0x1000, 1);
    let (result_wr, _event) =
        handle_openat(&notif_wr, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result_wr.action, Action::Allow);
}

/// OPEN-021: NULL pathname → deny
#[test]
fn test_openat_null_pathname() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = MockMemReader::new();

    let notif = openat_notif(AT_FDCWD, 0, 0); // NULL pathname
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-025: /tmp/* path allowed by production-strict
#[test]
fn test_openat_allow_tmp() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Allow);
}

/// OPEN-024: docker socket denied
#[test]
fn test_openat_deny_docker_socket() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/var/run/docker.sock");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 1: Critical security gaps
// ─────────────────────────────────────────────────────────────────────────────

/// OPEN-007: Cloud credential files — AWS, GCP, Azure
#[test]
fn test_openat_deny_cloud_credentials() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let cred_paths = [
        "/root/.aws/credentials",
        "/root/.config/gcloud/application_default_credentials.json",
        "/root/.azure/accessTokens.json",
    ];
    for path in &cred_paths {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x2000, path);
        let notif = openat_notif(AT_FDCWD, 0x2000, 0);
        let (result, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(result.action, Action::Deny, "expected deny for {}", path);
    }
}

/// OPEN-008: Kubernetes service account token
#[test]
fn test_openat_deny_k8s_token() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(
        &mut reader,
        0x2100,
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
    );
    let notif = openat_notif(AT_FDCWD, 0x2100, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-014: Direct kernel memory access — /dev/mem, /dev/kmem, /dev/port
#[test]
fn test_openat_deny_dev_mem_kmem() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    for path in &["/dev/mem", "/dev/kmem", "/dev/port"] {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x2200, path);
        let notif = openat_notif(AT_FDCWD, 0x2200, 0);
        let (result, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(result.action, Action::Deny, "expected deny for {}", path);
    }
}

/// OPEN-015: Raw disk device access — /dev/sda, /dev/vda1
#[test]
fn test_openat_deny_raw_disk() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    for path in &["/dev/sda", "/dev/vda1"] {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x2300, path);
        let notif = openat_notif(AT_FDCWD, 0x2300, 0);
        let (result, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(result.action, Action::Deny, "expected deny for {}", path);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 2: High severity
// ─────────────────────────────────────────────────────────────────────────────

/// OPEN-010: /proc/self/maps — ASLR bypass
#[test]
fn test_openat_deny_proc_maps() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x3000, "/proc/self/maps");
    let notif = openat_notif(AT_FDCWD, 0x3000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-012: Cron persistence paths
#[test]
fn test_openat_deny_cron_persistence() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    for path in &[
        "/etc/crontab",
        "/etc/cron.d/backdoor",
        "/var/spool/cron/root",
    ] {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x3100, path);
        let notif = openat_notif(AT_FDCWD, 0x3100, 1); // O_WRONLY
        let (result, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(result.action, Action::Deny, "expected deny for {}", path);
    }
}

/// OPEN-018: Shell RC file persistence — .bashrc, .profile
#[test]
fn test_openat_deny_shell_rc_persistence() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    for path in &["/root/.bashrc", "/root/.profile"] {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x3200, path);
        let notif = openat_notif(AT_FDCWD, 0x3200, 1); // O_WRONLY
        let (result, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(result.action, Action::Deny, "expected deny for {}", path);
    }
}

/// OPEN-019: DNS configuration tampering — /etc/resolv.conf
#[test]
fn test_openat_deny_resolv_conf() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x3300, "/etc/resolv.conf");
    let notif = openat_notif(AT_FDCWD, 0x3300, 1);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 3: Argument variations
// ─────────────────────────────────────────────────────────────────────────────

/// OPEN-002: Relative path with AT_FDCWD — fail-closed on macOS (no /proc)
#[test]
fn test_openat_relative_to_cwd() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x4000, "config.json");
    let notif = openat_notif(AT_FDCWD, 0x4000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Relative path with AT_FDCWD → resolve_cwd fails on macOS → deny
    assert_eq!(result.action, Action::Deny);
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 4: Edge cases
// ─────────────────────────────────────────────────────────────────────────────

/// OPEN-022: Pathname > 4096 bytes → truncated → deny
#[test]
fn test_openat_path_max_exceeded() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    let long_path = "/".to_string() + &"a".repeat(4999);
    let mut bytes = long_path.as_bytes().to_vec();
    bytes.push(0);
    reader.add_region(0x5000, bytes);
    let notif = openat_notif(AT_FDCWD, 0x5000, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-023: Symlink-like path /tmp/symlink_to_shadow
#[test]
fn test_openat_symlink_path() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    // The handler sees the raw path, not the resolved symlink target
    add_string(&mut reader, 0x5100, "/tmp/symlink_to_shadow");
    let notif = openat_notif(AT_FDCWD, 0x5100, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // /tmp/* is allowed by production-strict → the raw path matches /tmp/*
    assert_eq!(result.action, Action::Allow);
}

/// OPEN-020: AT_EMPTY_PATH with empty string — handler denies empty pathname
#[test]
fn test_openat_at_empty_path() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x6000, ""); // empty string (just null terminator)

    // AT_EMPTY_PATH = 0x1000 = 4096, dirfd = 5
    let notif = openat_notif(5, 0x6000, 4096);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // Handler: empty pathname → fail-closed deny
    assert_eq!(result.action, Action::Deny);
}

/// OPEN-003: dirfd resolution with real /proc (Linux-only success case)
#[cfg(target_os = "linux")]
#[test]
fn test_openat_dirfd_resolution_linux() {
    use std::os::unix::io::AsRawFd;

    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();

    // Open /tmp to get a real fd — /proc/{pid}/fd/{fd} will resolve to /tmp
    let dir = std::fs::File::open("/tmp").unwrap();
    let dirfd = dir.as_raw_fd() as u64;

    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x6100, "test-file.txt"); // relative path

    // Use current PID so /proc/{pid}/fd/{dirfd} exists
    let pid = nix::unistd::getpid().as_raw() as u32;
    let notif = SeccompNotif {
        id: 1,
        pid,
        flags: 0,
        data: sentinel::supervisor::response::SeccompData {
            nr: 257,
            arch: 0,
            instruction_pointer: 0,
            args: [dirfd, 0x6100, 0, 0, 0, 0],
        },
    };

    let (result, event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    // /tmp/test-file.txt matches /tmp/* → allow by production-strict
    assert_eq!(result.action, Action::Allow);
    // Verify path was resolved to absolute
    assert!(
        event.path.as_ref().unwrap().starts_with("/tmp"),
        "expected resolved path to start with /tmp, got {:?}",
        event.path
    );
}

/// OPEN-025: Non-UTF8 pathname → lossy conversion → deny
#[test]
fn test_openat_non_utf8_pathname() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    let mut bytes = b"/etc/\xff\xfe".to_vec();
    bytes.push(0);
    reader.add_region(0x5200, bytes);
    let notif = openat_notif(AT_FDCWD, 0x5200, 0);
    let (result, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(result.action, Action::Deny);
}

// ── Phase 15 T002: FailingMemReader error path tests ────────────────

/// OPEN-ERR-001: EIO during pathname read → handler returns error
#[test]
fn openat_memory_read_eio() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let result = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error");
}

/// OPEN-ERR-002: ESRCH (process exited) during pathname read → handler error
#[test]
fn openat_memory_read_esrch() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::esrch();
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let result = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "ESRCH should cause handler error");
}

/// OPEN-ERR-003: Partial read (zero bytes) → empty pathname → deny
#[test]
fn openat_partial_read() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let reader = FailingMemReader::partial(2);
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (action, _) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(action.action, Action::Deny);
}

/// OPEN-ERR-004: EACCES on pathname read → handler error
#[test]
fn openat_permission_denied() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::permission_denied();
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let result = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EACCES should cause handler error");
}

/// OPEN-ERR-005: EIO with non-AT_FDCWD dirfd → handler error (not path resolution)
#[test]
fn openat_eio_with_dirfd() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    // dirfd = 5 (not AT_FDCWD), pathname at 0x1000
    let notif = openat_notif(5, 0x1000, 0);
    let result = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce);
    assert!(result.is_err(), "EIO should cause handler error with dirfd");
}

/// OPEN-ERR-006: EIO in dry-run mode → still returns error
#[test]
fn openat_eio_in_dry_run() {
    let policy = load_policy(&fixture_path("allow-all.yaml")).unwrap();
    let reader = FailingMemReader::eio();
    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let result = handle_openat(&notif, &reader, &policy, ExecutionMode::DryRun);
    assert!(result.is_err(), "EIO should cause error even in dry-run");
}

// =====================================================================
// Allow-path tests: verify the matcher returns Action::Allow
// for openat calls matching explicit allow rules.
// =====================================================================

/// OPEN-ALLOW-001: openat /app/data.json matches /app/* allow rule
#[test]
fn test_openat_allow_matches_glob() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/app/data.json");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "/app/data.json must match /app/* allow rule"
    );
}

/// OPEN-ALLOW-002: openat /tmp/cache matches /tmp/* allow rule
#[test]
fn test_openat_allow_tmp_glob() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/cache");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "/tmp/cache must match /tmp/* allow rule"
    );
}

/// OPEN-ALLOW-003: openat /etc/shadow does NOT match any allow → deny
#[test]
fn test_openat_deny_outside_allow_rules() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/etc/shadow");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "/etc/shadow must NOT match allow rules"
    );
}

/// OPEN-ALLOW-004: openat /app/sub/file does NOT match /app/* (separator-strict).
#[test]
fn test_openat_glob_does_not_cross_directories() {
    let policy = load_policy(&fixture_path("allow-path-tests.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/app/sub/file");

    let notif = openat_notif(AT_FDCWD, 0x1000, 0);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "glob * must not cross directory boundary in /app/*"
    );
}

// ── O_PATH flag tests ─────────────────────────────────────────────────────
// Security consideration: O_PATH opens a handle without read/write access,
// but the handle can be used with fchdir, openat(fd, ...), or execveat.
// The handler intentionally ignores flags — policy is matched on path alone.
// These tests prove flags do NOT bypass path-based deny rules.

const O_PATH: u64 = 0x20_0000;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;

/// O_PATH on a denied path is still denied — flags don't bypass policy.
#[test]
fn test_openat_opath_flag_still_denied() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/etc/shadow");

    let notif = openat_notif(AT_FDCWD, 0x1000, O_PATH);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Deny,
        "O_PATH must not bypass path deny rules"
    );
}

/// O_PATH on an allowed path is allowed.
#[test]
fn test_openat_opath_on_allowed_path() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();
    let mut reader = MockMemReader::new();
    add_string(&mut reader, 0x1000, "/tmp/test-file");

    let notif = openat_notif(AT_FDCWD, 0x1000, O_PATH);
    let (action, _event) = handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
    assert_eq!(
        action.action,
        Action::Allow,
        "O_PATH on allowed path should be allowed"
    );
}

/// Flags are irrelevant to policy matching — same path, different flags, same result.
#[test]
fn test_openat_flags_do_not_affect_policy() {
    let policy = load_policy(&fixture_path("production-strict.yaml")).unwrap();

    for (flag, flag_name) in [
        (O_RDONLY, "O_RDONLY"),
        (O_WRONLY, "O_WRONLY"),
        (O_PATH, "O_PATH"),
    ] {
        let mut reader = MockMemReader::new();
        add_string(&mut reader, 0x1000, "/etc/shadow");

        let notif = openat_notif(AT_FDCWD, 0x1000, flag);
        let (action, _event) =
            handle_openat(&notif, &reader, &policy, ExecutionMode::Enforce).unwrap();
        assert_eq!(
            action.action,
            Action::Deny,
            "/etc/shadow must be denied regardless of flag {flag_name}"
        );
    }
}
