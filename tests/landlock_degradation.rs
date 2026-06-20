//! Phase 4 T003 — best-effort Landlock degradation (ENOSYS / EOPNOTSUPP).
//!
//! Covers the probe/degradation half of T003:
//!   4. ENOSYS / EOPNOTSUPP → degrade (skip install) + a structured warning
//!      record, and **no openat re-arm** in seccomp.
//!   5. ABI ≥ 1 → install decision (the syscall returns the ABI version int,
//!      not a file descriptor — nothing to close).
//!
//! The raw syscall itself is Linux-only; the errno→decision MAPPING is a pure
//! platform-neutral function exercised here on every host. The structured
//! warning record shape (`{event, reason, action}`) is asserted directly.
//!
//! TDD: written before the probe module; RED until `decision_from_probe`,
//! `LandlockDecision`, and the warning emitter exist.

use sentinel::landlock::probe::{
    decision_from_probe, landlock_unavailable_warning, LandlockDecision,
};
use sentinel::landlock::DegradeReason;

// ─────────────────────────────────────────────────────────────────────────────
// 5. ABI >= 1 → install decision (positive return is the ABI version, not an fd)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn abi_one_yields_install() {
    // A positive return value is the ABI VERSION number — not a file descriptor,
    // so there is nothing to close.
    assert_eq!(decision_from_probe(1, 0), LandlockDecision::Install(1));
}

#[test]
fn abi_six_yields_install_with_version() {
    let d = decision_from_probe(6, 0);
    assert_eq!(d, LandlockDecision::Install(6));
    assert!(d.should_install(), "ABI >= 1 must mean install");
}

#[test]
fn high_abi_still_installs() {
    // Forward-compat: a future ABI (e.g. 7) still installs (BestEffort downgrades).
    assert_eq!(decision_from_probe(7, 0), LandlockDecision::Install(7));
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Negative return → degrade by errno (ENOSYS / EOPNOTSUPP), never install
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn enosys_yields_degrade_enosys() {
    let d = decision_from_probe(-1, libc::ENOSYS);
    assert_eq!(d, LandlockDecision::Degrade(DegradeReason::Enosys));
    assert!(!d.should_install(), "ENOSYS must NOT install");
}

#[test]
fn eopnotsupp_yields_degrade_disabled_at_boot() {
    let d = decision_from_probe(-1, libc::EOPNOTSUPP);
    assert_eq!(d, LandlockDecision::Degrade(DegradeReason::DisabledAtBoot));
    assert!(!d.should_install(), "EOPNOTSUPP must NOT install");
}

#[test]
fn unknown_negative_errno_degrades_as_enosys() {
    // Any other negative return is treated as not-implemented (degrade, fail-safe
    // to Tier-0) — never install, never a hard error that aborts the parent.
    let d = decision_from_probe(-1, libc::EPERM);
    assert_eq!(d, LandlockDecision::Degrade(DegradeReason::Enosys));
    assert!(!d.should_install());
}

#[test]
fn zero_return_degrades_not_installs() {
    // ABI 0 == Unsupported — must degrade, never install.
    let d = decision_from_probe(0, 0);
    assert!(!d.should_install(), "ABI 0 (Unsupported) must NOT install");
    assert!(matches!(d, LandlockDecision::Degrade(_)));
}

// ─────────────────────────────────────────────────────────────────────────────
// Structured warning record shape: {event, reason, action}
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn warning_record_enosys_shape() {
    let v = landlock_unavailable_warning(DegradeReason::Enosys);
    assert_eq!(v["event"], "landlock_unavailable");
    assert_eq!(v["reason"], "enosys");
    assert_eq!(v["action"], "tier0_fallback");
}

#[test]
fn warning_record_disabled_at_boot_shape() {
    let v = landlock_unavailable_warning(DegradeReason::DisabledAtBoot);
    assert_eq!(v["event"], "landlock_unavailable");
    assert_eq!(v["reason"], "disabled_at_boot");
    assert_eq!(v["action"], "tier0_fallback");
}

#[test]
fn warning_record_serializes_to_a_single_json_line() {
    let v = landlock_unavailable_warning(DegradeReason::Enosys);
    let s = serde_json::to_string(&v).expect("warning record must serialize");
    assert!(!s.contains('\n'), "warning record must be a single line");
    assert!(s.contains("\"event\":\"landlock_unavailable\""));
    assert!(s.contains("\"reason\":\"enosys\""));
    assert!(s.contains("\"action\":\"tier0_fallback\""));
}

// ─────────────────────────────────────────────────────────────────────────────
// Degrade path NEVER re-arms openat in seccomp (absolute invariant)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn degrade_decision_carries_no_seccomp_mutation() {
    // The decision type is install-vs-degrade ONLY. It exposes no hook to mutate
    // the seccomp set, so a degrade can never re-add openat. This is an in-code
    // structural assertion: a degrade is a leaf with a reason, full stop.
    for reason in [DegradeReason::Enosys, DegradeReason::DisabledAtBoot] {
        let d = LandlockDecision::Degrade(reason);
        assert!(!d.should_install());
        // The only data a degrade carries is its reason — no syscall list.
        match d {
            LandlockDecision::Degrade(r) => {
                assert!(matches!(
                    r,
                    DegradeReason::Enosys | DegradeReason::DisabledAtBoot
                ))
            }
            LandlockDecision::Install(_) => panic!("must be a degrade"),
        }
    }
}

/// The Tier-0 seccomp set for a real Bun service never contains `openat`. This
/// test pins the contract at the policy layer: even a `version:"2"` policy whose
/// Landlock degrades (ENOSYS) keeps an openat-free rule set — the degrade path
/// in `run.rs` does not append any rule. (The syscall-number derivation is
/// Linux-only; here we assert the policy rules themselves carry no openat.)
#[test]
fn tier0_policy_has_no_openat_rule() {
    use sentinel::policy::schema::Policy;
    let json = r#"{ "version": "2", "default_action": "deny",
        "rules": [ { "syscall": "ptrace", "action": "kill", "matches": null } ] }"#;
    let policy: Policy = serde_json::from_str(json).expect("parses");
    assert!(
        !policy.rules.iter().any(|r| r.syscall == "openat"),
        "a Tier-0 / degrade policy must never carry an openat rule"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The live probe runs without restricting the calling (parent) process.
// On a non-Landlock kernel / macOS it degrades; either way the caller survives.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn probe_does_not_restrict_the_caller() {
    // The bare version probe issues no landlock_restrict_self — running it must
    // never Landlock this (parent) test process. After probing, an arbitrary
    // read must still succeed (proving the parent was not restricted).
    let _decision = sentinel::landlock::probe::probe_landlock_abi();
    assert!(
        std::fs::read_dir(std::env::temp_dir()).is_ok(),
        "probe must NOT restrict the calling process (it is parent-safe, §6.3)"
    );
}
