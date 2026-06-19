//! Pre-fork Landlock ABI probe + best-effort degradation decision.
//!
//! At startup the PARENT probes whether the running kernel implements Landlock,
//! using a **raw `landlock_create_ruleset(VERSION)` syscall**. There is **no**
//! public crate API for the runtime ABI in `landlock` 0.4.5 (`LandlockStatus::
//! current()` is private; `ABI::from(i32)` only converts an already-known int),
//! so the raw syscall — identical in form to the crate's own private
//! `current()` — is the actual method.
//!
//! ## The probe is parent-safe (never Landlocks the parent — §6.3)
//!
//! With the `VERSION` flag the syscall returns the **ABI version number as a
//! positive int** on success (NOT a file descriptor — there is nothing to
//! close); a real ruleset fd is only returned by an *attr-based* create with a
//! non-NULL attr pointer + size, which is NOT this form. The bare version probe
//! issues **no** `landlock_restrict_self` and creates no ruleset to restrict
//! against, so running it in the parent does not Landlock it.
//!
//! ## The degradation ladder
//!
//! ```text
//! probe landlock_create_ruleset(VERSION)
//!   ├─ v >= 1  → Install(v)            → child runs the builder (Tier-1)
//!   ├─ ENOSYS  → Degrade(Enosys)       → Tier-0 + warning (kernel lacks Landlock)
//!   └─ EOPNOTSUPP → Degrade(DisabledAtBoot) → Tier-0 + warning (built, off at boot)
//! ```
//!
//! INSTALL-vs-DEGRADE is decided here, **pre-fork**; the child only builds the
//! ruleset when [`LandlockDecision::should_install`] is true. A degrade emits a
//! structured `landlock_unavailable` warning and proceeds Tier-0 with the
//! existing (openat-free) seccomp set — **`openat` is NEVER re-added to seccomp**
//! on any degrade path (this type carries no hook to mutate the seccomp set).

use super::DegradeReason;

/// uapi `LANDLOCK_CREATE_RULESET_VERSION` flag (value `1`). Passed as the `flags`
/// argument to `landlock_create_ruleset` to request the supported ABI version
/// instead of creating a ruleset.
#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;

/// The pre-fork install-vs-degrade decision.
///
/// A leaf type by design: a degrade carries ONLY its reason and exposes no hook
/// to mutate the seccomp set, so the degrade path can never re-arm `openat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockDecision {
    /// Kernel reports Landlock ABI `>= 1`. The forked child runs the builder.
    /// The carried int is the **ABI version number**, not a file descriptor.
    Install(i32),
    /// Landlock is unavailable (ENOSYS / EOPNOTSUPP). Skip the ruleset, emit a
    /// structured warning, and run Tier-0 — `openat` is NOT re-armed.
    Degrade(DegradeReason),
}

impl LandlockDecision {
    /// `true` iff the forked child should build + apply the ruleset.
    pub fn should_install(&self) -> bool {
        matches!(self, Self::Install(_))
    }
}

/// Map a raw `landlock_create_ruleset(VERSION)` return value + `errno` to a
/// [`LandlockDecision`]. Pure + platform-neutral — unit-testable on every host.
///
/// - `v >= 1` → `Install(v)` (the positive return is the ABI version int).
/// - `v <= 0`, `errno == EOPNOTSUPP` → `Degrade(DisabledAtBoot)` (built but
///   disabled at boot).
/// - `v <= 0`, any other errno (incl. `ENOSYS`) → `Degrade(Enosys)`
///   (not-implemented; fail-safe to Tier-0, never a parent-aborting hard error).
///
/// `v == 0` (`ABI::Unsupported`) degrades rather than installs.
pub fn decision_from_probe(v: i64, errno: i32) -> LandlockDecision {
    if v >= 1 {
        // The positive return is the ABI version number, not a file descriptor —
        // nothing to close. Saturate into i32 (ABI values are small).
        let abi = i32::try_from(v).unwrap_or(i32::MAX);
        LandlockDecision::Install(abi)
    } else if errno == libc::EOPNOTSUPP {
        LandlockDecision::Degrade(DegradeReason::DisabledAtBoot)
    } else {
        // ENOSYS (kernel not built with Landlock) and any other failure degrade
        // to Tier-0 — fail-safe, never abort the parent.
        LandlockDecision::Degrade(DegradeReason::Enosys)
    }
}

/// Build the structured warning record emitted when Landlock degrades to Tier-0.
///
/// Shape: `{ "event": "landlock_unavailable", "reason": <reason>, "action":
/// "tier0_fallback" }` — a single JSON line written via the crate's `emit_log`.
pub fn landlock_unavailable_warning(reason: DegradeReason) -> serde_json::Value {
    serde_json::json!({
        "event": "landlock_unavailable",
        "reason": reason.as_reason_str(),
        "action": "tier0_fallback",
    })
}

/// Probe the running kernel's Landlock ABI via a raw, parent-safe syscall.
///
/// Linux: issues `landlock_create_ruleset(NULL, 0, VERSION)` — returns the ABI
/// version int (`>= 1`) on success or `< 0` with `errno` set. Maps the result
/// via [`decision_from_probe`]. Issues no `restrict_self` and creates no
/// ruleset, so it does NOT Landlock the calling (parent) process (§6.3).
#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> LandlockDecision {
    // SAFETY: `landlock_create_ruleset` with a NULL attr pointer, size 0, and the
    // VERSION flag is a pure capability query. It allocates no fd and creates no
    // ruleset; the only effect is returning the supported ABI version (or -errno).
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    let errno = if v < 0 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOSYS)
    } else {
        0
    };
    decision_from_probe(v, errno)
}

/// Non-Linux stub — Landlock is a Linux LSM. Always degrades (ENOSYS-equivalent).
/// Keeps the macOS dev build compiling; production only probes on Linux.
#[cfg(not(target_os = "linux"))]
pub fn probe_landlock_abi() -> LandlockDecision {
    LandlockDecision::Degrade(DegradeReason::Enosys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_returns_are_install() {
        for v in [1, 2, 3, 6, 7] {
            assert_eq!(
                decision_from_probe(v, 0),
                LandlockDecision::Install(v as i32)
            );
        }
    }

    #[test]
    fn enosys_degrades_as_enosys() {
        assert_eq!(
            decision_from_probe(-1, libc::ENOSYS),
            LandlockDecision::Degrade(DegradeReason::Enosys)
        );
    }

    #[test]
    fn eopnotsupp_degrades_as_disabled_at_boot() {
        assert_eq!(
            decision_from_probe(-1, libc::EOPNOTSUPP),
            LandlockDecision::Degrade(DegradeReason::DisabledAtBoot)
        );
    }

    #[test]
    fn zero_and_other_errno_degrade() {
        assert!(!decision_from_probe(0, 0).should_install());
        assert!(!decision_from_probe(-1, libc::EPERM).should_install());
    }

    #[test]
    fn warning_record_has_the_three_fields() {
        let v = landlock_unavailable_warning(DegradeReason::DisabledAtBoot);
        assert_eq!(v["event"], "landlock_unavailable");
        assert_eq!(v["reason"], "disabled_at_boot");
        assert_eq!(v["action"], "tier0_fallback");
    }

    #[test]
    fn install_means_install_degrade_means_not() {
        assert!(LandlockDecision::Install(6).should_install());
        assert!(!LandlockDecision::Degrade(DegradeReason::Enosys).should_install());
    }
}
