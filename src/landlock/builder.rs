//! Token-faithful Landlock ruleset builder + `restrict_self` outcome mapping.
//!
//! The real enforcement path is Linux-only (the `landlock` crate references
//! `libc::prctl`/`PR_SET_NO_NEW_PRIVS`). A non-Linux stub keeps the macOS dev
//! build compiling; it returns [`LandlockError::Unsupported`] (never reached in
//! production, which only invokes the builder inside the Linux-only forked
//! child). See the module docs in [`super`] for the token-faithful rationale.

use super::error::LandlockError;

/// Result of applying a Landlock ruleset to the calling thread.
///
/// Platform-neutral so the macOS stub, the live Linux path, and the
/// pure status-mapping function all share one return shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockOutcome {
    /// The ruleset was enforced (`FullyEnforced` or `PartiallyEnforced`).
    Enforced,
    /// The kernel does not support Landlock (`NotImplemented` = ENOSYS, or
    /// `NotEnabled` = EOPNOTSUPP / disabled-at-boot). The caller degrades to
    /// Tier-0 and emits a structured warning — `openat` is NOT re-armed.
    Degraded(DegradeReason),
}

/// Why Landlock degraded to Tier-0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradeReason {
    /// Landlock not built into the running kernel (`ENOSYS`).
    Enosys,
    /// Landlock built but disabled at boot (`EOPNOTSUPP`).
    DisabledAtBoot,
}

impl DegradeReason {
    /// The stable `reason` string for the structured `landlock_unavailable`
    /// warning event (`{event, reason, action}`).
    pub fn as_reason_str(&self) -> &'static str {
        match self {
            Self::Enosys => "enosys",
            Self::DisabledAtBoot => "disabled_at_boot",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Linux: the real builder + restrict_self path.
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux {
    use super::{DegradeReason, LandlockError, LandlockOutcome};
    use crate::landlock::{Grant, LandlockAccess, LandlockBlock};
    // `Access` (from_all/from_read) is intentionally NOT imported here — the
    // builder is token-faithful and never calls those superset helpers. The
    // test module imports `Access` itself to assert the handled set differs from
    // `from_all(V6)`.
    use landlock::{
        path_beneath_rules, AccessFs, BitFlags, CompatLevel, Compatible, LandlockStatus, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };

    /// Map one contract token to its `landlock` crate `AccessFs` variant.
    ///
    /// Token-faithful: each token maps to exactly one variant, never a superset
    /// (`from_all`/`from_read` are deliberately NOT used — they would add
    /// `Execute`/`ReadDir` and break real Bun's exec / over-grant).
    pub(super) fn to_access_fs(token: LandlockAccess) -> AccessFs {
        match token {
            LandlockAccess::ReadFile => AccessFs::ReadFile,
            LandlockAccess::ReadDir => AccessFs::ReadDir,
            LandlockAccess::WriteFile => AccessFs::WriteFile,
            LandlockAccess::MakeReg => AccessFs::MakeReg,
            LandlockAccess::RemoveFile => AccessFs::RemoveFile,
            LandlockAccess::Truncate => AccessFs::Truncate,
        }
    }

    /// Fold a token slice into a `BitFlags<AccessFs>` mask, token-by-token.
    pub(super) fn fold_mask(tokens: &[LandlockAccess]) -> BitFlags<AccessFs> {
        let mut mask = BitFlags::<AccessFs>::empty();
        for tok in tokens {
            mask |= to_access_fs(*tok);
        }
        mask
    }

    /// Explicit `prctl(PR_SET_NO_NEW_PRIVS, 1, ..)`, return-checked.
    ///
    /// Redundant-by-design: `restrict_self()` sets NNP on every path. Kept as
    /// belt-and-suspenders for the `has_syscalls == false` Bun path where the
    /// usual NNP site (`filter.rs:172`) is skipped. Idempotent; never `unwrap`.
    fn set_no_new_privs() -> Result<(), LandlockError> {
        // SAFETY: prctl with PR_SET_NO_NEW_PRIVS is always memory-safe; the
        // trailing args are ignored for this command.
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if ret != 0 {
            return Err(LandlockError::NoNewPrivs(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Pure mapping from a `restrict_self()` status to a [`LandlockOutcome`].
    ///
    /// Takes the two status components separately so it is unit-testable with
    /// synthesized values (`RestrictionStatus` is `#[non_exhaustive]` and not
    /// externally constructible). The `restrict_self()` `Err(..)` branch is the
    /// genuine fail-closed path and is handled at the call site, NOT here.
    ///
    /// - `FullyEnforced | PartiallyEnforced` → enforced.
    /// - `NotEnforced` + `NotImplemented` → degrade (ENOSYS).
    /// - `NotEnforced` + `NotEnabled` → degrade (disabled-at-boot).
    /// - `NotEnforced` + `Available` → should-not-happen guard → hard error.
    pub(super) fn map_restriction_status(
        ruleset: &RulesetStatus,
        landlock: &LandlockStatus,
    ) -> Result<LandlockOutcome, LandlockError> {
        match ruleset {
            RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => {
                Ok(LandlockOutcome::Enforced)
            }
            RulesetStatus::NotEnforced => match landlock {
                LandlockStatus::NotImplemented => {
                    Ok(LandlockOutcome::Degraded(DegradeReason::Enosys))
                }
                LandlockStatus::NotEnabled => {
                    Ok(LandlockOutcome::Degraded(DegradeReason::DisabledAtBoot))
                }
                // Kernel said Landlock is Available yet the ruleset did not
                // enforce — a divergence the pre-fork probe should have ruled
                // out. Fail closed.
                LandlockStatus::Available { .. } => Err(LandlockError::UnexpectedNotEnforced),
            },
        }
    }

    /// Group grants into one `path_beneath_rules` call per distinct mask.
    ///
    /// Returns `(mask, paths)` pairs preserving first-seen order so the emitted
    /// ruleset is deterministic. Grants with an empty mask are skipped (a grant
    /// with no access rights would be a no-op rule).
    fn group_grants_by_mask(grants: &[Grant]) -> Vec<(BitFlags<AccessFs>, Vec<&str>)> {
        let mut groups: Vec<(BitFlags<AccessFs>, Vec<&str>)> = Vec::new();
        for grant in grants {
            let mask = fold_mask(&grant.access);
            if mask.is_empty() {
                continue;
            }
            match groups.iter_mut().find(|(m, _)| *m == mask) {
                Some((_, paths)) => paths.push(grant.path.as_str()),
                None => groups.push((mask, vec![grant.path.as_str()])),
            }
        }
        groups
    }

    /// Build the ruleset token-faithfully and add every grant, returning the
    /// created ruleset. Every fallible `landlock` call composes via `?` because
    /// `path_beneath_rules` yields `Result<_, RulesetError>` and the whole fn
    /// returns `RulesetError`.
    fn build_ruleset(
        block: &LandlockBlock,
    ) -> Result<landlock::RulesetCreated, landlock::RulesetError> {
        // handle_access = the fixture's EXACT tokens (NOT from_all(V6)).
        let handled = fold_mask(&block.handled_access_fs);
        let mut created = Ruleset::default()
            .handle_access(handled)?
            // Explicit-but-default; supplies ABI downgrade for free, no literal.
            .set_compatibility(CompatLevel::BestEffort)
            .create()?;

        // One path_beneath_rules call per distinct mask, masks folded from each
        // grant's access[] — never synthesized via from_all/from_read.
        for (mask, paths) in group_grants_by_mask(&block.grants) {
            created = created.add_rules(path_beneath_rules(paths, mask))?;
        }
        Ok(created)
    }

    /// Build the ruleset from the contract block and apply it to the calling
    /// thread. CHILD-only — the caller guarantees this runs in the forked child
    /// (after seccomp install, before `execvp`), never the parent (T002 wiring).
    pub(super) fn build_and_restrict(
        block: &LandlockBlock,
    ) -> Result<LandlockOutcome, LandlockError> {
        // 1. Explicit NNP first (return-checked, redundant-by-design).
        set_no_new_privs()?;

        // 2. + 3. Build the ruleset token-faithfully with all grants.
        let created = build_ruleset(block).map_err(|e| LandlockError::Ruleset(e.to_string()))?;

        // 4. Apply. `no_new_privs(true)` is the default; restrict_self() sets it
        // regardless. An Err here is the genuine fail-closed path (kernel said
        // yes, syscall failed).
        let status = created
            .no_new_privs(true)
            .restrict_self()
            .map_err(|e| LandlockError::Ruleset(e.to_string()))?;

        map_restriction_status(&status.ruleset, &status.landlock)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::landlock::GOLDEN_FIXTURE_BYTES;
        // `Access` provides `from_all`, used ONLY to assert the handled set is
        // NOT the superset; the production builder never calls it.
        use landlock::{make_bitflags, Access};

        fn golden() -> LandlockBlock {
            serde_json::from_str(GOLDEN_FIXTURE_BYTES).expect("golden fixture parses")
        }

        #[test]
        fn handled_set_is_exactly_the_six_fixture_tokens() {
            let block = golden();
            let handled = fold_mask(&block.handled_access_fs);
            let expected = make_bitflags!(AccessFs::{
                ReadFile | ReadDir | WriteFile | MakeReg | RemoveFile | Truncate
            });
            assert_eq!(
                handled, expected,
                "handled set must be the 6 fixture tokens"
            );
            // Explicitly NOT a superset: no Execute / IoctlDev / Refer.
            assert!(!handled.contains(AccessFs::Execute), "no Execute");
            assert!(!handled.contains(AccessFs::IoctlDev), "no IoctlDev");
            assert!(!handled.contains(AccessFs::Refer), "no Refer");
            assert_ne!(
                handled,
                AccessFs::from_all(landlock::ABI::V6),
                "must NOT equal from_all(V6)"
            );
        }

        fn mask_for(block: &LandlockBlock, path: &str) -> BitFlags<AccessFs> {
            let grant = block
                .grants
                .iter()
                .find(|g| g.path == path)
                .expect("grant present");
            fold_mask(&grant.access)
        }

        #[test]
        fn dev_urandom_mask_is_readfile_alone() {
            let block = golden();
            // The critical assertion: from_read(V6) would add ReadDir+Execute.
            assert_eq!(
                mask_for(&block, "/dev/urandom"),
                BitFlags::from(AccessFs::ReadFile)
            );
        }

        #[test]
        fn file_only_ro_grants_are_readfile_alone() {
            let block = golden();
            for p in ["/etc/localtime", "/etc/ld-musl-aarch64.path"] {
                assert_eq!(
                    mask_for(&block, p),
                    BitFlags::from(AccessFs::ReadFile),
                    "{p} must be ReadFile ONLY"
                );
            }
        }

        #[test]
        fn ro_hierarchy_grants_are_readfile_readdir() {
            let block = golden();
            let expected = AccessFs::ReadFile | AccessFs::ReadDir;
            for p in ["/usr", "/lib", "/app"] {
                assert_eq!(
                    mask_for(&block, p),
                    expected,
                    "{p} must be ReadFile|ReadDir"
                );
            }
        }

        #[test]
        fn tmp_mask_is_all_six_equal_handled() {
            let block = golden();
            let handled = fold_mask(&block.handled_access_fs);
            assert_eq!(mask_for(&block, "/tmp"), handled, "/tmp must be all 6");
        }

        #[test]
        fn grouping_folds_identical_masks() {
            let block = golden();
            let groups = group_grants_by_mask(&block.grants);
            // 3 distinct masks: {ReadFile,ReadDir}, {ReadFile}, all-6.
            assert_eq!(groups.len(), 3, "three distinct masks expected");
            let ro_hier = AccessFs::ReadFile | AccessFs::ReadDir;
            let ro_file = BitFlags::from(AccessFs::ReadFile);
            let rw = fold_mask(&block.handled_access_fs);
            let find = |m: BitFlags<AccessFs>| {
                groups
                    .iter()
                    .find(|(mask, _)| *mask == m)
                    .map(|(_, paths)| paths.clone())
                    .unwrap_or_default()
            };
            assert_eq!(find(ro_hier), vec!["/usr", "/lib", "/app"]);
            assert_eq!(
                find(ro_file),
                vec![
                    "/etc/localtime",
                    "/etc/ld-musl-aarch64.path",
                    "/dev/urandom"
                ]
            );
            assert_eq!(find(rw), vec!["/tmp"]);
        }

        #[test]
        fn empty_mask_grant_is_skipped() {
            let block = LandlockBlock {
                comment: None,
                abi: 6,
                handled_access_fs: vec![LandlockAccess::ReadFile],
                grants: vec![Grant {
                    path: "/nothing".to_string(),
                    access: vec![],
                }],
            };
            assert!(
                group_grants_by_mask(&block.grants).is_empty(),
                "empty-mask grant must be skipped"
            );
        }

        // ── restrict_self status mapping (synthesized statuses) ──────────────

        #[test]
        fn status_fully_enforced_is_enforced() {
            let r = map_restriction_status(
                &RulesetStatus::FullyEnforced,
                &LandlockStatus::Available {
                    effective_abi: landlock::ABI::V6,
                    kernel_abi: None,
                },
            );
            assert_eq!(r.expect("ok"), LandlockOutcome::Enforced);
        }

        #[test]
        fn status_partially_enforced_is_enforced() {
            let r = map_restriction_status(
                &RulesetStatus::PartiallyEnforced,
                &LandlockStatus::Available {
                    effective_abi: landlock::ABI::V3,
                    kernel_abi: None,
                },
            );
            assert_eq!(r.expect("ok"), LandlockOutcome::Enforced);
        }

        #[test]
        fn status_not_enforced_enosys_degrades() {
            let r = map_restriction_status(
                &RulesetStatus::NotEnforced,
                &LandlockStatus::NotImplemented,
            );
            assert_eq!(
                r.expect("ok"),
                LandlockOutcome::Degraded(DegradeReason::Enosys)
            );
        }

        #[test]
        fn status_not_enforced_disabled_degrades() {
            let r =
                map_restriction_status(&RulesetStatus::NotEnforced, &LandlockStatus::NotEnabled);
            assert_eq!(
                r.expect("ok"),
                LandlockOutcome::Degraded(DegradeReason::DisabledAtBoot)
            );
        }

        #[test]
        fn status_not_enforced_but_available_is_hard_error() {
            let r = map_restriction_status(
                &RulesetStatus::NotEnforced,
                &LandlockStatus::Available {
                    effective_abi: landlock::ABI::V6,
                    kernel_abi: None,
                },
            );
            assert!(
                matches!(r, Err(LandlockError::UnexpectedNotEnforced)),
                "NotEnforced + Available must be a fail-closed guard error"
            );
        }

        #[test]
        fn degrade_reason_strings_are_stable() {
            assert_eq!(DegradeReason::Enosys.as_reason_str(), "enosys");
            assert_eq!(
                DegradeReason::DisabledAtBoot.as_reason_str(),
                "disabled_at_boot"
            );
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Public entry — dispatches to the Linux path or the non-Linux stub.
// ─────────────────────────────────────────────────────────────────────────────

/// Build a Landlock ruleset from the coarse-grant policy block and apply it to
/// the **calling thread** via `restrict_self()`.
///
/// MUST be called from the forked child only (T002 wires this after seccomp
/// install, before `execvp`); never the parent. On non-Linux hosts this is a
/// stub returning [`LandlockError::Unsupported`] — production only reaches the
/// builder inside the Linux-only child.
#[cfg(target_os = "linux")]
pub fn build_and_restrict(
    block: &crate::landlock::LandlockBlock,
) -> Result<LandlockOutcome, LandlockError> {
    linux::build_and_restrict(block)
}

/// Non-Linux stub — keeps the macOS dev build compiling. Always errors.
#[cfg(not(target_os = "linux"))]
pub fn build_and_restrict(
    _block: &crate::landlock::LandlockBlock,
) -> Result<LandlockOutcome, LandlockError> {
    Err(LandlockError::Unsupported)
}

#[cfg(all(test, not(target_os = "linux")))]
mod stub_tests {
    use super::*;
    use crate::landlock::LandlockBlock;

    #[test]
    fn stub_returns_unsupported() {
        let block = LandlockBlock {
            comment: None,
            abi: 6,
            handled_access_fs: vec![],
            grants: vec![],
        };
        assert!(matches!(
            build_and_restrict(&block),
            Err(LandlockError::Unsupported)
        ));
    }
}
