//! Landlock ruleset builder for the forked child.
//!
//! Builds an in-kernel Landlock ruleset from the Phase-3 coarse-grant policy
//! block (the frozen golden fixture shape `{abi, handled_access_fs[],
//! grants[]{path, access[]}}`) and applies it to the **calling thread** via
//! `restrict_self()`. This module is the builder + error type + pure helpers
//! ONLY — the lifecycle wiring into the forked child (after seccomp install,
//! before `execvp`, never the parent) lands in T002.
//!
//! ## Token-faithful, not `from_all`/`from_read`
//!
//! Every access mask is folded **token-by-token** from the fixture's
//! `access[]` arrays — never synthesized via the crate's `from_all`/`from_read`
//! helpers, which are supersets (`from_all(V6)` adds `Execute`, which would deny
//! exec on `/usr`+`/lib` and break real Bun; `from_read(V6)` adds
//! `ReadDir`+`Execute`). The fixture's `abi` is a contract marker pinning the
//! token vocabulary, NOT an argument passed to any builder — `CompatLevel::
//! BestEffort` supplies ABI downgrade for free on the live kernel.
//!
//! ## Platform gating
//!
//! The `landlock` crate is Linux-only (references `libc::prctl` /
//! `PR_SET_NO_NEW_PRIVS`), so it is a target-specific dependency. The real
//! enforcement path lives behind `#[cfg(target_os = "linux")]` in
//! [`builder`]; a non-Linux stub keeps the macOS dev build compiling. The
//! platform-neutral schema + pure helpers here are tested on every host.

pub mod builder;
pub mod error;
pub mod probe;

pub use builder::{build_and_restrict, DegradeReason, LandlockOutcome};
pub use error::LandlockError;
pub use probe::{probe_landlock_abi, LandlockDecision};

use serde::{Deserialize, Serialize};

/// A single Landlock access-right token, mirroring the `LandlockAccessEnum`
/// values emitted Hive-side (`src/shield/sentinel-schema.ts`). Serde round-trips
/// the snake_case strings verbatim so the Rust parser accepts the frozen golden
/// fixture byte-for-byte.
///
/// Platform-neutral by design: the mapping to the `landlock` crate's `AccessFs`
/// variant is Linux-only (see [`builder`]); this enum + the token-folding logic
/// compile and test everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockAccess {
    /// Open a file with read access.
    ReadFile,
    /// Open a directory or list its content.
    ReadDir,
    /// Open a file with write access.
    WriteFile,
    /// Create (or rename or link) a regular file.
    MakeReg,
    /// Unlink (or rename) a file.
    RemoveFile,
    /// Truncate a file (V3 / Linux 6.2 — auto-dropped on older kernels).
    Truncate,
}

/// A coarse grant: one filesystem subtree and the access rights allowed under it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Real-fs subtree root (never `/proc`/`/sys`; never `/etc`/`/dev` as a root).
    pub path: String,
    /// Access rights allowed under `path`, folded token-by-token into the mask.
    pub access: Vec<LandlockAccess>,
}

/// The Phase-3 coarse-grant Landlock policy block (frozen contract shape).
///
/// `{abi, handled_access_fs[], grants[]{path, access[]}}` — there is no `rw`/`ro`
/// keying. Deserialized from the golden fixture; the builder consumes `grants`.
/// The fixture carries a documentation-only `_comment` field, accepted and
/// ignored here so `deny_unknown_fields` still rejects genuinely unexpected keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LandlockBlock {
    /// Documentation-only contract annotation from the golden fixture. Parsed
    /// and ignored — not used by the builder. Absent → `None`.
    #[serde(rename = "_comment", default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Contract marker pinning the kernel-ABI token vocabulary (e.g. `6`). NOT
    /// passed to any builder — see the module docs.
    pub abi: u32,
    /// The handled access set: exactly the tokens the ruleset restricts.
    pub handled_access_fs: Vec<LandlockAccess>,
    /// The coarse grants (broad RO hierarchies + narrow RW).
    pub grants: Vec<Grant>,
}

/// Intersect an access set with a simulated kernel vocabulary, dropping any
/// token the vocabulary does not contain.
///
/// This is the **pure, platform-neutral, kernel-call-free** model of the
/// `CompatLevel::BestEffort` ABI downgrade: on a `<V3` kernel the vocabulary
/// lacks `Truncate`, so it is silently dropped while the other tokens survive.
/// The live downgrade is exercised by `BestEffort` on the real forked kernel in
/// T004; this helper is the unit-testable surface (no ABI literal in the
/// builder, no syscall).
pub fn intersect_vocabulary(
    requested: &[LandlockAccess],
    vocabulary: &[LandlockAccess],
) -> Vec<LandlockAccess> {
    requested
        .iter()
        .copied()
        .filter(|tok| vocabulary.contains(tok))
        .collect()
}

#[cfg(test)]
pub(crate) const GOLDEN_FIXTURE_BYTES: &str =
    include_str!("../../tests/fixtures/landlock/landlock-coarse-grant.golden.json");

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-repo path to the FROZEN Hive golden fixture (the contract source of
    /// truth). Present in the dev worktree layout; absent in standalone CI.
    const HIVE_GOLDEN_FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../service-orchestrator-v1/abu-dhabi/tests/fixtures/shield/landlock-coarse-grant.golden.json"
    );

    fn load_golden() -> LandlockBlock {
        serde_json::from_str(GOLDEN_FIXTURE_BYTES)
            .expect("golden fixture must deserialize into LandlockBlock")
    }

    /// The da-nang embedded copy MUST be byte-identical to the Hive golden when
    /// reachable — the cross-repo contract boundary. Skipped (not failed) when
    /// the Hive worktree is not co-located (standalone CI).
    #[test]
    fn embedded_fixture_matches_hive_golden_when_present() {
        match std::fs::read_to_string(HIVE_GOLDEN_FIXTURE) {
            Ok(hive) => assert_eq!(
                hive, GOLDEN_FIXTURE_BYTES,
                "da-nang embedded fixture drifted from the Hive golden contract"
            ),
            Err(_) => { /* Hive worktree not co-located — contract checked Hive-side */ }
        }
    }

    #[test]
    fn golden_fixture_parses_verbatim() {
        let block = load_golden();
        assert_eq!(block.abi, 6);
        // handled set = the exact 6 fixture tokens, in order.
        assert_eq!(
            block.handled_access_fs,
            vec![
                LandlockAccess::ReadFile,
                LandlockAccess::ReadDir,
                LandlockAccess::WriteFile,
                LandlockAccess::MakeReg,
                LandlockAccess::RemoveFile,
                LandlockAccess::Truncate,
            ]
        );
        assert_eq!(block.grants.len(), 7);
    }

    #[test]
    fn golden_fixture_grant_tokens_match() {
        let block = load_golden();
        let by_path = |p: &str| -> Vec<LandlockAccess> {
            block
                .grants
                .iter()
                .find(|g| g.path == p)
                .map(|g| g.access.clone())
                .unwrap_or_default()
        };

        // RO hierarchies: ReadFile + ReadDir.
        for p in ["/usr", "/lib", "/app"] {
            assert_eq!(
                by_path(p),
                vec![LandlockAccess::ReadFile, LandlockAccess::ReadDir],
                "{p} must be ReadFile|ReadDir"
            );
        }
        // File-only RO grants: ReadFile ALONE (the critical assertion).
        for p in [
            "/etc/localtime",
            "/etc/ld-musl-aarch64.path",
            "/dev/urandom",
        ] {
            assert_eq!(
                by_path(p),
                vec![LandlockAccess::ReadFile],
                "{p} must be ReadFile ONLY"
            );
        }
        // RW /tmp: all 6 = the handled set.
        assert_eq!(by_path("/tmp"), block.handled_access_fs);
    }

    #[test]
    fn intersect_drops_truncate_on_pre_v3_vocabulary() {
        // Simulated <V3 vocabulary lacks Truncate (V3 / Linux 6.2).
        let pre_v3 = [
            LandlockAccess::ReadFile,
            LandlockAccess::ReadDir,
            LandlockAccess::WriteFile,
            LandlockAccess::MakeReg,
            LandlockAccess::RemoveFile,
        ];
        let handled = [
            LandlockAccess::ReadFile,
            LandlockAccess::ReadDir,
            LandlockAccess::WriteFile,
            LandlockAccess::MakeReg,
            LandlockAccess::RemoveFile,
            LandlockAccess::Truncate,
        ];
        let got = intersect_vocabulary(&handled, &pre_v3);
        assert!(
            !got.contains(&LandlockAccess::Truncate),
            "Truncate must be dropped on a <V3 vocabulary"
        );
        // The other 5 survive, in order.
        assert_eq!(
            got,
            vec![
                LandlockAccess::ReadFile,
                LandlockAccess::ReadDir,
                LandlockAccess::WriteFile,
                LandlockAccess::MakeReg,
                LandlockAccess::RemoveFile,
            ]
        );
    }

    #[test]
    fn intersect_full_vocabulary_is_identity() {
        let handled = [
            LandlockAccess::ReadFile,
            LandlockAccess::Truncate,
            LandlockAccess::WriteFile,
        ];
        assert_eq!(intersect_vocabulary(&handled, &handled), handled.to_vec());
    }
}
