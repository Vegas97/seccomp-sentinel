//! Phase 4 T003 — policy `version:"2"` + optional `landlock` block parsing.
//!
//! Covers the parser/validator half of T003:
//!   1. `version:"2"` + a `landlock` block deserializes, and the parsed
//!      `LandlockBlock` deep-equals the FROZEN golden fixture.
//!   2. `version:"1"` with NO `landlock` block still parses (back-compat).
//!   3. An unknown high version (`"3"`, `"99"`) is rejected by the validator.
//!   4. A `landlock` block under `version:"1"` is rejected (cross-field rule:
//!      a landlock block REQUIRES `version:"2"`).
//!
//! TDD: written before the validator widening + cross-field rule; RED until the
//! validator accepts `{"1","2"}` and enforces landlock-requires-v2.

use sentinel::landlock::{Grant, LandlockAccess, LandlockBlock};
use sentinel::policy::schema::Policy;
use sentinel::policy::validator::validate_policy;

/// The FROZEN golden fixture bytes, embedded da-nang-side (byte-identical to the
/// Hive contract source — see `landlock_child_enforcement` parity test).
const GOLDEN_FIXTURE_BYTES: &str =
    include_str!("fixtures/landlock/landlock-coarse-grant.golden.json");

/// The golden `LandlockBlock`, parsed straight from the contract fixture.
fn golden_block() -> LandlockBlock {
    serde_json::from_str(GOLDEN_FIXTURE_BYTES)
        .expect("golden fixture must parse into LandlockBlock")
}

/// A full `version:"2"` policy JSON carrying the golden `landlock` block verbatim.
fn v2_policy_json() -> String {
    format!(
        r#"{{
            "version": "2",
            "default_action": "deny",
            "rules": [],
            "landlock": {golden}
        }}"#,
        golden = GOLDEN_FIXTURE_BYTES
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. version:"2" + landlock block parses and deep-equals the golden fixture
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn v2_policy_with_landlock_block_parses() {
    let policy: Policy =
        serde_json::from_str(&v2_policy_json()).expect("v2 policy with landlock block must parse");
    assert_eq!(policy.version, "2");
    let block = policy
        .landlock
        .as_ref()
        .expect("landlock block must be present on a v2 policy");
    assert_eq!(block.abi, 6, "fixture abi marker must be 6");
}

#[test]
fn parsed_landlock_block_deep_equals_golden() {
    let policy: Policy =
        serde_json::from_str(&v2_policy_json()).expect("v2 policy with landlock block must parse");
    let parsed = policy.landlock.expect("landlock present");
    // Deep-equals the golden fixture parsed directly — the snake_case Serde must
    // round-trip the contract bytes verbatim (no rw/ro keying).
    assert_eq!(
        parsed,
        golden_block(),
        "parsed landlock block must deep-equal the FROZEN golden fixture"
    );
}

#[test]
fn parsed_landlock_handled_set_is_the_six_tokens() {
    let policy: Policy = serde_json::from_str(&v2_policy_json()).expect("v2 parses");
    let block = policy.landlock.expect("landlock present");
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
    // The flat grants array — no rw/ro keying — with /tmp → all six.
    let tmp: Vec<LandlockAccess> = block
        .grants
        .iter()
        .find(|g| g.path == "/tmp")
        .map(|g| g.access.clone())
        .unwrap_or_default();
    assert_eq!(
        tmp, block.handled_access_fs,
        "/tmp must grant all six tokens"
    );
}

#[test]
fn v2_policy_with_landlock_passes_validation() {
    let policy: Policy = serde_json::from_str(&v2_policy_json()).expect("v2 parses");
    validate_policy(&policy).expect("a v2 policy with a landlock block must validate");
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. version:"1" with NO landlock block still parses + validates (back-compat)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn v1_policy_without_landlock_still_parses_and_validates() {
    let json = r#"{ "version": "1", "default_action": "deny", "rules": [] }"#;
    let policy: Policy = serde_json::from_str(json).expect("v1 policy must still parse");
    assert_eq!(policy.version, "1");
    assert!(
        policy.landlock.is_none(),
        "v1 policy carries no landlock block"
    );
    validate_policy(&policy).expect("v1 policy without a landlock block must validate");
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Unknown high version rejected
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn version_three_is_rejected() {
    let json = r#"{ "version": "3", "default_action": "deny", "rules": [] }"#;
    let policy: Policy = serde_json::from_str(json).expect("deserializes; rejected at validate");
    let err = validate_policy(&policy).expect_err("version 3 must be rejected by the validator");
    assert!(
        err.to_string().contains("version"),
        "error must mention version, got: {err}"
    );
}

#[test]
fn version_ninety_nine_is_rejected() {
    let json = r#"{ "version": "99", "default_action": "deny", "rules": [] }"#;
    let policy: Policy = serde_json::from_str(json).expect("deserializes; rejected at validate");
    assert!(
        validate_policy(&policy).is_err(),
        "version 99 must be rejected"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. landlock block requires version:"2" (cross-field rule)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn landlock_block_under_v1_is_rejected() {
    // A landlock block requires version:"2" — placing one under v1 is a contract
    // violation the validator must reject (not silently accept).
    let json = format!(
        r#"{{ "version": "1", "default_action": "deny", "rules": [], "landlock": {golden} }}"#,
        golden = GOLDEN_FIXTURE_BYTES
    );
    let policy: Policy =
        serde_json::from_str(&json).expect("deserializes; rejected at validate (cross-field rule)");
    let err = validate_policy(&policy)
        .expect_err("a landlock block under version:1 must be rejected (requires version:2)");
    let msg = err.to_string();
    assert!(
        msg.contains("landlock") && msg.contains('2'),
        "error must explain landlock requires version 2, got: {msg}"
    );
}

#[test]
fn v2_without_landlock_block_is_allowed() {
    // version:"2" does NOT require a landlock block (the block is optional).
    let json = r#"{ "version": "2", "default_action": "deny", "rules": [] }"#;
    let policy: Policy = serde_json::from_str(json).expect("v2 without block parses");
    assert!(policy.landlock.is_none());
    validate_policy(&policy)
        .expect("v2 without a landlock block must validate (block is optional)");
}

// A non-empty grant constructed by hand (sanity: the contract types are usable
// from a downstream crate without the fixture).
#[test]
fn hand_built_landlock_block_round_trips() {
    let block = LandlockBlock {
        comment: None,
        abi: 6,
        handled_access_fs: vec![LandlockAccess::ReadFile],
        grants: vec![Grant {
            path: "/app".to_string(),
            access: vec![LandlockAccess::ReadFile],
        }],
    };
    let json = serde_json::to_string(&block).expect("serialize");
    let back: LandlockBlock = serde_json::from_str(&json).expect("round-trip");
    assert_eq!(block, back);
}
