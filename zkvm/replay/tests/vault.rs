//! Replay and rule tests against the live-testnet snapshot in fixtures/.
#![cfg(feature = "callfile")]
use replay::{callfile, replay, BrokenReason, ReplayInput, Verdict};
use snapshot::Snapshot;
use stellar_xdr::{LedgerEntryData, Limits, ReadXdr};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../fixtures/vault-snapshot.json")).unwrap()
}

fn input(calls_json: &str) -> ReplayInput {
    let snapshot = snapshot();
    ReplayInput {
        expected_snapshot_hash: snapshot.hash(),
        snapshot,
        calls: callfile::parse(calls_json).unwrap(),
        rule: callfile::parse_rule(include_str!("../../../fixtures/rule-solvency.json")).unwrap(),
        report_hash: [0x42; 32],
    }
}

const MISSING_AUTH: &str = include_str!("../../../fixtures/exploit-missing-auth.json");
const ROUNDING: &str = include_str!("../../../fixtures/exploit-rounding.json");
const NORMAL: &str = include_str!("../../../fixtures/normal-use.json");

fn trustline_deltas(out: &replay::ReplayOutput) -> Vec<i64> {
    out.changes
        .iter()
        .filter_map(|c| {
            let b = LedgerEntryData::from_xdr(c.before.as_deref()?, Limits::none()).ok()?;
            let a = LedgerEntryData::from_xdr(c.after.as_deref()?, Limits::none()).ok()?;
            match (b, a) {
                (LedgerEntryData::Trustline(b), LedgerEntryData::Trustline(a)) => Some(a.balance - b.balance),
                _ => None,
            }
        })
        .collect()
}

#[test]
fn missing_auth_exploit_breaks_the_rule() {
    let out = replay(&input(MISSING_AUTH)).unwrap();
    // 80,000 shares are worth 800,000 tokens at the current price of 10.
    assert_eq!(trustline_deltas(&out), vec![800_000]);
    assert_eq!(out.verdict, Verdict::Broken(BrokenReason::ForeignShares));
}

#[test]
fn rounding_exploit_breaks_the_rule() {
    let out = replay(&input(ROUNDING)).unwrap();
    // The hunter ends 8 tokens up (paid 11, got 19) and the share price fell.
    assert_eq!(trustline_deltas(&out), vec![8]);
    assert_eq!(out.verdict, Verdict::Broken(BrokenReason::PriceFell));
}

#[test]
fn normal_use_holds() {
    let out = replay(&input(NORMAL)).unwrap();
    assert_eq!(out.verdict, Verdict::Holds);
    // Deposit and redeem round-trip, then redeem 1,000 of the hunter's own shares: 1,000 * price 10.
    assert_eq!(trustline_deltas(&out), vec![10_000]);
}

#[test]
fn a_call_that_needs_the_victims_signature_is_rejected() {
    // deposit() checks auth for `user`. The hunter signs the transaction but is not the victim.
    let mut v: serde_json::Value = serde_json::from_str(MISSING_AUTH).unwrap();
    v["calls"][0]["function"] = "deposit".into();
    let victim = v["calls"][0]["args"][0].clone();
    v["calls"][0]["args"] = serde_json::json!([victim, "i128:1"]);
    let err = replay(&input(&v.to_string())).unwrap_err();
    assert!(err.contains("signature"), "{err}");
}

#[test]
fn a_different_snapshot_is_refused() {
    let mut i = input(MISSING_AUTH);
    i.snapshot.ledger_seq += 1;
    assert!(replay(&i).unwrap_err().contains("expected hash"));
}

#[test]
fn withdrawing_more_than_held_fails() {
    assert!(replay(&input(&MISSING_AUTH.replace("80000", "80001"))).is_err());
}

#[test]
fn damage_is_the_tokens_drained_from_the_vault() {
    let out = replay(&input(MISSING_AUTH)).unwrap();
    // The vault held 1,300,000; the victim's 80,000 shares were redeemed for 800,000.
    assert_eq!((out.damage, out.damage_reference), (800_000, 1_300_000));
    let p = out.public();
    assert_eq!((p.damage, p.damage_reference), (800_000, 1_300_000));
}

#[test]
fn a_smaller_drain_measures_smaller() {
    // Redeem only 13,000 of the victim's shares: 130,000 tokens, exactly 10% of the vault.
    let mut v: serde_json::Value = serde_json::from_str(MISSING_AUTH).unwrap();
    v["calls"][0]["args"][1] = "i128:13000".into();
    let out = replay(&input(&v.to_string())).unwrap();
    assert_eq!(out.verdict, Verdict::Broken(BrokenReason::ForeignShares));
    assert_eq!((out.damage, out.damage_reference), (130_000, 1_300_000));
}

#[test]
fn the_rounding_exploit_does_tiny_damage() {
    let out = replay(&input(ROUNDING)).unwrap();
    assert_eq!((out.damage, out.damage_reference), (8, 1_300_000));
}

#[test]
fn nothing_is_measured_when_the_rule_holds() {
    let out = replay(&input(NORMAL)).unwrap();
    assert_eq!((out.damage, out.damage_reference), (0, 0));
}
