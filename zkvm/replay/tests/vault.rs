//! Replay tests against the live-testnet snapshot in fixtures/.
#![cfg(feature = "callfile")]
use replay::{callfile, replay, ReplayInput};
use snapshot::Snapshot;
use stellar_xdr::{LedgerEntryData, Limits, ReadXdr};

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../fixtures/vault-snapshot.json")).unwrap()
}

fn input(calls_json: &str) -> ReplayInput {
    let snapshot = snapshot();
    ReplayInput { expected_snapshot_hash: snapshot.hash(), snapshot, calls: callfile::parse(calls_json).unwrap() }
}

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
fn missing_auth_exploit_pays_the_hunter() {
    let out = replay(&input(include_str!("../../../fixtures/exploit-missing-auth.json"))).unwrap();
    assert_eq!(trustline_deltas(&out), vec![80_000]);
    assert_eq!(out.snapshot_hash, snapshot().hash());
}

#[test]
fn a_call_that_needs_the_victims_signature_is_rejected() {
    // deposit() checks auth for `user`. The hunter signs the transaction but is not the victim.
    let mut v: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/exploit-missing-auth.json")).unwrap();
    v["calls"][0]["function"] = "deposit".into();
    let victim = v["calls"][0]["args"][0].clone();
    v["calls"][0]["args"] = serde_json::json!([victim, "i128:1"]);
    let err = replay(&input(&v.to_string())).unwrap_err();
    assert!(err.contains("signature"), "{err}");
}

#[test]
fn a_different_snapshot_is_refused() {
    let mut i = input(include_str!("../../../fixtures/exploit-missing-auth.json"));
    i.snapshot.ledger_seq += 1;
    assert!(replay(&i).unwrap_err().contains("expected hash"));
}

#[test]
fn withdrawing_more_than_held_fails() {
    let json = include_str!("../../../fixtures/exploit-missing-auth.json").replace("80000", "80001");
    assert!(replay(&input(&json)).is_err());
}
