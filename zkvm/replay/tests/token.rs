//! The demo token target (contracts/token), replayed against a live-testnet snapshot.
#![cfg(feature = "callfile")]
use replay::{callfile, replay, BrokenReason, ReplayInput, Verdict};
use snapshot::Snapshot;
use stellar_xdr::{ContractExecutable, Hash, LedgerEntryData, LedgerKey, LedgerKeyContractCode, Limits, ReadXdr, ScVal, WriteXdr};

const PATCHED: &[u8] = include_bytes!("../../../fixtures/token-patched.wasm");

fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../fixtures/token-snapshot.json")).unwrap()
}

fn input(snapshot: Snapshot, calls: &str, rule: &str) -> ReplayInput {
    ReplayInput {
        expected_snapshot_hash: snapshot.hash(),
        snapshot,
        calls: callfile::parse(calls).unwrap(),
        rule: callfile::parse_rule(rule).unwrap(),
        report_hash: [0x42; 32],
        salt: [0x22; 32],
    }
}

/// The snapshot with the token's code swapped for the patched build, as after an upgrade.
fn patched() -> Snapshot {
    use sha2::{Digest, Sha256};
    let new_hash: [u8; 32] = Sha256::digest(PATCHED).into();
    let mut snap = snapshot();
    for e in &mut snap.entries {
        match LedgerEntryData::from_xdr(&e.data, Limits::none()).unwrap() {
            LedgerEntryData::ContractCode(mut c) => {
                c.hash = Hash(new_hash);
                c.code = PATCHED.to_vec().try_into().unwrap();
                e.data = LedgerEntryData::ContractCode(c).to_xdr(Limits::none()).unwrap();
                e.key = LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash(new_hash) }).to_xdr(Limits::none()).unwrap();
            }
            LedgerEntryData::ContractData(mut cd) => {
                if let ScVal::ContractInstance(i) = &mut cd.val {
                    if matches!(i.executable, ContractExecutable::Wasm(_)) {
                        i.executable = ContractExecutable::Wasm(Hash(new_hash));
                        e.data = LedgerEntryData::ContractData(cd).to_xdr(Limits::none()).unwrap();
                    }
                }
            }
            _ => {}
        }
    }
    snap
}

const STEAL: &str = include_str!("../../../fixtures/token-steal.json");
const MINT: &str = include_str!("../../../fixtures/token-mint.json");
const TAKEOVER: &str = include_str!("../../../fixtures/token-takeover.json");
const NORMAL: &str = include_str!("../../../fixtures/token-normal.json");
const NO_AUTH: &str = include_str!("../../../fixtures/token-rule-no-transfer-without-auth.json");
const SUPPLY: &str = include_str!("../../../fixtures/token-rule-supply-conservation.json");
const ADMIN: &str = include_str!("../../../fixtures/token-rule-fixed-admin.json");

#[test]
fn a_transfer_without_the_senders_signature_breaks_the_rule() {
    let out = replay(&input(snapshot(), STEAL, NO_AUTH)).unwrap();
    assert!(matches!(out.verdict, Verdict::Broken(_)), "{:?}", out.verdict);
    // 5,000 of the victim's 6,000 tokens.
    assert_eq!((out.damage, out.damage_reference), (5_000, 6_000));
}

#[test]
fn an_unbacked_reward_breaks_supply_conservation() {
    let out = replay(&input(snapshot(), MINT, SUPPLY)).unwrap();
    assert!(matches!(out.verdict, Verdict::Broken(_)), "{:?}", out.verdict);
    // 1,000,000 new tokens against a supply of 7,000.
    assert_eq!((out.damage, out.damage_reference), (1_000_000, 7_000));
}

#[test]
fn an_admin_takeover_breaks_the_fixed_admin_rule() {
    let out = replay(&input(snapshot(), TAKEOVER, ADMIN)).unwrap();
    assert_eq!(out.verdict, Verdict::Broken(BrokenReason::AdminChanged));
    // Everything the token holds is at risk.
    assert_eq!((out.damage, out.damage_reference), (7_000, 7_000));
}

#[test]
fn the_patched_token_holds_against_all_three() {
    for (calls, rule) in [(STEAL, NO_AUTH), (MINT, SUPPLY), (TAKEOVER, ADMIN)] {
        let out = replay(&input(patched(), calls, rule)).unwrap();
        assert_eq!(out.verdict, Verdict::Holds);
        assert_eq!(out.reverted, 1);
        assert_eq!(out.damage, 0);
    }
}

#[test]
fn a_signed_transfer_by_the_holder_is_fine_on_both_builds() {
    for snap in [snapshot(), patched()] {
        let out = replay(&input(snap, NORMAL, NO_AUTH)).unwrap();
        assert_eq!(out.verdict, Verdict::Holds);
    }
}
