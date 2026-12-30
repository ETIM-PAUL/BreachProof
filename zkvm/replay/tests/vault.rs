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
        salt: [0x11; 32],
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
    // The target refuses the call: it is recorded as reverted and changes nothing.
    let out = replay(&input(&v.to_string())).unwrap();
    assert_eq!(out.reverted, 1);
    assert_eq!(out.verdict, Verdict::Holds);
    assert!(out.changes.is_empty());
}

#[test]
fn a_different_snapshot_is_refused() {
    let mut i = input(MISSING_AUTH);
    i.snapshot.ledger_seq += 1;
    assert!(replay(&i).unwrap_err().contains("expected hash"));
}

#[test]
fn withdrawing_more_than_held_fails() {
    let out = replay(&input(&MISSING_AUTH.replace("80000", "80001"))).unwrap();
    assert_eq!(out.reverted, 1);
    assert_eq!(out.verdict, Verdict::Holds);
}

/// The snapshot with the vault's code swapped for `wasm`, as after an upgrade.
fn upgraded(wasm: &[u8]) -> Snapshot {
    use sha2::{Digest, Sha256};
    use stellar_xdr::{ContractExecutable, Hash, LedgerKey, ScVal, WriteXdr};
    let new_hash: [u8; 32] = Sha256::digest(wasm).into();
    let mut snap = snapshot();
    for e in &mut snap.entries {
        match LedgerEntryData::from_xdr(&e.data, Limits::none()).unwrap() {
            LedgerEntryData::ContractCode(mut c) => {
                c.hash = Hash(new_hash);
                c.code = wasm.to_vec().try_into().unwrap();
                e.data = LedgerEntryData::ContractCode(c).to_xdr(Limits::none()).unwrap();
                e.key = LedgerKey::ContractCode(stellar_xdr::LedgerKeyContractCode { hash: Hash(new_hash) }).to_xdr(Limits::none()).unwrap();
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

fn input_on(snapshot: Snapshot, calls_json: &str) -> ReplayInput {
    ReplayInput { expected_snapshot_hash: snapshot.hash(), ..ReplayInput { snapshot, ..input(calls_json) } }
}

const PATCHED: &[u8] = include_bytes!("../../../fixtures/vault-patched.wasm");

#[test]
fn the_missing_auth_exploit_has_no_effect_on_the_patched_vault() {
    let before = replay(&input(MISSING_AUTH)).unwrap();
    let out = replay(&input_on(upgraded(PATCHED), MISSING_AUTH)).unwrap();
    assert_eq!(out.verdict, Verdict::Holds);
    assert_eq!(out.reverted, 1);
    assert_eq!(out.calls_hash, before.calls_hash, "same exploit, same call hash");
    assert_ne!(out.target_wasm_hash, before.target_wasm_hash, "new code");
    assert!(!out.public().broken);
}

#[test]
fn the_rounding_exploit_has_no_effect_on_the_patched_vault() {
    let out = replay(&input_on(upgraded(PATCHED), ROUNDING)).unwrap();
    assert_eq!(out.verdict, Verdict::Holds);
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

#[test]
fn a_tampered_snapshot_entry_is_refused() {
    // Change one byte of one entry: the hash the proof is bound to no longer matches.
    let mut i = input(MISSING_AUTH);
    let e = i.snapshot.entries.iter_mut().find(|e| e.data.len() > 40).unwrap();
    let last = e.data.len() - 1;
    e.data[last] ^= 1;
    assert!(replay(&i).unwrap_err().contains("expected hash"));
}

#[test]
fn calls_signed_by_two_different_accounts_are_refused() {
    let mut v: serde_json::Value = serde_json::from_str(MISSING_AUTH).unwrap();
    let first = v["calls"][0].clone();
    v["calls"] = serde_json::json!([first]);
    let one = callfile::parse(&v.to_string()).unwrap();
    let mut two = callfile::parse(&v.to_string()).unwrap();
    // A second call from the victim's account as transaction source.
    v["source"] = "GB4HQ5YBGP7LF4VKGPRTF7RAB6KPQUFT27AQHEDPYVAUHTA2XL4YNM72".into();
    two.extend(callfile::parse(&v.to_string()).unwrap());
    let mut i = input(MISSING_AUTH);
    i.calls = two;
    assert!(replay(&i).unwrap_err().contains("one source account"));
    assert_eq!(one.len(), 1);
}

#[test]
fn different_code_under_the_real_hash_is_refused() {
    // The forger keeps the real code hash (so the journal would still name the real code)
    // but swaps in the patched bytes.
    use stellar_xdr::WriteXdr;
    let mut i = input(MISSING_AUTH);
    for e in &mut i.snapshot.entries {
        if let LedgerEntryData::ContractCode(mut c) = LedgerEntryData::from_xdr(&e.data, Limits::none()).unwrap() {
            c.code = PATCHED.to_vec().try_into().unwrap();
            e.data = LedgerEntryData::ContractCode(c).to_xdr(Limits::none()).unwrap();
        }
    }
    i.expected_snapshot_hash = i.snapshot.hash();
    assert!(replay(&i).unwrap_err().contains("does not match its hash"));
}

#[test]
fn code_filed_under_another_hash_is_refused() {
    use stellar_xdr::{Hash, LedgerKey, LedgerKeyContractCode, WriteXdr};
    let mut i = input(MISSING_AUTH);
    for e in &mut i.snapshot.entries {
        if let LedgerEntryData::ContractCode(_) = LedgerEntryData::from_xdr(&e.data, Limits::none()).unwrap() {
            e.key = LedgerKey::ContractCode(LedgerKeyContractCode { hash: Hash([7; 32]) }).to_xdr(Limits::none()).unwrap();
        }
    }
    i.expected_snapshot_hash = i.snapshot.hash();
    assert!(replay(&i).unwrap_err().contains("different key"));
}

#[test]
fn a_snapshot_without_the_target_code_is_refused() {
    // Without the code every call would fail, which would look like a target that refuses the exploit.
    let mut i = input(MISSING_AUTH);
    i.snapshot.entries.retain(|e| !matches!(LedgerEntryData::from_xdr(&e.data, Limits::none()), Ok(LedgerEntryData::ContractCode(_))));
    i.expected_snapshot_hash = i.snapshot.hash();
    assert!(replay(&i).unwrap_err().contains("target code is not in the snapshot"));
}

#[test]
fn the_salt_blinds_the_call_hash() {
    let a = replay(&input(MISSING_AUTH)).unwrap();
    let mut other = input(MISSING_AUTH);
    other.salt = [0x22; 32];
    let b = replay(&other).unwrap();
    assert_ne!(a.calls_hash, b.calls_hash, "the same calls with another salt hash differently");
    assert_eq!(a.verdict, b.verdict);
    // Without the salt the hash cannot be recomputed from the calls alone.
    let plain = replay::calls_hash(&[0; 32], &input(MISSING_AUTH).calls);
    assert_ne!(plain, a.calls_hash);
    assert_eq!(replay::calls_hash(&[0x11; 32], &input(MISSING_AUTH).calls), a.calls_hash);
}

#[test]
fn the_fix_proof_matches_the_exploit_only_with_the_same_salt() {
    let exploit = replay(&input(MISSING_AUTH)).unwrap();
    let fixed_same = replay(&input_on(upgraded(PATCHED), MISSING_AUTH)).unwrap();
    assert_eq!(fixed_same.calls_hash, exploit.calls_hash);
    let mut wrong = input_on(upgraded(PATCHED), MISSING_AUTH);
    wrong.salt = [0x99; 32];
    assert_ne!(replay(&wrong).unwrap().calls_hash, exploit.calls_hash);
}
