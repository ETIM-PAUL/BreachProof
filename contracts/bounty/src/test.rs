extern crate std;
use super::*;
use std::string::ToString;

#[test]
fn decodes_the_golden_sample_like_the_guest_side() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/public-result-sample.json")).unwrap();
    let journal = hex::decode(include_str!("../../../fixtures/public-result-sample.hex").trim()).unwrap();

    let env = Env::default();
    let id = env.register(Bounty, ());
    let v = BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &journal));

    let hex32 = |b: &BytesN<32>| hex::encode(b.to_array());
    assert_eq!(hex32(&v.network_id), expected["network_id"]);
    assert_eq!(v.ledger_seq as u64, expected["ledger_seq"].as_u64().unwrap());
    assert_eq!(hex32(&v.snapshot_hash), expected["snapshot_hash"]);
    assert_eq!(hex32(&v.target_contract), expected["target_contract"]);
    assert_eq!(hex32(&v.target_wasm_hash), expected["target_wasm_hash"]);
    assert_eq!(hex32(&v.token_contract), expected["token_contract"]);
    assert_eq!(v.rule_id as u64, expected["rule_id"].as_u64().unwrap());
    assert_eq!(v.broken, expected["broken"].as_bool().unwrap());
    assert_eq!(v.reason as u64, expected["reason"].as_u64().unwrap());
    assert_eq!(v.hunter, Address::from_str(&env, expected["hunter"].as_str().unwrap()));
    assert_eq!(hex32(&v.calls_hash), expected["calls_hash"]);
    assert_eq!(hex32(&v.report_hash), expected["report_hash"]);
    assert_eq!(v.damage.to_string(), expected["damage"].as_str().unwrap());
    assert_eq!(v.damage_reference.to_string(), expected["damage_reference"].as_str().unwrap());
}

#[test]
#[should_panic(expected = "bad journal length")]
fn rejects_a_short_journal() {
    let env = Env::default();
    let id = env.register(Bounty, ());
    BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &[0u8; 10]));
}

#[test]
#[should_panic(expected = "malformed journal")]
fn rejects_a_journal_with_the_wrong_magic() {
    let env = Env::default();
    let id = env.register(Bounty, ());
    BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &[0u8; public_result::LEN]));
}
