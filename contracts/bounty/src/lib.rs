//! Bounty vault. This step only holds the journal decoding the claim path uses.
#![no_std]
use public_result::PublicResult;
use soroban_sdk::{
    address_payload::AddressPayload, contract, contractimpl, contracttype, Address, Bytes, BytesN, Env,
};

/// A decoded public result (see the `public-result` crate for the byte layout).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResultView {
    pub network_id: BytesN<32>,
    pub ledger_seq: u32,
    pub snapshot_hash: BytesN<32>,
    pub target_contract: BytesN<32>,
    pub target_wasm_hash: BytesN<32>,
    pub token_contract: BytesN<32>,
    pub rule_id: u32,
    pub broken: bool,
    pub reason: u32,
    pub hunter: Address,
    pub calls_hash: BytesN<32>,
    pub report_hash: BytesN<32>,
    pub damage: u128,
    pub damage_reference: u128,
}

/// Parse the guest's journal. Panics on any malformed journal.
pub fn decode(env: &Env, journal: &Bytes) -> ResultView {
    assert!(journal.len() as usize == public_result::LEN, "bad journal length");
    let mut buf = [0u8; public_result::LEN];
    journal.copy_into_slice(&mut buf);
    let r = PublicResult::decode(&buf).expect("malformed journal");
    let b = |x: [u8; 32]| BytesN::from_array(env, &x);
    ResultView {
        network_id: b(r.network_id),
        ledger_seq: r.ledger_seq,
        snapshot_hash: b(r.snapshot_hash),
        target_contract: b(r.target_contract),
        target_wasm_hash: b(r.target_wasm_hash),
        token_contract: b(r.token_contract),
        rule_id: r.rule_id,
        broken: r.broken,
        reason: r.reason as u32,
        hunter: Address::from_payload(env, AddressPayload::AccountIdPublicKeyEd25519(b(r.hunter))),
        calls_hash: b(r.calls_hash),
        report_hash: b(r.report_hash),
        damage: r.damage,
        damage_reference: r.damage_reference,
    }
}

#[contract]
pub struct Bounty;

#[contractimpl]
impl Bounty {
    pub fn decode_result(env: Env, journal: Bytes) -> ResultView {
        decode(&env, &journal)
    }
}

#[cfg(test)]
mod test;
