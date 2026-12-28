//! Bounty vault: a protocol escrows a reward against a rule on a target contract.
//! A claim verifies the hunter's proof on the RISC Zero verifier, checks every
//! field of the proven result against the registration, and pays the hunter.
#![no_std]
use public_result::PublicResult;
use soroban_sdk::{
    address_payload::AddressPayload, contract, contractclient, contractimpl, contracttype, token, Address, Bytes, BytesN, Env, Symbol,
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

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Open,
    Paid,
}

/// What a protocol registers. The vault later accepts a proof only if its
/// image ID, target wasm hash, target contract, rule and token all match.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BountyData {
    /// The protocol that funded the bounty.
    pub owner: Address,
    /// Reward asset and the amount held in escrow.
    pub reward_token: Address,
    pub reward: i128,
    /// Contract the rule protects, and the exact code it must be running.
    pub target_contract: BytesN<32>,
    pub target_wasm_hash: BytesN<32>,
    pub rule_id: u32,
    /// Token contract the rule reads balances from.
    pub rule_token: BytesN<32>,
    /// zkVM program that is allowed to produce a valid proof.
    pub image_id: BytesN<32>,
    /// Protocol's public key; hunters encrypt their report to it.
    pub report_key: BytesN<32>,
    pub status: Status,
}

/// The call this vault makes on the RISC Zero Groth16 verifier. It traps if
/// the proof is not valid for `image_id` and the sha256 digest of the journal.
#[contractclient(name = "VerifierClient")]
pub trait Verifier {
    fn verify(env: Env, seal: Bytes, image_id: BytesN<32>, journal: BytesN<32>);
}

#[contracttype]
enum Key {
    Verifier,
    MaxAge,
    NextId,
    Bounty(u32),
}

fn bump(env: &Env, key: &Key) {
    let max = env.storage().max_ttl();
    env.storage().persistent().extend_ttl(key, max / 2, max);
}

#[contract]
pub struct Bounty;

#[contractimpl]
impl Bounty {
    /// `verifier` is the RISC Zero Groth16 verifier contract proofs are checked with.
    /// `max_snapshot_age` is how many ledgers old a proven snapshot may be.
    pub fn __constructor(env: Env, verifier: Address, max_snapshot_age: u32) {
        env.storage().instance().set(&Key::Verifier, &verifier);
        env.storage().instance().set(&Key::MaxAge, &max_snapshot_age);
        env.storage().instance().set(&Key::NextId, &0u32);
    }

    /// Create a bounty and move `reward` tokens from `owner` into escrow.
    /// Returns the bounty id.
    #[allow(clippy::too_many_arguments)]
    pub fn create_bounty(
        env: Env,
        owner: Address,
        reward_token: Address,
        reward: i128,
        target_contract: BytesN<32>,
        target_wasm_hash: BytesN<32>,
        rule_id: u32,
        rule_token: BytesN<32>,
        image_id: BytesN<32>,
        report_key: BytesN<32>,
    ) -> u32 {
        owner.require_auth();
        assert!(reward > 0, "reward must be positive");
        assert!(rule_id == 1, "unknown rule");

        token::Client::new(&env, &reward_token).transfer(&owner, &env.current_contract_address(), &reward);

        let id: u32 = env.storage().instance().get(&Key::NextId).unwrap_or(0);
        env.storage().instance().set(&Key::NextId, &(id + 1));
        let key = Key::Bounty(id);
        env.storage().persistent().set(
            &key,
            &BountyData {
                owner,
                reward_token,
                reward,
                target_contract,
                target_wasm_hash,
                rule_id,
                rule_token,
                image_id,
                report_key,
                status: Status::Open,
            },
        );
        bump(&env, &key);
        id
    }

    /// Claim a bounty with a proof. Anyone may submit it; the payout always
    /// goes to the hunter address committed inside the proof. Returns the
    /// amount paid.
    pub fn claim(env: Env, id: u32, seal: Bytes, journal: Bytes) -> i128 {
        let key = Key::Bounty(id);
        let mut b: BountyData = env.storage().persistent().get(&key).expect("no such bounty");
        assert!(b.status == Status::Open, "bounty already paid");

        let r = decode(&env, &journal);
        assert!(r.network_id == env.ledger().network_id(), "wrong network");
        assert!(r.rule_id == b.rule_id, "rule mismatch");
        assert!(r.target_contract == b.target_contract, "target contract mismatch");
        assert!(r.target_wasm_hash == b.target_wasm_hash, "target code mismatch");
        assert!(r.token_contract == b.rule_token, "rule token mismatch");
        assert!(r.broken, "rule was not broken");
        let now = env.ledger().sequence();
        let max_age: u32 = env.storage().instance().get(&Key::MaxAge).unwrap_or(0);
        assert!(r.ledger_seq <= now, "snapshot is from the future");
        assert!(now - r.ledger_seq <= max_age, "snapshot too old");

        // The journal digest is what the zkVM program committed to.
        let digest: BytesN<32> = env.crypto().sha256(&journal).into();
        let verifier: Address = env.storage().instance().get(&Key::Verifier).unwrap();
        VerifierClient::new(&env, &verifier).verify(&seal, &b.image_id, &digest);

        // Mark paid before moving funds.
        b.status = Status::Paid;
        env.storage().persistent().set(&key, &b);
        bump(&env, &key);
        token::Client::new(&env, &b.reward_token).transfer(&env.current_contract_address(), &r.hunter, &b.reward);
        env.events().publish((Symbol::new(&env, "claimed"), id), (r.hunter, b.reward));
        b.reward
    }

    pub fn get_bounty(env: Env, id: u32) -> BountyData {
        let key = Key::Bounty(id);
        let b = env.storage().persistent().get(&key).expect("no such bounty");
        bump(&env, &key);
        b
    }

    pub fn bounty_count(env: Env) -> u32 {
        env.storage().instance().get(&Key::NextId).unwrap_or(0)
    }

    pub fn verifier(env: Env) -> Address {
        env.storage().instance().get(&Key::Verifier).unwrap()
    }

    pub fn decode_result(env: Env, journal: Bytes) -> ResultView {
        decode(&env, &journal)
    }
}

#[cfg(test)]
mod test;
