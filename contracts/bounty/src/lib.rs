//! Bounty vault: a protocol escrows a reward against a rule on a target contract.
//! A claim verifies the hunter's proof on the RISC Zero verifier, checks every
//! field of the proven result against the registration, and pays the hunter.
#![no_std]
use public_result::PublicResult;
use soroban_sdk::{
    address_payload::AddressPayload, Executable, contract, contractclient, contractimpl, contracttype, token, Address, Bytes, BytesN, Env, Symbol, Vec,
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
    pub anchor_assets: u128,
    pub anchor_shares: u128,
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
        anchor_assets: r.anchor_assets,
        anchor_shares: r.anchor_shares,
    }
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Open,
    Paid,
    /// The owner took the escrow back after the minimum escrow period.
    Cancelled,
}

/// An unclaimed bounty stays funded for at least this long (about 30 days of ledgers),
/// so a hunter who starts work can rely on it. After that the owner may cancel.
pub const MIN_ESCROW_LEDGERS: u32 = 518_400;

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
    /// Pause the target (call its `pause()`) when a claim pays. The target must
    /// have named this contract as its guardian.
    pub pause_on_claim: bool,
    /// Ledgers the protocol has to patch after a claim pays, before the hunter may publish.
    pub patch_window: u32,
    /// How far the proven snapshot's holdings and share supply may differ from the target's
    /// live ones at claim time, in basis points. This is what ties a snapshot to the real
    /// chain. `NO_LIVE_CHECKS` (10,000) turns all live checks off.
    pub anchor_tolerance_bps: u32,
    /// Ledger the bounty was posted in.
    pub created_at: u32,
    pub status: Status,
}

/// An `anchor_tolerance_bps` of this value switches off every live check against the target.
pub const NO_LIVE_CHECKS: u32 = 10_000;

/// The call this vault makes on the RISC Zero Groth16 verifier. It traps if
/// the proof is not valid for `image_id` and the sha256 digest of the journal.
#[contractclient(name = "VerifierClient")]
pub trait Verifier {
    fn verify(env: Env, seal: Bytes, image_id: BytesN<32>, journal: BytesN<32>);
}

/// Payout tiers, by how much of the target's holdings the exploit drained.
/// `(minimum drain in basis points of holdings, share of the reward paid in percent)`,
/// checked from the top. A drain of 10% pays half the reward; 50% or more pays all of it.
pub const TIERS: [(u32, u32); 4] = [(5_000, 100), (1_000, 50), (100, 20), (0, 5)];

/// Drain as basis points of what the target held (capped at 100%).
pub fn damage_bps(damage: u128, reference: u128) -> u32 {
    if reference == 0 {
        return 0;
    }
    if damage >= reference {
        return 10_000;
    }
    // damage < reference, so the ratio is below 1. Exact unless damage * 10_000 would
    // overflow (a balance above 3.4e34), where dividing the denominator first is close enough.
    let bps = match damage.checked_mul(10_000) {
        Some(x) => x / reference,
        None => damage / (reference / 10_000).max(1),
    };
    bps.min(10_000) as u32
}

/// Whether two figures are within `tolerance_bps` of each other, measured against the larger.
pub fn within(a: u128, b: u128, tolerance_bps: u32) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    damage_bps(hi - lo, hi) <= tolerance_bps
}

/// Share of the reward, in percent, for a drain of `bps`.
pub fn payout_percent(bps: u32) -> u32 {
    for (min, pct) in TIERS {
        if bps >= min {
            return pct;
        }
    }
    0
}

/// What a paid claim leaves on-chain. `report_hash` is the sha256 of the
/// encrypted report the hunter will hand over, so the protocol can check it.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimRecord {
    pub hunter: Address,
    pub paid: i128,
    /// Drain proven by the guest, in basis points of the target's holdings.
    pub damage_bps: u32,
    pub report_hash: BytesN<32>,
    pub calls_hash: BytesN<32>,
    pub snapshot_hash: BytesN<32>,
    /// Ledger the claim was paid in.
    pub claimed_at: u32,
    /// Whether the target was paused by this claim.
    pub paused: bool,
    /// Ledger after which the hunter may publish, if no fix was proven by then.
    pub patch_deadline: u32,
}

/// Where a paid finding stands in responsible disclosure.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Disclosure {
    pub deadline: u32,
    /// A fix proof was verified.
    pub fixed: bool,
    /// The fix was proven by the deadline. Meaningless until `fixed`.
    pub fixed_in_time: bool,
    /// The hunter may publish: the target is fixed, or the deadline has passed.
    pub publishable: bool,
}

/// A hunter's public track record, kept per address with no account anywhere.
#[contracttype]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HunterRecord {
    /// Bounties this address was paid for.
    pub findings: u32,
    /// Of those, findings whose fix was later proven on-chain.
    pub fixes: u32,
    /// Of those fixes, the ones proven by the patch deadline.
    pub fixes_in_time: u32,
}

/// Longest patch window a bounty may set: about 90 days of ledgers.
pub const MAX_PATCH_WINDOW: u32 = 1_555_200;

/// Proof that the exploit no longer works on the patched target.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixRecord {
    /// Code hash of the patched target the exploit was replayed against.
    pub fixed_wasm_hash: BytesN<32>,
    pub snapshot_hash: BytesN<32>,
    pub verified_at: u32,
    /// Verified by the patch deadline.
    pub in_time: bool,
}

#[contracttype]
enum Key {
    Fix(u32),
    Hunter(Address),
    HunterBounties(Address),
    Verifier,
    Image,
    MaxAge,
    Claim(u32),
    NextId,
    Bounty(u32),
    /// A kind of break already paid: target, target code, rule, and what broke (the reason code).
    Seen(BytesN<32>, BytesN<32>, u32, u32),
}

/// Compare the facts the proof committed about the snapshot with the target's live state.
/// A hunter can invent a snapshot, but not one that matches the chain on what the target
/// holds and how many shares it has, so the exploit has to work on the real share price.
fn check_live(env: &Env, b: &BountyData, r: &ResultView) {
    if b.anchor_tolerance_bps >= NO_LIVE_CHECKS {
        return;
    }
    let target = Address::from_payload(env, AddressPayload::ContractIdHash(b.target_contract.clone()));
    let token = Address::from_payload(env, AddressPayload::ContractIdHash(b.rule_token.clone()));
    let assets = token::Client::new(env, &token).balance(&target).max(0) as u128;
    assert!(within(assets, r.anchor_assets, b.anchor_tolerance_bps), "snapshot holdings differ from the live target");
    // A target without shares has no `total_shares`; it counts as zero, as in the snapshot.
    let shares = match env.try_invoke_contract::<i128, soroban_sdk::Error>(&target, &Symbol::new(env, "total_shares"), soroban_sdk::vec![env]) {
        Ok(Ok(v)) => v.max(0) as u128,
        _ => 0,
    };
    assert!(within(shares, r.anchor_shares, b.anchor_tolerance_bps), "snapshot share supply differs from the live target");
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
    /// `image_id` is the one official prover program; bounties may only accept proofs from it.
    pub fn __constructor(env: Env, verifier: Address, max_snapshot_age: u32, image_id: BytesN<32>) {
        env.storage().instance().set(&Key::Image, &image_id);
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
        pause_on_claim: bool,
        patch_window: u32,
        anchor_tolerance_bps: u32,
    ) -> u32 {
        owner.require_auth();
        assert!(reward > 0, "reward must be positive");
        assert!((1..=5).contains(&rule_id), "unknown rule");
        assert!((1..=MAX_PATCH_WINDOW).contains(&patch_window), "bad patch window");
        assert!(anchor_tolerance_bps <= NO_LIVE_CHECKS, "bad tolerance");
        let official: BytesN<32> = env.storage().instance().get(&Key::Image).unwrap();
        assert!(image_id == official, "not the official prover program");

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
                pause_on_claim,
                patch_window,
                anchor_tolerance_bps,
                created_at: env.ledger().sequence(),
                status: Status::Open,
            },
        );
        bump(&env, &key);
        id
    }

    /// Claim a bounty with a proof. Anyone may submit it; the payout always
    /// goes to the hunter address committed inside the proof. The amount
    /// follows the proven damage (see `TIERS`); the remainder returns to the
    /// bounty's owner. Returns the amount paid to the hunter.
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

        // A kind of break (the same rule broken the same way) on the same code pays once,
        // whichever bounty it is submitted to, however the calls were varied. A different
        // way of breaking the rule is a different finding. A copied proof still names the
        // original hunter.
        let seen = Key::Seen(r.target_contract.clone(), r.target_wasm_hash.clone(), r.rule_id, r.reason);
        assert!(!env.storage().persistent().has(&seen), "this break is already claimed on this code");

        // The snapshot has to describe the real target, not an invented one.
        check_live(&env, &b, &r);

        // The journal digest is what the zkVM program committed to.
        let digest: BytesN<32> = env.crypto().sha256(&journal).into();
        let verifier: Address = env.storage().instance().get(&Key::Verifier).unwrap();
        VerifierClient::new(&env, &verifier).verify(&seal, &b.image_id, &digest);

        // Pay by proven damage; the rest of the escrow goes back to the protocol.
        let bps = damage_bps(r.damage, r.damage_reference);
        let pct = payout_percent(bps) as i128;
        // reward * pct / 100 without overflowing for very large rewards.
        let paid = b.reward.checked_mul(pct).map(|v| v / 100).unwrap_or_else(|| b.reward / 100 * pct + b.reward % 100 * pct / 100);
        let refund = b.reward - paid;

        // Record everything that stops a second payout before any funds move or any
        // other contract is called.
        env.storage().persistent().set(&seen, &id);
        bump(&env, &seen);
        b.status = Status::Paid;
        env.storage().persistent().set(&key, &b);
        bump(&env, &key);
        let tok = token::Client::new(&env, &b.reward_token);
        tok.transfer(&env.current_contract_address(), &r.hunter, &paid);
        if refund > 0 {
            tok.transfer(&env.current_contract_address(), &b.owner, &refund);
        }
        // Stop the target in the same transaction. A target that has not made this
        // contract its guardian cannot be paused; the hunter is still paid, and the
        // record says so.
        let paused = b.pause_on_claim && {
            let target = Address::from_payload(&env, AddressPayload::ContractIdHash(b.target_contract.clone()));
            matches!(
                env.try_invoke_contract::<(), soroban_sdk::Error>(&target, &Symbol::new(&env, "pause"), soroban_sdk::vec![&env]),
                Ok(Ok(()))
            )
        };
        let record = ClaimRecord {
            hunter: r.hunter.clone(),
            paid,
            damage_bps: bps,
            report_hash: r.report_hash,
            calls_hash: r.calls_hash,
            snapshot_hash: r.snapshot_hash,
            claimed_at: now,
            paused,
            patch_deadline: now.saturating_add(b.patch_window),
        };
        let ckey = Key::Claim(id);
        env.storage().persistent().set(&ckey, &record);
        bump(&env, &ckey);
        let hkey = Key::Hunter(record.hunter.clone());
        let mut rec: HunterRecord = env.storage().persistent().get(&hkey).unwrap_or_default();
        rec.findings += 1;
        env.storage().persistent().set(&hkey, &rec);
        bump(&env, &hkey);
        let lkey = Key::HunterBounties(record.hunter.clone());
        let mut ids: Vec<u32> = env.storage().persistent().get(&lkey).unwrap_or(Vec::new(&env));
        ids.push_back(id);
        env.storage().persistent().set(&lkey, &ids);
        bump(&env, &lkey);
        env.events().publish((Symbol::new(&env, "claimed"), id), (r.hunter, paid));
        paid
    }

    /// Take the escrow of an unclaimed bounty back, once it has been open for
    /// `MIN_ESCROW_LEDGERS`. Only the owner may. Returns the amount refunded.
    pub fn cancel(env: Env, id: u32) -> i128 {
        let key = Key::Bounty(id);
        let mut b: BountyData = env.storage().persistent().get(&key).expect("no such bounty");
        b.owner.require_auth();
        assert!(b.status == Status::Open, "bounty is not open");
        assert!(env.ledger().sequence() >= b.created_at.saturating_add(MIN_ESCROW_LEDGERS), "escrow period has not ended");
        b.status = Status::Cancelled;
        env.storage().persistent().set(&key, &b);
        bump(&env, &key);
        token::Client::new(&env, &b.reward_token).transfer(&env.current_contract_address(), &b.owner, &b.reward);
        env.events().publish((Symbol::new(&env, "cancelled"), id), b.reward);
        b.reward
    }

    /// The one prover program bounties accept.
    pub fn image_id(env: Env) -> BytesN<32> {
        env.storage().instance().get(&Key::Image).unwrap()
    }

    /// Prove the fix. After a bounty was paid and the target patched, anyone may submit
    /// a proof that the same call sequence now leaves the rule intact on the new code.
    /// The proof must come from a snapshot taken after the claim, and the target's code
    /// hash must differ from the one that was exploited. Returns nothing; read `get_fix`.
    pub fn verify_fix(env: Env, id: u32, seal: Bytes, journal: Bytes) {
        let b: BountyData = env.storage().persistent().get(&Key::Bounty(id)).expect("no such bounty");
        assert!(b.status == Status::Paid, "bounty not claimed");
        let claim: ClaimRecord = env.storage().persistent().get(&Key::Claim(id)).expect("no claim on this bounty");
        assert!(!env.storage().persistent().has(&Key::Fix(id)), "fix already verified");

        let r = decode(&env, &journal);
        assert!(r.network_id == env.ledger().network_id(), "wrong network");
        assert!(r.rule_id == b.rule_id, "rule mismatch");
        assert!(r.target_contract == b.target_contract, "target contract mismatch");
        assert!(r.token_contract == b.rule_token, "rule token mismatch");
        assert!(!r.broken, "the exploit still works");
        assert!(r.calls_hash == claim.calls_hash, "not the claimed exploit");
        assert!(r.target_wasm_hash != b.target_wasm_hash, "target code has not changed");
        assert!(r.ledger_seq > claim.claimed_at, "snapshot is from before the claim");
        let now = env.ledger().sequence();
        let max_age: u32 = env.storage().instance().get(&Key::MaxAge).unwrap_or(0);
        assert!(r.ledger_seq <= now, "snapshot is from the future");
        assert!(now - r.ledger_seq <= max_age, "snapshot too old");

        // The fix only counts if the target really runs the fixed code now, and the
        // snapshot it was proven on matches the live target.
        if b.anchor_tolerance_bps < NO_LIVE_CHECKS {
            let target = Address::from_payload(&env, AddressPayload::ContractIdHash(b.target_contract.clone()));
            match target.executable() {
                Some(Executable::Wasm(live)) => assert!(live == r.target_wasm_hash, "the target is not running the fixed code"),
                _ => panic!("the target is not a wasm contract"),
            }
        }
        check_live(&env, &b, &r);

        let digest: BytesN<32> = env.crypto().sha256(&journal).into();
        let verifier: Address = env.storage().instance().get(&Key::Verifier).unwrap();
        VerifierClient::new(&env, &verifier).verify(&seal, &b.image_id, &digest);

        let record = FixRecord {
            fixed_wasm_hash: r.target_wasm_hash,
            snapshot_hash: r.snapshot_hash,
            verified_at: now,
            in_time: now <= claim.patch_deadline,
        };
        let key = Key::Fix(id);
        env.storage().persistent().set(&key, &record);
        bump(&env, &key);
        // The fix counts for the hunter whose finding it answers.
        let hkey = Key::Hunter(claim.hunter.clone());
        let mut rec: HunterRecord = env.storage().persistent().get(&hkey).unwrap_or_default();
        rec.fixes += 1;
        if record.in_time {
            rec.fixes_in_time += 1;
        }
        env.storage().persistent().set(&hkey, &rec);
        bump(&env, &hkey);
        env.events().publish((Symbol::new(&env, "fixed"), id), record.fixed_wasm_hash);
    }

    /// The disclosure clock of a paid bounty: the patch deadline, whether the fix
    /// was proven (and in time), and whether the hunter may now publish.
    pub fn disclosure(env: Env, id: u32) -> Disclosure {
        let claim: ClaimRecord = env.storage().persistent().get(&Key::Claim(id)).expect("no claim on this bounty");
        let fix: Option<FixRecord> = env.storage().persistent().get(&Key::Fix(id));
        let fixed = fix.is_some();
        Disclosure {
            deadline: claim.patch_deadline,
            fixed,
            fixed_in_time: fix.map(|f| f.in_time).unwrap_or(false),
            publishable: fixed || env.ledger().sequence() > claim.patch_deadline,
        }
    }

    /// What an address has been paid for and how many of those findings were fixed.
    /// An address that was never paid has an empty record.
    pub fn hunter_record(env: Env, hunter: Address) -> HunterRecord {
        env.storage().persistent().get(&Key::Hunter(hunter)).unwrap_or_default()
    }

    /// Ids of the bounties this address was paid for, oldest first.
    pub fn hunter_bounties(env: Env, hunter: Address) -> Vec<u32> {
        env.storage().persistent().get(&Key::HunterBounties(hunter)).unwrap_or(Vec::new(&env))
    }

    /// The fix proof for a bounty, if one was verified.
    pub fn get_fix(env: Env, id: u32) -> Option<FixRecord> {
        let key = Key::Fix(id);
        let f: Option<FixRecord> = env.storage().persistent().get(&key);
        if f.is_some() {
            bump(&env, &key);
        }
        f
    }

    /// The record of the paid claim on a bounty, including the hash of the
    /// encrypted report. Panics if the bounty has not been claimed.
    pub fn get_claim(env: Env, id: u32) -> ClaimRecord {
        let key = Key::Claim(id);
        let c = env.storage().persistent().get(&key).expect("no claim on this bounty");
        bump(&env, &key);
        c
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
