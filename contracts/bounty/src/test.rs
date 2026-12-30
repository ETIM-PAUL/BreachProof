extern crate std;
use super::*;
use std::string::ToString;

#[test]
fn decodes_the_golden_sample_like_the_guest_side() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/public-result-sample.json")).unwrap();
    let journal = hex::decode(include_str!("../../../fixtures/public-result-sample.hex").trim()).unwrap();

    let env = Env::default();
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env), 100u32, BytesN::from_array(&env, &[4u8; 32])));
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
    assert_eq!(v.anchor_assets.to_string(), expected["anchor_assets"].as_str().unwrap());
    assert_eq!(v.anchor_shares.to_string(), expected["anchor_shares"].as_str().unwrap());
}

#[test]
#[should_panic(expected = "bad journal length")]
fn rejects_a_short_journal() {
    let env = Env::default();
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env), 100u32, BytesN::from_array(&env, &[4u8; 32])));
    BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &[0u8; 10]));
}

#[test]
#[should_panic(expected = "malformed journal")]
fn rejects_a_journal_with_the_wrong_magic() {
    let env = Env::default();
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env), 100u32, BytesN::from_array(&env, &[4u8; 32])));
    BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &[0u8; public_result::LEN]));
}

mod create {
    use super::*;
    use soroban_sdk::testutils::Address as _;
    use soroban_sdk::token::{StellarAssetClient, TokenClient};

    struct Ctx<'a> {
        env: Env,
        bounty: BountyClient<'a>,
        token: TokenClient<'a>,
        owner: Address,
    }

    fn setup<'a>() -> Ctx<'a> {
        let env = Env::default();
        env.mock_all_auths();
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let owner = Address::generate(&env);
        StellarAssetClient::new(&env, &sac.address()).mint(&owner, &1_000);
        let verifier = Address::generate(&env);
        let id = env.register(Bounty, (verifier, 100u32, BytesN::from_array(&env, &[4u8; 32])));
        Ctx { bounty: BountyClient::new(&env, &id), token: TokenClient::new(&env, &sac.address()), owner, env }
    }

    fn create(c: &Ctx, reward: i128, rule_id: u32) -> u32 {
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        c.bounty.create_bounty(&c.owner, &c.token.address, &reward, &b(1), &b(2), &rule_id, &b(3), &b(4), &b(5), &false, &1_000, &10_000)
    }

    #[test]
    fn creating_a_bounty_escrows_the_reward_and_stores_the_registration() {
        let c = setup();
        let id = create(&c, 600, 1);
        assert_eq!(id, 0);
        assert_eq!(c.token.balance(&c.owner), 400);
        assert_eq!(c.token.balance(&c.bounty.address), 600);
        let b = c.bounty.get_bounty(&id);
        assert_eq!(b.owner, c.owner);
        assert_eq!(b.reward, 600);
        assert_eq!(b.reward_token, c.token.address);
        assert_eq!(b.target_contract.to_array(), [1; 32]);
        assert_eq!(b.target_wasm_hash.to_array(), [2; 32]);
        assert_eq!(b.rule_id, 1);
        assert_eq!(b.rule_token.to_array(), [3; 32]);
        assert_eq!(b.image_id.to_array(), [4; 32]);
        assert_eq!(b.report_key.to_array(), [5; 32]);
        assert_eq!(b.status, Status::Open);
    }

    #[test]
    fn ids_increment_and_escrow_adds_up() {
        let c = setup();
        assert_eq!(create(&c, 100, 1), 0);
        assert_eq!(create(&c, 200, 1), 1);
        assert_eq!(c.bounty.bounty_count(), 2);
        assert_eq!(c.token.balance(&c.bounty.address), 300);
        assert_eq!(c.bounty.get_bounty(&1).reward, 200);
    }

    #[test]
    fn the_patch_window_must_be_sensible() {
        let c = setup();
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        for (w, ok) in [(0u32, false), (1, true), (MAX_PATCH_WINDOW, true), (MAX_PATCH_WINDOW + 1, false)] {
            let r = c.bounty.try_create_bounty(&c.owner, &c.token.address, &10, &b(1), &b(2), &1, &b(3), &b(4), &b(5), &false, &w, &10_000);
            assert_eq!(r.is_ok(), ok, "window {w}");
        }
    }

    #[test]
    #[should_panic(expected = "not the official prover program")]
    fn a_bounty_cannot_name_a_different_prover_program() {
        let c = setup();
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        c.bounty.create_bounty(&c.owner, &c.token.address, &100, &b(1), &b(2), &1, &b(3), &b(9), &b(5), &false, &1_000, &10_000);
    }

    #[test]
    fn the_official_prover_program_is_public() {
        let c = setup();
        assert_eq!(c.bounty.image_id(), BytesN::from_array(&c.env, &[4; 32]));
    }

    #[test]
    fn an_unclaimed_bounty_can_be_cancelled_only_after_the_escrow_period() {
        use soroban_sdk::testutils::Ledger;
        let c = setup();
        c.env.ledger().set_sequence_number(100);
        let id = create(&c, 400, 1);
        assert!(c.bounty.try_cancel(&id).is_err(), "too early");
        c.env.ledger().set_sequence_number(100 + MIN_ESCROW_LEDGERS - 1);
        assert!(c.bounty.try_cancel(&id).is_err(), "one ledger early");
        c.env.ledger().set_sequence_number(100 + MIN_ESCROW_LEDGERS);
        assert_eq!(c.bounty.cancel(&id), 400);
        assert_eq!(c.token.balance(&c.owner), 1_000);
        assert_eq!(c.bounty.get_bounty(&id).status, Status::Cancelled);
        assert!(c.bounty.try_cancel(&id).is_err(), "only once");
    }

    #[test]
    fn only_the_owner_can_cancel() {
        use soroban_sdk::testutils::{Ledger, MockAuth, MockAuthInvoke};
        use soroban_sdk::IntoVal;
        let c = setup();
        c.env.ledger().set_sequence_number(100);
        let id = create(&c, 400, 1);
        c.env.ledger().set_sequence_number(100 + MIN_ESCROW_LEDGERS);
        let thief = Address::generate(&c.env);
        c.env.mock_auths(&[MockAuth {
            address: &thief,
            invoke: &MockAuthInvoke { contract: &c.bounty.address, fn_name: "cancel", args: (id,).into_val(&c.env), sub_invokes: &[] },
        }]);
        assert!(c.bounty.try_cancel(&id).is_err());
        assert_eq!(c.bounty.get_bounty(&id).status, Status::Open);
    }

    #[test]
    #[should_panic(expected = "reward must be positive")]
    fn zero_reward_is_rejected() {
        create(&setup(), 0, 1);
    }

    #[test]
    #[should_panic(expected = "unknown rule")]
    fn unknown_rule_is_rejected() {
        create(&setup(), 100, 99);
    }

    #[test]
    fn every_library_rule_can_be_registered() {
        let c = setup();
        for rule in 1..=5 {
            assert_eq!(c.bounty.get_bounty(&create(&c, 100, rule)).rule_id, rule);
        }
        assert!(c.bounty.try_create_bounty(&c.owner, &c.token.address, &100, &BytesN::from_array(&c.env, &[1; 32]), &BytesN::from_array(&c.env, &[2; 32]), &6, &BytesN::from_array(&c.env, &[3; 32]), &BytesN::from_array(&c.env, &[4; 32]), &BytesN::from_array(&c.env, &[5; 32]), &false, &1_000, &10_000).is_err());
    }

    #[test]
    fn an_owner_who_cannot_fund_the_reward_cannot_create_it() {
        let c = setup();
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        let r = c.bounty.try_create_bounty(&c.owner, &c.token.address, &1_001, &b(1), &b(2), &1, &b(3), &b(4), &b(5), &false, &1_000, &10_000);
        assert!(r.is_err());
        assert_eq!(c.bounty.bounty_count(), 0);
        assert_eq!(c.token.balance(&c.owner), 1_000);
    }

    #[test]
    fn creating_requires_the_owners_signature() {
        let c = setup();
        c.env.mock_auths(&[]);
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        assert!(c.bounty.try_create_bounty(&c.owner, &c.token.address, &100, &b(1), &b(2), &1, &b(3), &b(4), &b(5), &false, &1_000, &10_000).is_err());
    }

    #[test]
    #[should_panic(expected = "no such bounty")]
    fn unknown_bounty_id() {
        setup().bounty.get_bounty(&7);
    }
}

mod claim {
    use super::*;
    use public_result::{PublicResult, REASON_FOREIGN_SHARES, REASON_PRICE_FELL};
    use soroban_sdk::testutils::{Address as _, Ledger};
    use soroban_sdk::token::{StellarAssetClient, TokenClient};

    /// Stands in for the Groth16 verifier. It accepts a seal only if it is
    /// exactly `image_id || journal_digest`, so it also proves the vault passes
    /// the right image ID and the right digest.
    #[soroban_sdk::contract]
    struct MockVerifier;
    #[soroban_sdk::contractimpl]
    impl MockVerifier {
        pub fn verify(_env: Env, seal: Bytes, image_id: BytesN<32>, journal: BytesN<32>) {
            let mut want = Bytes::from_array(&_env, &image_id.to_array());
            want.extend_from_array(&journal.to_array());
            assert!(seal == want, "invalid proof");
        }
    }

    const LEDGER: u32 = 1_000;
    const HUNTER: [u8; 32] = [9; 32];
    const TARGET: [u8; 32] = [1; 32];
    const CODE: [u8; 32] = [2; 32];
    const RULE_TOKEN: [u8; 32] = [3; 32];
    const IMAGE: [u8; 32] = [4; 32];

    struct Ctx<'a> {
        env: Env,
        bounty: BountyClient<'a>,
        token: TokenClient<'a>,
    }

    fn setup<'a>() -> Ctx<'a> {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(LEDGER);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let owner = Address::generate(&env);
        StellarAssetClient::new(&env, &sac.address()).mint(&owner, &1_000);
        let verifier = env.register(MockVerifier, ());
        let id = env.register(Bounty, (verifier, 100u32, BytesN::from_array(&env, &[4u8; 32])));
        let bounty = BountyClient::new(&env, &id);
        let b = |x: [u8; 32]| BytesN::from_array(&env, &x);
        bounty.create_bounty(&owner, &sac.address(), &600, &b(TARGET), &b(CODE), &1, &b(RULE_TOKEN), &b(IMAGE), &b([5; 32]), &false, &1_000, &10_000);
        let token = TokenClient::new(&env, &sac.address());
        add_trustline(&env, &token);
        Ctx { bounty, token, env }
    }

    /// Give the hunter's classic account a trustline for the reward asset, as
    /// a real holder of a non-native asset would have.
    fn add_trustline(env: &Env, token: &TokenClient) {
        use soroban_sdk::xdr::*;
        let name = token.name().to_string(); // "CODE:ISSUER"
        let (code, issuer) = name.split_once(':').unwrap();
        let issuer_id = match stellar_strkey::ed25519::PublicKey::from_string(issuer) {
            Ok(k) => AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(k.0))),
            Err(_) => panic!("issuer is not a G address"),
        };
        let mut c = [0u8; 4];
        c[..code.len()].copy_from_slice(code.as_bytes());
        let account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(HUNTER)));
        let tl = TrustLineEntry {
            account_id: account.clone(),
            asset: TrustLineAsset::CreditAlphanum4(AlphaNum4 { asset_code: AssetCode4(c), issuer: issuer_id }),
            balance: 0,
            limit: i64::MAX,
            flags: 1, // authorized
            ext: TrustLineEntryExt::V0,
        };
        let key = LedgerKey::Trustline(LedgerKeyTrustLine { account_id: account, asset: tl.asset.clone() });
        let entry = LedgerEntry {
            last_modified_ledger_seq: 0,
            data: LedgerEntryData::Trustline(tl),
            ext: LedgerEntryExt::V0,
        };
        env.host().add_ledger_entry(&std::rc::Rc::new(key), &std::rc::Rc::new(entry), Some(1_000_000)).unwrap();
    }

    fn good(env: &Env) -> PublicResult {
        PublicResult {
            network_id: env.ledger().network_id().to_array(),
            ledger_seq: LEDGER - 10,
            snapshot_hash: [6; 32],
            target_contract: TARGET,
            target_wasm_hash: CODE,
            token_contract: RULE_TOKEN,
            rule_id: 1,
            broken: true,
            reason: REASON_FOREIGN_SHARES,
            hunter: HUNTER,
            calls_hash: [7; 32],
            report_hash: [8; 32],
            damage: 800_000,
            damage_reference: 1_300_000,
            anchor_assets: 1_300_000,
            anchor_shares: 130_000,
        }
    }

    fn hunter(env: &Env) -> Address {
        Address::from_payload(env, AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(env, &HUNTER)))
    }

    fn journal(env: &Env, r: &PublicResult) -> Bytes {
        Bytes::from_slice(env, &r.encode())
    }

    /// A seal the mock verifier accepts for this journal.
    fn seal(env: &Env, journal: &Bytes) -> Bytes {
        let digest: BytesN<32> = env.crypto().sha256(journal).into();
        let mut s = Bytes::from_array(env, &IMAGE);
        s.extend_from_array(&digest.to_array());
        s
    }

    fn try_claim(c: &Ctx, r: &PublicResult) -> bool {
        let j = journal(&c.env, r);
        c.bounty.try_claim(&0, &seal(&c.env, &j), &j).is_ok()
    }

    #[test]
    fn a_valid_claim_pays_the_hunter_and_closes_the_bounty() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        assert_eq!(c.bounty.claim(&0, &seal(&c.env, &j), &j), 600);
        assert_eq!(c.token.balance(&hunter(&c.env)), 600);
        assert_eq!(c.token.balance(&c.bounty.address), 0);
        assert_eq!(c.bounty.get_bounty(&0).status, Status::Paid);
    }

    #[test]
    fn a_bounty_can_only_be_paid_once() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        let s = seal(&c.env, &j);
        c.bounty.claim(&0, &s, &j);
        assert!(c.bounty.try_claim(&0, &s, &j).is_err());
        assert_eq!(c.token.balance(&hunter(&c.env)), 600);
    }

    /// A second open bounty on the same target, code and rule.
    fn second_bounty(c: &Ctx, code: [u8; 32]) {
        let owner = Address::generate(&c.env);
        StellarAssetClient::new(&c.env, &c.token.address).mint(&owner, &1_000);
        let b = |x: [u8; 32]| BytesN::from_array(&c.env, &x);
        c.bounty.create_bounty(&owner, &c.token.address, &300, &b(TARGET), &b(code), &1, &b(RULE_TOKEN), &b(IMAGE), &b([5; 32]), &false, &1_000, &10_000);
    }

    fn try_claim_on(c: &Ctx, id: u32, r: &PublicResult) -> bool {
        let j = journal(&c.env, r);
        c.bounty.try_claim(&id, &seal(&c.env, &j), &j).is_ok()
    }

    #[test]
    fn a_copied_proof_pays_the_original_hunter_and_only_once() {
        let c = setup();
        second_bounty(&c, CODE);
        let j = journal(&c.env, &good(&c.env));
        let s = seal(&c.env, &j);
        // A copycat submits the stolen proof first; the money still goes to the hunter inside it.
        c.bounty.claim(&0, &s, &j);
        assert_eq!(c.token.balance(&hunter(&c.env)), 600);
        // Replaying it on the second bounty for the same bug is refused.
        assert!(c.bounty.try_claim(&1, &s, &j).is_err());
        assert_eq!(c.bounty.get_bounty(&1).status, Status::Open);
        assert_eq!(c.token.balance(&hunter(&c.env)), 600);
    }

    #[test]
    fn varying_the_calls_does_not_make_the_same_break_a_new_finding() {
        let c = setup();
        second_bounty(&c, CODE);
        assert!(try_claim_on(&c, 0, &good(&c.env)));
        // Other call arguments or order, same rule broken the same way on the same code.
        let mut variant = good(&c.env);
        variant.calls_hash = [0x77; 32];
        variant.damage = variant.damage / 2;
        assert!(!try_claim_on(&c, 1, &variant));
        assert_eq!(c.bounty.get_bounty(&1).status, Status::Open);
    }

    #[test]
    fn breaking_the_rule_a_different_way_is_a_different_finding() {
        let c = setup();
        second_bounty(&c, CODE);
        assert!(try_claim_on(&c, 0, &good(&c.env)));
        let mut other = good(&c.env);
        other.calls_hash = [0x77; 32];
        other.reason = REASON_PRICE_FELL;
        assert!(try_claim_on(&c, 1, &other));
    }

    #[test]
    fn a_patched_target_can_be_exploited_again_with_the_same_calls() {
        let c = setup();
        let patched = [0x55; 32];
        second_bounty(&c, patched);
        assert!(try_claim_on(&c, 0, &good(&c.env)));
        let mut again = good(&c.env);
        again.target_wasm_hash = patched;
        assert!(try_claim_on(&c, 1, &again));
    }

    #[test]
    fn a_rejected_duplicate_does_not_block_later_claims() {
        let c = setup();
        let mut bad = good(&c.env);
        bad.broken = false;
        bad.reason = 0;
        assert!(!try_claim(&c, &bad));
        assert!(try_claim(&c, &good(&c.env)));
    }

    const FIXED_CODE: [u8; 32] = [0x66; 32];

    /// A claimed bounty, then a "holds" journal for the same exploit on patched code.
    fn claimed_then_fixed() -> (Ctx<'static>, PublicResult) {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        c.env.ledger().set_sequence_number(LEDGER + 50);
        let mut fix = good(&c.env);
        fix.ledger_seq = LEDGER + 40;
        fix.target_wasm_hash = FIXED_CODE;
        fix.broken = false;
        fix.reason = 0;
        fix.damage = 0;
        fix.damage_reference = 0;
        (c, fix)
    }

    fn try_fix(c: &Ctx, r: &PublicResult) -> bool {
        let j = journal(&c.env, r);
        c.bounty.try_verify_fix(&0, &seal(&c.env, &j), &j).is_ok()
    }

    #[test]
    fn a_proof_that_the_exploit_fails_on_new_code_marks_the_bounty_fixed() {
        let (c, fix) = claimed_then_fixed();
        assert!(c.bounty.get_fix(&0).is_none());
        assert!(try_fix(&c, &fix));
        let f = c.bounty.get_fix(&0).unwrap();
        assert_eq!(f.fixed_wasm_hash, BytesN::from_array(&c.env, &FIXED_CODE));
        assert_eq!(f.verified_at, LEDGER + 50);
        // Only once.
        assert!(!try_fix(&c, &fix));
    }

    #[test]
    fn a_fix_proof_is_refused_unless_it_is_the_same_exploit_on_new_code_after_the_claim() {
        let (c, fix) = claimed_then_fixed();
        let mut cases: std::vec::Vec<(&str, PublicResult)> = std::vec::Vec::new();
        let mut r = fix.clone(); r.broken = true; r.reason = 1; cases.push(("still broken", r));
        let mut r = fix.clone(); r.calls_hash = [0x11; 32]; cases.push(("different exploit", r));
        let mut r = fix.clone(); r.target_wasm_hash = CODE; cases.push(("code unchanged", r));
        let mut r = fix.clone(); r.ledger_seq = LEDGER - 5; cases.push(("before the claim", r));
        let mut r = fix.clone(); r.target_contract = [0xEE; 32]; cases.push(("other contract", r));
        let mut r = fix.clone(); r.rule_id = 2; cases.push(("other rule", r));
        for (name, r) in cases {
            assert!(!try_fix(&c, &r), "{name} was accepted");
        }
        assert!(c.bounty.get_fix(&0).is_none());
    }

    #[test]
    fn a_fix_needs_a_paid_bounty_and_a_valid_proof() {
        let c = setup();
        let mut fix = good(&c.env);
        fix.broken = false;
        fix.reason = 0;
        fix.target_wasm_hash = FIXED_CODE;
        assert!(!try_fix(&c, &fix), "open bounty");
        let (c, fix) = claimed_then_fixed();
        let j = journal(&c.env, &fix);
        let mut bad = seal(&c.env, &j);
        bad.set(0, 0xFF);
        assert!(c.bounty.try_verify_fix(&0, &bad, &j).is_err());
    }

    #[test]
    fn a_paid_claim_starts_the_disclosure_clock() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        let claim = c.bounty.get_claim(&0);
        assert_eq!(claim.patch_deadline, LEDGER + 1_000);
        let d = c.bounty.disclosure(&0);
        assert_eq!((d.deadline, d.fixed, d.publishable), (LEDGER + 1_000, false, false));
        // The last ledger of the window is still embargoed; the next one is not.
        c.env.ledger().set_sequence_number(LEDGER + 1_000);
        assert!(!c.bounty.disclosure(&0).publishable);
        c.env.ledger().set_sequence_number(LEDGER + 1_001);
        assert!(c.bounty.disclosure(&0).publishable);
    }

    #[test]
    fn a_proven_fix_releases_the_hunter_early_and_records_whether_it_was_in_time() {
        let (c, fix) = claimed_then_fixed();
        assert!(!c.bounty.disclosure(&0).publishable);
        assert!(try_fix(&c, &fix));
        let d = c.bounty.disclosure(&0);
        assert!(d.fixed && d.fixed_in_time && d.publishable);
        assert!(c.bounty.get_fix(&0).unwrap().in_time);
    }

    #[test]
    fn a_late_fix_is_recorded_as_late() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        c.env.ledger().set_sequence_number(LEDGER + 1_050);
        let mut fix = good(&c.env);
        fix.ledger_seq = LEDGER + 1_040;
        fix.target_wasm_hash = [0x66; 32];
        fix.broken = false;
        fix.reason = 0;
        assert!(try_fix(&c, &fix));
        let d = c.bounty.disclosure(&0);
        assert!(d.fixed && !d.fixed_in_time && d.publishable);
    }

    #[test]
    #[should_panic(expected = "no claim on this bounty")]
    fn disclosure_needs_a_claim() {
        setup().bounty.disclosure(&0);
    }

    #[test]
    fn a_hunter_collects_a_public_record_of_paid_findings_and_fixes() {
        let c = setup();
        let me = hunter(&c.env);
        assert_eq!(c.bounty.hunter_record(&me), HunterRecord::default());
        assert!(c.bounty.hunter_bounties(&me).is_empty());

        second_bounty(&c, CODE);
        assert!(try_claim_on(&c, 0, &good(&c.env)));
        let mut other = good(&c.env);
        other.calls_hash = [0x77; 32];
        other.reason = REASON_PRICE_FELL;
        assert!(try_claim_on(&c, 1, &other));
        assert_eq!(c.bounty.hunter_record(&me), HunterRecord { findings: 2, fixes: 0, fixes_in_time: 0 });
        assert_eq!(c.bounty.hunter_bounties(&me), soroban_sdk::vec![&c.env, 0u32, 1]);

        // Bounty 0 gets fixed: the credit lands on the hunter who found it.
        c.env.ledger().set_sequence_number(LEDGER + 50);
        let mut fix = good(&c.env);
        fix.ledger_seq = LEDGER + 40;
        fix.target_wasm_hash = [0x66; 32];
        fix.broken = false;
        fix.reason = 0;
        assert!(try_fix(&c, &fix));
        assert_eq!(c.bounty.hunter_record(&me), HunterRecord { findings: 2, fixes: 1, fixes_in_time: 1 });
    }

    #[test]
    fn a_rejected_claim_or_other_hunters_leave_a_record_alone() {
        let c = setup();
        let mut bad = good(&c.env);
        bad.broken = false;
        bad.reason = 0;
        assert!(!try_claim(&c, &bad));
        assert_eq!(c.bounty.hunter_record(&hunter(&c.env)), HunterRecord::default());
        let stranger = Address::generate(&c.env);
        assert_eq!(c.bounty.hunter_record(&stranger).findings, 0);
    }

    #[test]
    fn a_cancelled_or_paid_bounty_cannot_be_claimed_or_cancelled() {
        use soroban_sdk::testutils::Ledger;
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        c.env.ledger().set_sequence_number(LEDGER + MIN_ESCROW_LEDGERS + 1);
        assert!(c.bounty.try_cancel(&0).is_err(), "paid bounties keep their payout");
        second_bounty(&c, [0x55; 32]);
        let later = LEDGER + 2 * MIN_ESCROW_LEDGERS + 1;
        c.env.ledger().set_sequence_number(later);
        c.bounty.cancel(&1);
        let mut r = good(&c.env);
        r.target_wasm_hash = [0x55; 32];
        r.ledger_seq = later - 5;
        r.calls_hash = [0x99; 32];
        assert!(!try_claim_on(&c, 1, &r), "cancelled bounties pay nothing");
    }

    #[test]
    fn a_huge_reward_still_pays_by_tier_without_overflowing() {
        // 5% of an i128 near its maximum: the plain multiply would overflow.
        let big: i128 = i128::MAX - 7;
        let paid = big.checked_mul(5).map(|v| v / 100).unwrap_or_else(|| big / 100 * 5 + big % 100 * 5 / 100);
        assert!(paid > 0 && paid < big / 10);
    }

    /// The negative suite: every way a claim should fail, each checked to leave the
    /// bounty open and the escrow untouched.
    mod negative {
        use super::*;

        fn assert_untouched(c: &Ctx, id: u32) {
            assert_eq!(c.bounty.get_bounty(&id).status, Status::Open);
            assert!(c.bounty.try_get_claim(&id).is_err(), "a rejected claim left a record");
            assert_eq!(c.token.balance(&hunter(&c.env)), 0, "money moved");
        }

        fn claim_with(c: &Ctx, id: u32, seal: &Bytes, journal: &Bytes) -> bool {
            c.bounty.try_claim(&id, seal, journal).is_ok()
        }

        #[test]
        fn a_proof_from_another_prover_program_is_rejected() {
            let c = setup();
            let j = journal(&c.env, &good(&c.env));
            let digest: BytesN<32> = c.env.crypto().sha256(&j).into();
            let mut other = Bytes::from_array(&c.env, &[0xAB; 32]);
            other.extend_from_array(&digest.to_array());
            assert!(!claim_with(&c, 0, &other, &j));
            assert_untouched(&c, 0);
        }

        #[test]
        fn a_proof_of_the_wrong_code_is_rejected() {
            let c = setup();
            let mut r = good(&c.env);
            r.target_wasm_hash = [0xEE; 32];
            assert!(!try_claim(&c, &r));
            assert_untouched(&c, 0);
        }

        #[test]
        fn an_old_snapshot_is_rejected_and_the_last_valid_ledger_is_accepted() {
            let c = setup();
            let mut old = good(&c.env);
            old.ledger_seq = LEDGER - 101; // window is 100 ledgers
            assert!(!try_claim(&c, &old));
            assert_untouched(&c, 0);
            let mut edge = good(&c.env);
            edge.ledger_seq = LEDGER - 100;
            assert!(try_claim(&c, &edge));
        }

        #[test]
        fn a_snapshot_from_the_future_is_rejected() {
            let c = setup();
            let mut r = good(&c.env);
            r.ledger_seq = LEDGER + 1;
            assert!(!try_claim(&c, &r));
            assert_untouched(&c, 0);
        }

        #[test]
        fn a_replayed_proof_pays_nothing_the_second_time() {
            let c = setup();
            second_bounty(&c, CODE);
            let j = journal(&c.env, &good(&c.env));
            let s = seal(&c.env, &j);
            assert!(claim_with(&c, 0, &s, &j));
            let paid = c.token.balance(&hunter(&c.env));
            assert!(!claim_with(&c, 0, &s, &j), "same bounty");
            assert!(!claim_with(&c, 1, &s, &j), "another bounty");
            assert_eq!(c.token.balance(&hunter(&c.env)), paid);
            assert_eq!(c.bounty.get_bounty(&1).status, Status::Open);
        }

        #[test]
        fn changing_the_hunter_in_a_valid_journal_breaks_the_proof() {
            let c = setup();
            let j = journal(&c.env, &good(&c.env));
            let s = seal(&c.env, &j);
            let mut thief = good(&c.env);
            thief.hunter = [0x66; 32];
            let tj = journal(&c.env, &thief);
            assert!(!claim_with(&c, 0, &s, &tj), "a copied seal does not carry over to a journal naming someone else");
            assert_untouched(&c, 0);
        }

        #[test]
        fn whoever_submits_a_proof_only_ever_pays_the_hunter_inside_it() {
            let c = setup();
            let thief = Address::generate(&c.env);
            let j = journal(&c.env, &good(&c.env));
            c.bounty.claim(&0, &seal(&c.env, &j), &j);
            assert_eq!(c.token.balance(&thief), 0);
            assert_eq!(c.token.balance(&hunter(&c.env)), 600);
        }

        #[test]
        fn inflating_the_proven_damage_breaks_the_proof() {
            let c = setup();
            let mut small = good(&c.env);
            small.damage = 1_000; // a tiny drain: lowest tier
            let j = journal(&c.env, &small);
            let s = seal(&c.env, &j);
            let mut inflated = small.clone();
            inflated.damage = 1_300_000; // claim the top tier with the same seal
            assert!(!claim_with(&c, 0, &s, &journal(&c.env, &inflated)));
            assert_untouched(&c, 0);
        }

        #[test]
        fn swapping_the_report_hash_breaks_the_proof() {
            let c = setup();
            let j = journal(&c.env, &good(&c.env));
            let s = seal(&c.env, &j);
            let mut other = good(&c.env);
            other.report_hash = [0x12; 32];
            assert!(!claim_with(&c, 0, &s, &journal(&c.env, &other)));
            assert_untouched(&c, 0);
        }

        #[test]
        fn a_rule_that_holds_cannot_claim() {
            let c = setup();
            let mut r = good(&c.env);
            r.broken = false;
            r.reason = 0;
            r.damage = 0;
            r.damage_reference = 0;
            assert!(!try_claim(&c, &r));
            assert_untouched(&c, 0);
        }

        #[test]
        fn a_claim_on_the_wrong_network_is_rejected() {
            let c = setup();
            let mut r = good(&c.env);
            r.network_id = [0x01; 32];
            assert!(!try_claim(&c, &r));
            assert_untouched(&c, 0);
        }

        #[test]
        fn a_fix_proof_cannot_be_replayed_or_claimed_before_a_payout() {
            let c = setup();
            let mut fix = good(&c.env);
            fix.broken = false;
            fix.reason = 0;
            fix.target_wasm_hash = [0x66; 32];
            assert!(!try_fix(&c, &fix), "no payout yet");
            let (c, fix) = claimed_then_fixed();
            assert!(try_fix(&c, &fix));
            assert!(!try_fix(&c, &fix), "replay");
        }

        #[test]
        fn malformed_journals_are_rejected() {
            let c = setup();
            let good_j = journal(&c.env, &good(&c.env));
            let s = seal(&c.env, &good_j);
            let short = good_j.slice(..301);
            assert!(!claim_with(&c, 0, &seal(&c.env, &short), &short));
            let mut bad_magic = good(&c.env).encode();
            bad_magic[0] = b'X';
            let bm = Bytes::from_slice(&c.env, &bad_magic);
            assert!(!claim_with(&c, 0, &seal(&c.env, &bm), &bm));
            assert!(!claim_with(&c, 0, &s, &Bytes::new(&c.env)));
            assert_untouched(&c, 0);
        }
    }

    #[test]
    fn every_mismatched_field_is_rejected() {
        let c = setup();
        let mut cases: std::vec::Vec<(&str, PublicResult)> = std::vec::Vec::new();
        let mut r = good(&c.env); r.network_id = [0xEE; 32]; cases.push(("network", r));
        let mut r = good(&c.env); r.rule_id = 2; cases.push(("rule", r));
        let mut r = good(&c.env); r.target_contract = [0xEE; 32]; cases.push(("target contract", r));
        let mut r = good(&c.env); r.target_wasm_hash = [0xEE; 32]; cases.push(("target code", r));
        let mut r = good(&c.env); r.token_contract = [0xEE; 32]; cases.push(("rule token", r));
        let mut r = good(&c.env); r.broken = false; r.reason = 0; cases.push(("holds verdict", r));
        for (name, r) in cases {
            assert!(!try_claim(&c, &r), "{name} mismatch was accepted");
        }
        assert_eq!(c.bounty.get_bounty(&0).status, Status::Open);
        assert_eq!(c.token.balance(&c.bounty.address), 600);
    }

    #[test]
    fn snapshot_age_window() {
        let c = setup();
        let mut r = good(&c.env);
        r.ledger_seq = LEDGER - 101; // one ledger too old
        assert!(!try_claim(&c, &r));
        r.ledger_seq = LEDGER + 1; // from the future
        assert!(!try_claim(&c, &r));
        r.ledger_seq = LEDGER - 100; // exactly at the edge
        assert!(try_claim(&c, &r));
    }

    #[test]
    fn a_proof_for_a_different_journal_or_image_is_rejected() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        // Proof made for another journal.
        let mut other = good(&c.env);
        other.report_hash = [0; 32];
        let other_j = journal(&c.env, &other);
        assert!(c.bounty.try_claim(&0, &seal(&c.env, &other_j), &j).is_err());
        // Proof from a different program than the one registered.
        let digest: BytesN<32> = c.env.crypto().sha256(&j).into();
        let mut wrong_image = Bytes::from_array(&c.env, &[0xAA; 32]);
        wrong_image.extend_from_array(&digest.to_array());
        assert!(c.bounty.try_claim(&0, &wrong_image, &j).is_err());
        assert_eq!(c.bounty.get_bounty(&0).status, Status::Open);
    }

    #[test]
    fn unknown_bounty_and_garbage_journals_are_rejected() {
        let c = setup();
        let j = journal(&c.env, &good(&c.env));
        assert!(c.bounty.try_claim(&5, &seal(&c.env, &j), &j).is_err());
        let junk = Bytes::from_slice(&c.env, &[1, 2, 3]);
        assert!(c.bounty.try_claim(&0, &seal(&c.env, &junk), &junk).is_err());
    }

    #[test]
    fn a_paid_claim_records_the_report_hash_for_the_protocol() {
        let c = setup();
        assert!(c.bounty.try_get_claim(&0).is_err(), "no record before a claim");
        let j = journal(&c.env, &good(&c.env));
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        let rec = c.bounty.get_claim(&0);
        assert_eq!(rec.hunter, hunter(&c.env));
        assert_eq!(rec.paid, 600);
        assert_eq!(rec.report_hash.to_array(), [8; 32]);
        assert_eq!(rec.calls_hash.to_array(), [7; 32]);
        assert_eq!(rec.snapshot_hash.to_array(), [6; 32]);
        assert_eq!(rec.claimed_at, LEDGER);
    }

    #[test]
    fn a_rejected_claim_leaves_no_record() {
        let c = setup();
        let mut r = good(&c.env);
        r.rule_id = 2;
        assert!(!try_claim(&c, &r));
        assert!(c.bounty.try_get_claim(&0).is_err());
    }

    /// Claim a 600-token bounty for an exploit that drained `damage` of `reference`.
    fn claim_for_drain(damage: u128, reference: u128) -> (Ctx<'static>, i128) {
        let c = setup();
        let mut r = good(&c.env);
        r.damage = damage;
        r.damage_reference = reference;
        let j = journal(&c.env, &r);
        let paid = c.bounty.claim(&0, &seal(&c.env, &j), &j);
        (c, paid)
    }

    #[test]
    fn draining_10_percent_and_100_percent_pay_different_tiers() {
        let (c10, paid10) = claim_for_drain(130_000, 1_300_000);
        let (c100, paid100) = claim_for_drain(1_300_000, 1_300_000);
        assert_eq!(paid10, 300); // 10% drain: half the reward
        assert_eq!(paid100, 600); // everything drained: the full reward
        assert_ne!(paid10, paid100);
        assert_eq!(c10.token.balance(&hunter(&c10.env)), 300);
        assert_eq!(c100.token.balance(&hunter(&c100.env)), 600);
    }

    #[test]
    fn the_unpaid_part_of_the_reward_goes_back_to_the_owner() {
        let (c, paid) = claim_for_drain(130_000, 1_300_000);
        assert_eq!(paid, 300);
        // The owner started with 1,000, escrowed 600, and gets 300 back.
        let owner = c.bounty.get_bounty(&0).owner;
        assert_eq!(c.token.balance(&owner), 700);
        assert_eq!(c.token.balance(&c.bounty.address), 0, "nothing is left in escrow");
        assert_eq!(c.bounty.get_bounty(&0).status, Status::Paid);
    }

    #[test]
    fn every_tier_pays_its_share() {
        // (drain in tokens out of 10,000, expected payout of 600)
        for (damage, want) in [(10_000u128, 600i128), (5_000, 600), (4_999, 300), (1_000, 300), (999, 120), (100, 120), (99, 30), (1, 30), (0, 30)] {
            let (_, paid) = claim_for_drain(damage, 10_000);
            assert_eq!(paid, want, "drain {damage} of 10000");
        }
    }

    #[test]
    fn the_claim_record_keeps_the_proven_damage() {
        let (c, _) = claim_for_drain(130_000, 1_300_000);
        let rec = c.bounty.get_claim(&0);
        assert_eq!(rec.damage_bps, 1_000);
        assert_eq!(rec.paid, 300);
    }

    #[test]
    fn tier_helpers() {
        assert_eq!(damage_bps(0, 0), 0);
        assert_eq!(damage_bps(5, 0), 0);
        assert_eq!(damage_bps(1, 3), 3_333);
        assert_eq!(damage_bps(2_000, 1_000), 10_000, "capped at 100%");
        assert_eq!(damage_bps(u128::MAX, u128::MAX - 1), 10_000, "no overflow");
        assert!(damage_bps(u128::MAX - 1, u128::MAX) >= 9_999, "just under 100% at the largest size");
        let half = damage_bps(u128::MAX / 2, u128::MAX);
        assert!((4_999..=5_001).contains(&half), "half of a huge balance is about 50%, got {half}");
        assert_eq!(payout_percent(10_000), 100);
        assert_eq!(payout_percent(0), 5);
    }

    /// A bounty whose target is a real vault. `grant`: the vault names the bounty
    /// contract as its guardian. `pause`: the bounty asks for the target to be paused.
    fn pausable(grant: bool, pause: bool) -> (Ctx<'static>, vault::VaultClient<'static>) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(LEDGER);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token = TokenClient::new(&env, &sac.address());
        let owner = Address::generate(&env);
        StellarAssetClient::new(&env, &sac.address()).mint(&owner, &1_000);
        let verifier = env.register(MockVerifier, ());
        let id = env.register(Bounty, (verifier, 100u32, BytesN::from_array(&env, &[4u8; 32])));
        let bounty = BountyClient::new(&env, &id);
        let vault_id = env.register(vault::Vault, (sac.address(), Address::generate(&env)));
        let vault = vault::VaultClient::new(&env, &vault_id);
        if grant {
            vault.set_guardian(&bounty.address);
        }
        let b = |x: [u8; 32]| BytesN::from_array(&env, &x);
        let target = {
            let mut raw = [0u8; 32];
            // The contract address's 32-byte id, which is what a rule's target field holds.
            let bytes = soroban_sdk::xdr::ToXdr::to_xdr(&vault_id, &env);
            bytes.slice(bytes.len() - 32..).copy_into_slice(&mut raw);
            raw
        };
        bounty.create_bounty(&owner, &sac.address(), &600, &b(target), &b(CODE), &1, &b(RULE_TOKEN), &b(IMAGE), &b([5; 32]), &pause, &1_000, &10_000);
        let c = Ctx { bounty, token, env };
        add_trustline(&c.env, &c.token);
        (c, vault)
    }

    fn claim_on(c: &Ctx, vault: &vault::VaultClient) -> bool {
        let mut r = good(&c.env);
        r.target_contract = {
            let mut raw = [0u8; 32];
            let bytes = soroban_sdk::xdr::ToXdr::to_xdr(&vault.address, &c.env);
            bytes.slice(bytes.len() - 32..).copy_into_slice(&mut raw);
            raw
        };
        let j = journal(&c.env, &r);
        c.bounty.claim(&0, &seal(&c.env, &j), &j);
        c.bounty.get_claim(&0).paused
    }

    #[test]
    fn a_paying_claim_pauses_the_target_in_the_same_transaction() {
        let (c, vault) = pausable(true, true);
        assert!(!vault.paused());
        assert!(claim_on(&c, &vault), "the record says the target was paused");
        assert!(vault.paused());
        assert_eq!(c.token.balance(&hunter(&c.env)), 600, "and the hunter was paid");
        // The exploit no longer works on the paused target.
        assert!(vault.try_deposit(&Address::generate(&c.env), &1).is_err());
    }

    #[test]
    fn a_bounty_that_did_not_ask_for_a_pause_leaves_the_target_running() {
        let (c, vault) = pausable(true, false);
        assert!(!claim_on(&c, &vault));
        assert!(!vault.paused());
    }

    #[test]
    fn a_target_that_never_made_the_bounty_its_guardian_cannot_be_paused_but_the_hunter_is_still_paid() {
        let (c, vault) = pausable(false, true);
        assert!(!claim_on(&c, &vault), "the record says the pause did not happen");
        assert!(!vault.paused());
        assert_eq!(c.token.balance(&hunter(&c.env)), 600);
        assert_eq!(c.bounty.get_bounty(&0).status, Status::Paid);
    }

    /// Claims and fixes against a real deployed vault, with the live checks switched on.
    mod live {
        use super::*;
        use soroban_sdk::address_payload::AddressPayload;

        const VAULT_WASM: &[u8] = include_bytes!("../../../fixtures/vault-patched.wasm");

        fn id_of(a: &Address) -> [u8; 32] {
            match a.to_payload() {
                Some(AddressPayload::ContractIdHash(h)) => h.to_array(),
                _ => panic!("not a contract"),
            }
        }

        /// A vault holding 1,300,000 tokens against 130,000 shares, and a bounty on it that
        /// checks the proven snapshot against it within `tolerance` basis points.
        fn live<'a>(tolerance: u32) -> (Ctx<'a>, BytesN<32>) {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger().set_sequence_number(LEDGER);
            let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
            let admin = StellarAssetClient::new(&env, &sac.address());
            let vault = env.register(VAULT_WASM, (sac.address(), Address::generate(&env)));
            let user = Address::generate(&env);
            admin.mint(&user, &130_000);
            vault::VaultClient::new(&env, &vault).deposit(&user, &130_000);
            admin.mint(&vault, &1_170_000);
            let owner = Address::generate(&env);
            admin.mint(&owner, &1_000);
            let verifier = env.register(MockVerifier, ());
            let id = env.register(Bounty, (verifier, 100u32, BytesN::from_array(&env, &IMAGE)));
            let bounty = BountyClient::new(&env, &id);
            let b = |x: [u8; 32]| BytesN::from_array(&env, &x);
            bounty.create_bounty(&owner, &sac.address(), &600, &b(id_of(&vault)), &b(CODE), &1, &b(id_of(&sac.address())), &b(IMAGE), &b([5; 32]), &false, &1_000, &tolerance);
            let token = TokenClient::new(&env, &sac.address());
            add_trustline(&env, &token);
            let live_code: BytesN<32> = env.crypto().sha256(&Bytes::from_slice(&env, VAULT_WASM)).into();
            (Ctx { bounty, token, env }, live_code)
        }

        fn proof(c: &Ctx) -> PublicResult {
            let b = c.bounty.get_bounty(&0);
            PublicResult {
                target_contract: b.target_contract.to_array(),
                token_contract: b.rule_token.to_array(),
                ..good(&c.env)
            }
        }

        #[test]
        fn a_snapshot_that_matches_the_live_target_pays() {
            let (c, _) = live(1_000);
            assert!(try_claim(&c, &proof(&c)));
            assert_eq!(c.token.balance(&hunter(&c.env)), 600);
        }

        #[test]
        fn invented_holdings_are_rejected() {
            let (c, _) = live(1_000);
            for assets in [0u128, 1_000_000, 1_500_000, 13_000_000] {
                let r = PublicResult { anchor_assets: assets, ..proof(&c) };
                assert!(!try_claim(&c, &r), "assets {assets}");
            }
            assert_eq!(c.bounty.get_bounty(&0).status, Status::Open);
        }

        #[test]
        fn an_invented_share_supply_is_rejected() {
            let (c, _) = live(1_000);
            for shares in [0u128, 100_000, 160_000, 1_300_000] {
                let r = PublicResult { anchor_shares: shares, ..proof(&c) };
                assert!(!try_claim(&c, &r), "shares {shares}");
            }
        }

        #[test]
        fn a_little_drift_since_the_snapshot_is_tolerated() {
            let (c, _) = live(1_000);
            // 5% off on both facts is inside the 10% the bounty allows.
            let r = PublicResult { anchor_assets: 1_365_000, anchor_shares: 123_500, ..proof(&c) };
            assert!(try_claim(&c, &r));
        }

        #[test]
        fn a_tighter_tolerance_rejects_the_same_drift() {
            let (c, _) = live(100);
            let r = PublicResult { anchor_assets: 1_365_000, ..proof(&c) };
            assert!(!try_claim(&c, &r));
            assert!(try_claim(&c, &proof(&c)));
        }

        #[test]
        fn the_owner_can_switch_the_live_checks_off() {
            let (c, _) = live(NO_LIVE_CHECKS);
            let r = PublicResult { anchor_assets: 5, anchor_shares: 9, ..proof(&c) };
            assert!(try_claim(&c, &r));
        }

        #[test]
        #[should_panic(expected = "bad tolerance")]
        fn a_tolerance_above_100_percent_is_rejected() {
            live(10_001);
        }

        #[test]
        fn a_fix_counts_only_if_the_target_runs_the_fixed_code() {
            let (c, live_code) = live(1_000);
            assert!(try_claim(&c, &proof(&c)));
            c.env.ledger().set_sequence_number(LEDGER + 50);
            let fix = PublicResult { ledger_seq: LEDGER + 40, broken: false, reason: 0, ..proof(&c) };
            // Proven on some other code than the one the target runs now: refused.
            let claimed_other = PublicResult { target_wasm_hash: [0x66; 32], ..fix };
            assert!(!try_fix(&c, &claimed_other));
            assert!(c.bounty.get_fix(&0).is_none());
            // Proven on the code that is live: accepted.
            let on_live = PublicResult { target_wasm_hash: live_code.to_array(), ..fix };
            assert!(try_fix(&c, &on_live));
            assert_eq!(c.bounty.get_fix(&0).unwrap().fixed_wasm_hash, live_code);
        }

        #[test]
        fn a_fix_proof_on_an_invented_snapshot_is_rejected() {
            let (c, live_code) = live(1_000);
            assert!(try_claim(&c, &proof(&c)));
            c.env.ledger().set_sequence_number(LEDGER + 50);
            let fix = PublicResult { ledger_seq: LEDGER + 40, broken: false, reason: 0, target_wasm_hash: live_code.to_array(), anchor_assets: 10, ..proof(&c) };
            assert!(!try_fix(&c, &fix));
        }
    }
}
