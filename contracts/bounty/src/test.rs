extern crate std;
use super::*;
use std::string::ToString;

#[test]
fn decodes_the_golden_sample_like_the_guest_side() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/public-result-sample.json")).unwrap();
    let journal = hex::decode(include_str!("../../../fixtures/public-result-sample.hex").trim()).unwrap();

    let env = Env::default();
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env),));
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
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env),));
    BountyClient::new(&env, &id).decode_result(&Bytes::from_slice(&env, &[0u8; 10]));
}

#[test]
#[should_panic(expected = "malformed journal")]
fn rejects_a_journal_with_the_wrong_magic() {
    let env = Env::default();
    let id = env.register(Bounty, (<Address as soroban_sdk::testutils::Address>::generate(&env),));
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
        let id = env.register(Bounty, (verifier,));
        Ctx { bounty: BountyClient::new(&env, &id), token: TokenClient::new(&env, &sac.address()), owner, env }
    }

    fn create(c: &Ctx, reward: i128, rule_id: u32) -> u32 {
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        c.bounty.create_bounty(&c.owner, &c.token.address, &reward, &b(1), &b(2), &rule_id, &b(3), &b(4), &b(5))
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
    fn an_owner_who_cannot_fund_the_reward_cannot_create_it() {
        let c = setup();
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        let r = c.bounty.try_create_bounty(&c.owner, &c.token.address, &1_001, &b(1), &b(2), &1, &b(3), &b(4), &b(5));
        assert!(r.is_err());
        assert_eq!(c.bounty.bounty_count(), 0);
        assert_eq!(c.token.balance(&c.owner), 1_000);
    }

    #[test]
    fn creating_requires_the_owners_signature() {
        let c = setup();
        c.env.mock_auths(&[]);
        let b = |x: u8| BytesN::from_array(&c.env, &[x; 32]);
        assert!(c.bounty.try_create_bounty(&c.owner, &c.token.address, &100, &b(1), &b(2), &1, &b(3), &b(4), &b(5)).is_err());
    }

    #[test]
    #[should_panic(expected = "no such bounty")]
    fn unknown_bounty_id() {
        setup().bounty.get_bounty(&7);
    }
}
