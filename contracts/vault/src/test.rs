extern crate std;
use super::*;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::token::{StellarAssetClient, TokenClient};

struct Ctx<'a> {
    env: Env,
    vault: VaultClient<'a>,
    token: TokenClient<'a>,
    mint: StellarAssetClient<'a>,
    admin: Address,
}

fn setup<'a>() -> Ctx<'a> {
    let env = Env::default();
    env.mock_all_auths();
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let admin = Address::generate(&env);
    let vault_id = env.register(Vault, (sac.address(), admin.clone()));
    Ctx {
        admin,
        vault: VaultClient::new(&env, &vault_id),
        token: TokenClient::new(&env, &sac.address()),
        mint: StellarAssetClient::new(&env, &sac.address()),
        env,
    }
}

#[test]
fn normal_use_pays_back_exactly() {
    let c = setup();
    let alice = Address::generate(&c.env);
    c.mint.mint(&alice, &1_000);
    let shares = c.vault.deposit(&alice, &1_000);
    assert_eq!(shares, 1_000);
    assert_eq!(c.vault.withdraw(&alice, &shares, &alice), 1_000);
    assert_eq!(c.token.balance(&alice), 1_000);
}

#[cfg(not(feature = "patched"))]
#[test]
fn bug1_anyone_can_withdraw_for_someone_else() {
    let c = setup();
    let victim = Address::generate(&c.env);
    let attacker = Address::generate(&c.env);
    c.mint.mint(&victim, &1_000);
    c.vault.deposit(&victim, &1_000);

    // From here on no signatures are provided at all.
    c.env.mock_auths(&[]);
    // Control: a call that does check auth is rejected.
    assert!(c.vault.try_deposit(&attacker, &1).is_err());
    // The buggy call goes through and pays the attacker.
    let stolen = c.vault.withdraw(&victim, &1_000, &attacker);
    assert_eq!(stolen, 1_000);
    assert_eq!(c.token.balance(&attacker), 1_000);
    assert_eq!(c.vault.balance(&victim), 0);
}

#[cfg(not(feature = "patched"))]
#[test]
fn bug2_rounding_up_mints_more_value_than_paid() {
    let c = setup();
    let alice = Address::generate(&c.env);
    let attacker = Address::generate(&c.env);
    let donor = Address::generate(&c.env);
    c.mint.mint(&alice, &1_000);
    c.vault.deposit(&alice, &1_000);
    // Donation (or accrued yield): a share is now worth 10 tokens.
    c.mint.mint(&donor, &9_000);
    c.token.transfer(&donor, &c.vault.address, &9_000);

    c.mint.mint(&attacker, &11);
    let minted = c.vault.deposit(&attacker, &11);
    assert_eq!(minted, 2); // correct (round down) would be 1
    let out = c.vault.withdraw(&attacker, &minted, &attacker);
    assert!(out > 11, "attacker got {out} for 11");
    // The loss lands on Alice.
    let alice_out = c.vault.withdraw(&alice, &1_000, &alice);
    assert!(alice_out < 10_000, "alice got {alice_out}");
}

#[cfg(feature = "patched")]
#[test]
fn patched_withdraw_needs_the_owners_signature() {
    let c = setup();
    let victim = Address::generate(&c.env);
    let attacker = Address::generate(&c.env);
    c.mint.mint(&victim, &1_000);
    c.vault.deposit(&victim, &1_000);
    c.env.mock_auths(&[]);
    assert!(c.vault.try_withdraw(&victim, &1_000, &attacker).is_err());
    assert_eq!(c.vault.balance(&victim), 1_000);
}

#[cfg(feature = "patched")]
#[test]
fn patched_deposit_rounds_down() {
    let c = setup();
    let alice = Address::generate(&c.env);
    let attacker = Address::generate(&c.env);
    let donor = Address::generate(&c.env);
    c.mint.mint(&alice, &1_000);
    c.vault.deposit(&alice, &1_000);
    c.mint.mint(&donor, &9_000);
    c.token.transfer(&donor, &c.vault.address, &9_000);
    c.mint.mint(&attacker, &11);
    assert_eq!(c.vault.deposit(&attacker, &11), 1);
}

mod pause {
    use super::*;

    #[test]
    fn a_guardian_can_pause_and_nobody_can_use_the_vault_until_the_admin_resumes() {
        let c = setup();
        let guardian = Address::generate(&c.env);
        let alice = Address::generate(&c.env);
        c.mint.mint(&alice, &1_000);
        let shares = c.vault.deposit(&alice, &500);
        c.vault.set_guardian(&guardian);
        assert!(!c.vault.paused());

        c.vault.pause();
        assert!(c.vault.paused());
        assert!(c.vault.try_deposit(&alice, &100).is_err());
        // Bug 1 is still there, but a paused vault stops the exploit too.
        assert!(c.vault.try_withdraw(&alice, &shares, &Address::generate(&c.env)).is_err());

        c.vault.unpause();
        assert_eq!(c.vault.withdraw(&alice, &shares, &alice), 500);
    }

    #[test]
    fn only_the_guardian_can_pause_and_only_the_admin_can_resume_or_appoint() {
        let c = setup();
        let guardian = Address::generate(&c.env);
        c.vault.set_guardian(&guardian);

        c.env.mock_auths(&[]);
        assert!(c.vault.try_pause().is_err(), "no signature, no pause");
        assert!(c.vault.try_unpause().is_err());
        assert!(c.vault.try_set_guardian(&guardian).is_err());

        use soroban_sdk::{testutils::MockAuth, testutils::MockAuthInvoke, IntoVal};
        c.env.mock_auths(&[MockAuth {
            address: &c.admin,
            invoke: &MockAuthInvoke { contract: &c.vault.address, fn_name: "pause", args: ().into_val(&c.env), sub_invokes: &[] },
        }]);
        assert!(c.vault.try_pause().is_err(), "the admin is not the guardian");
    }

    #[test]
    fn pausing_needs_a_guardian() {
        let c = setup();
        assert!(c.vault.try_pause().is_err());
        assert_eq!(c.vault.guardian(), None);
    }
}
