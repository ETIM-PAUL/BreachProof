//! Demo bounty target #2: a minimal fungible token with three planted bugs, one for
//! each of the rules that are not about a share vault.
//!
//! BUG 1: `set_admin` never checks the current admin, so anyone can take over.
//!        (breaks `fixed-admin`)
//! BUG 2: `transfer` never calls `from.require_auth()`, so anyone can move anyone's tokens.
//!        (breaks `no-transfer-without-auth`)
//! BUG 3: `claim_reward` credits tokens without recording them in `TotalSupply`, and anyone
//!        may call it. (breaks `supply-conservation`)
//!
//! Build with `--features patched` for the fixed contract.
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env};

#[contracttype]
enum Key {
    Admin,
    TotalSupply,
    Balance(Address),
}

#[contract]
pub struct DemoToken;

fn admin(env: &Env) -> Address {
    env.storage().instance().get(&Key::Admin).unwrap()
}

fn balance_of(env: &Env, who: &Address) -> i128 {
    env.storage().persistent().get(&Key::Balance(who.clone())).unwrap_or(0)
}

fn set_balance(env: &Env, who: &Address, v: i128) {
    env.storage().persistent().set(&Key::Balance(who.clone()), &v);
}

fn supply(env: &Env) -> i128 {
    env.storage().instance().get(&Key::TotalSupply).unwrap_or(0)
}

#[contractimpl]
impl DemoToken {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&Key::Admin, &admin);
        env.storage().instance().set(&Key::TotalSupply, &0i128);
    }

    /// Admin only: create tokens and record them in the supply.
    pub fn mint(env: Env, to: Address, amount: i128) {
        admin(&env).require_auth();
        assert!(amount > 0, "amount must be positive");
        set_balance(&env, &to, balance_of(&env, &to) + amount);
        env.storage().instance().set(&Key::TotalSupply, &(supply(&env) + amount));
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        // BUG 2: missing `from.require_auth();`
        #[cfg(feature = "patched")]
        from.require_auth();
        assert!(amount > 0, "amount must be positive");
        let held = balance_of(&env, &from);
        assert!(held >= amount, "insufficient balance");
        set_balance(&env, &from, held - amount);
        set_balance(&env, &to, balance_of(&env, &to) + amount);
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        // BUG 1: missing `admin(&env).require_auth();`
        #[cfg(feature = "patched")]
        admin(&env).require_auth();
        env.storage().instance().set(&Key::Admin, &new_admin);
    }

    /// Pay a reward to `to`.
    pub fn claim_reward(env: Env, to: Address, amount: i128) {
        // BUG 3: callable by anyone, and the supply is not updated.
        #[cfg(feature = "patched")]
        {
            admin(&env).require_auth();
            env.storage().instance().set(&Key::TotalSupply, &(supply(&env) + amount));
        }
        assert!(amount > 0, "amount must be positive");
        set_balance(&env, &to, balance_of(&env, &to) + amount);
    }

    /// Admin only: run new code. This is how the protocol ships the fix.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        admin(&env).require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn balance(env: Env, who: Address) -> i128 {
        balance_of(&env, &who)
    }

    pub fn total_supply(env: Env) -> i128 {
        supply(&env)
    }

    pub fn admin(env: Env) -> Address {
        admin(&env)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    fn setup() -> (Env, DemoTokenClient<'static>, Address) {
        let env = Env::default();
        let admin = Address::generate(&env);
        let id = env.register(DemoToken, (admin.clone(),));
        let c = DemoTokenClient::new(&env, &id);
        (env, c, admin)
    }

    #[test]
    fn minting_records_the_supply() {
        let (env, c, _) = setup();
        env.mock_all_auths();
        let a = Address::generate(&env);
        c.mint(&a, &1_000);
        assert_eq!((c.balance(&a), c.total_supply()), (1_000, 1_000));
    }

    #[cfg(not(feature = "patched"))]
    mod bugs {
        use super::*;

        #[test]
        fn anyone_can_become_admin() {
            let (env, c, admin) = setup();
            let thief = Address::generate(&env);
            c.set_admin(&thief); // no auth mocked at all
            assert_ne!(c.admin(), admin);
            assert_eq!(c.admin(), thief);
        }

        #[test]
        fn anyone_can_move_anyones_tokens() {
            let (env, c, _) = setup();
            env.mock_all_auths();
            let (victim, thief) = (Address::generate(&env), Address::generate(&env));
            c.mint(&victim, &500);
            env.set_auths(&[]);
            c.transfer(&victim, &thief, &500);
            assert_eq!((c.balance(&victim), c.balance(&thief)), (0, 500));
        }

        #[test]
        fn rewards_appear_without_a_supply_record() {
            let (env, c, _) = setup();
            let a = Address::generate(&env);
            c.claim_reward(&a, &900);
            assert_eq!((c.balance(&a), c.total_supply()), (900, 0));
        }
    }

    #[cfg(feature = "patched")]
    mod fixed {
        use super::*;

        #[test]
        #[should_panic]
        fn set_admin_needs_the_admin() {
            let (env, c, _) = setup();
            c.set_admin(&Address::generate(&env));
        }

        #[test]
        #[should_panic]
        fn transfer_needs_the_sender() {
            let (env, c, _) = setup();
            env.mock_all_auths();
            let (a, b) = (Address::generate(&env), Address::generate(&env));
            c.mint(&a, &10);
            env.set_auths(&[]);
            c.transfer(&a, &b, &10);
        }

        #[test]
        #[should_panic]
        fn rewards_need_the_admin() {
            let (env, c, _) = setup();
            c.claim_reward(&Address::generate(&env), &1);
        }

        #[test]
        fn an_admin_reward_is_recorded() {
            let (env, c, _) = setup();
            env.mock_all_auths();
            let a = Address::generate(&env);
            c.claim_reward(&a, &40);
            assert_eq!((c.balance(&a), c.total_supply()), (40, 40));
        }
    }
}
