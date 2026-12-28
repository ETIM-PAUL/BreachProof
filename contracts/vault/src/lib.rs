//! Demo bounty target: a single-token share vault with two planted bugs.
//!
//! BUG 1: `withdraw` never calls `user.require_auth()`, so anyone can burn
//!        another user's shares and send the tokens to themselves.
//! BUG 2: `deposit` rounds minted shares UP instead of down, so a depositor
//!        is credited with more than they paid once a share is worth > 1 token.
//!
//! Emergency stop: the admin can name a guardian (for example the bounty vault)
//! that may `pause()` deposits and withdrawals. Only the admin can `unpause()`.
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, BytesN, Env};

#[contracttype]
enum Key {
    Admin,
    Guardian,
    Paused,
    Token,
    TotalShares,
    Shares(Address),
}

#[contract]
pub struct Vault;

fn admin(env: &Env) -> Address {
    env.storage().instance().get(&Key::Admin).unwrap()
}

fn is_paused(env: &Env) -> bool {
    env.storage().instance().get(&Key::Paused).unwrap_or(false)
}

fn token_client(env: &Env) -> token::Client<'_> {
    let t: Address = env.storage().instance().get(&Key::Token).unwrap();
    token::Client::new(env, &t)
}

fn total_shares(env: &Env) -> i128 {
    env.storage().instance().get(&Key::TotalShares).unwrap_or(0)
}

fn shares_of(env: &Env, user: &Address) -> i128 {
    env.storage().persistent().get(&Key::Shares(user.clone())).unwrap_or(0)
}

fn set_shares(env: &Env, user: &Address, v: i128) {
    env.storage().persistent().set(&Key::Shares(user.clone()), &v);
}

#[contractimpl]
impl Vault {
    pub fn __constructor(env: Env, token: Address, admin: Address) {
        env.storage().instance().set(&Key::Token, &token);
        env.storage().instance().set(&Key::Admin, &admin);
    }

    /// Admin only: switch to patched code. The state stays as it is.
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        admin(&env).require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    /// Admin only: choose who may pause the vault in an emergency.
    pub fn set_guardian(env: Env, guardian: Address) {
        admin(&env).require_auth();
        env.storage().instance().set(&Key::Guardian, &guardian);
    }

    /// Guardian only: stop deposits and withdrawals.
    pub fn pause(env: Env) {
        let g: Address = env.storage().instance().get(&Key::Guardian).expect("no guardian set");
        g.require_auth();
        env.storage().instance().set(&Key::Paused, &true);
    }

    /// Admin only: resume after a fix.
    pub fn unpause(env: Env) {
        admin(&env).require_auth();
        env.storage().instance().set(&Key::Paused, &false);
    }

    pub fn paused(env: Env) -> bool {
        is_paused(&env)
    }

    pub fn guardian(env: Env) -> Option<Address> {
        env.storage().instance().get(&Key::Guardian)
    }

    /// Deposit `amount` tokens and receive shares. Returns shares minted.
    pub fn deposit(env: Env, user: Address, amount: i128) -> i128 {
        user.require_auth();
        assert!(!is_paused(&env), "vault is paused");
        assert!(amount > 0, "amount must be positive");
        let token = token_client(&env);
        let assets = token.balance(&env.current_contract_address());
        let total = total_shares(&env);
        let shares = if total == 0 || assets == 0 {
            amount
        } else {
            // BUG 2: rounds up. Correct: amount * total / assets.
            #[cfg(not(feature = "patched"))]
            let minted = (amount * total + assets - 1) / assets;
            #[cfg(feature = "patched")]
            let minted = amount * total / assets;
            minted
        };
        token.transfer(&user, &env.current_contract_address(), &amount);
        set_shares(&env, &user, shares_of(&env, &user) + shares);
        env.storage().instance().set(&Key::TotalShares, &(total + shares));
        shares
    }

    /// Burn `shares` of `user` and send the tokens to `to`. Returns tokens paid.
    pub fn withdraw(env: Env, user: Address, shares: i128, to: Address) -> i128 {
        // BUG 1: missing `user.require_auth();`
        #[cfg(feature = "patched")]
        user.require_auth();
        assert!(!is_paused(&env), "vault is paused");
        let held = shares_of(&env, &user);
        assert!(shares > 0 && shares <= held, "bad share amount");
        let token = token_client(&env);
        let assets = token.balance(&env.current_contract_address());
        let total = total_shares(&env);
        let out = shares * assets / total;
        set_shares(&env, &user, held - shares);
        env.storage().instance().set(&Key::TotalShares, &(total - shares));
        token.transfer(&env.current_contract_address(), &to, &out);
        out
    }

    pub fn balance(env: Env, user: Address) -> i128 {
        shares_of(&env, &user)
    }

    pub fn total_shares(env: Env) -> i128 {
        total_shares(&env)
    }

    pub fn total_assets(env: Env) -> i128 {
        token_client(&env).balance(&env.current_contract_address())
    }
}

#[cfg(test)]
mod test;
