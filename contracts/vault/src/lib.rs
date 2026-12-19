//! Demo bounty target: a single-token share vault with two planted bugs.
//!
//! BUG 1: `withdraw` never calls `user.require_auth()`, so anyone can burn
//!        another user's shares and send the tokens to themselves.
//! BUG 2: `deposit` rounds minted shares UP instead of down, so a depositor
//!        is credited with more than they paid once a share is worth > 1 token.
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
enum Key {
    Token,
    TotalShares,
    Shares(Address),
}

#[contract]
pub struct Vault;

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
    pub fn __constructor(env: Env, token: Address) {
        env.storage().instance().set(&Key::Token, &token);
    }

    /// Deposit `amount` tokens and receive shares. Returns shares minted.
    pub fn deposit(env: Env, user: Address, amount: i128) -> i128 {
        user.require_auth();
        assert!(amount > 0, "amount must be positive");
        let token = token_client(&env);
        let assets = token.balance(&env.current_contract_address());
        let total = total_shares(&env);
        let shares = if total == 0 || assets == 0 {
            amount
        } else {
            // BUG 2: rounds up. Correct: amount * total / assets.
            (amount * total + assets - 1) / assets
        };
        token.transfer(&user, &env.current_contract_address(), &amount);
        set_shares(&env, &user, shares_of(&env, &user) + shares);
        env.storage().instance().set(&Key::TotalShares, &(total + shares));
        shares
    }

    /// Burn `shares` of `user` and send the tokens to `to`. Returns tokens paid.
    pub fn withdraw(env: Env, user: Address, shares: i128, to: Address) -> i128 {
        // BUG 1: missing `user.require_auth();`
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
