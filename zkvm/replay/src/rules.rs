//! Rules a protocol can register: an invariant over the state before and
//! after the hunter's calls. A rule "breaks" when the exploit violates it.
use serde::{Deserialize, Serialize};
use soroban_env_host::xdr::*;
use std::collections::{BTreeMap, BTreeSet};

/// Which rule, and the contracts it applies to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub id: RuleId,
    /// Contract the rule protects (the vault).
    pub target: [u8; 32],
    /// Token contract the target holds.
    pub token: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleId {
    /// Share-vault solvency, see [`solvency`].
    Solvency = 1,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Holds,
    Broken(BrokenReason),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenReason {
    /// Value per share fell: remaining holders were diluted or the vault became insolvent.
    PriceFell,
    /// A holder who did not sign lost shares.
    ForeignShares,
}

/// Ledger state on one side of the replay, decoded by key.
#[derive(Default)]
pub struct Side {
    entries: BTreeMap<Vec<u8>, LedgerEntryData>,
}

impl Side {
    pub fn new(entries: BTreeMap<Vec<u8>, LedgerEntryData>) -> Self {
        Self { entries }
    }
    fn contract_data(&self, contract: &[u8; 32]) -> impl Iterator<Item = &ContractDataEntry> + '_ {
        let c = ScAddress::Contract(ContractId(Hash(*contract)));
        self.entries.values().filter_map(move |d| match d {
            LedgerEntryData::ContractData(cd) if cd.contract == c => Some(cd),
            _ => None,
        })
    }
}

/// Everything a rule may look at.
pub struct Context<'a> {
    pub before: &'a Side,
    pub after: &'a Side,
    /// Accounts that signed (the transaction sources). The hunter cannot sign for anyone else.
    pub signers: &'a BTreeSet<ScAddress>,
}

pub fn check(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    match spec.id {
        RuleId::Solvency => solvency(spec, ctx),
    }
}

fn sym(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(s.try_into().expect("short symbol")))
}

fn as_i128(v: &ScVal) -> Option<i128> {
    match v {
        ScVal::I128(p) => Some(((p.hi as i128) << 64) | p.lo as i128),
        _ => None,
    }
}

/// `TotalShares` from the vault's instance storage.
fn total_shares(side: &Side, vault: &[u8; 32]) -> Result<i128, String> {
    for cd in side.contract_data(vault) {
        if let (ScVal::LedgerKeyContractInstance, ScVal::ContractInstance(i)) = (&cd.key, &cd.val) {
            let want = ScVal::Vec(Some(ScVec(vec![sym("TotalShares")].try_into().map_err(|_| "vec")?)));
            let Some(map) = &i.storage else { return Ok(0) };
            return Ok(map.iter().find(|e| e.key == want).and_then(|e| as_i128(&e.val)).unwrap_or(0));
        }
    }
    Err("vault instance not in snapshot".into())
}

/// Token balance held by the vault, from the token contract's `Balance(vault)` entry.
fn vault_assets(side: &Side, spec: &RuleSpec) -> Result<i128, String> {
    let holder = ScAddress::Contract(ContractId(Hash(spec.target)));
    let want = ScVal::Vec(Some(ScVec(
        vec![sym("Balance"), ScVal::Address(holder)].try_into().map_err(|_| "vec")?,
    )));
    for cd in side.contract_data(&spec.token) {
        if cd.key == want {
            if let ScVal::Map(Some(m)) = &cd.val {
                return m
                    .iter()
                    .find(|e| e.key == sym("amount"))
                    .and_then(|e| as_i128(&e.val))
                    .ok_or_else(|| "balance entry has no amount".into());
            }
        }
    }
    Ok(0)
}

/// `Shares(holder)` entries of the vault.
fn shares(side: &Side, vault: &[u8; 32]) -> BTreeMap<ScAddress, i128> {
    let mut out = BTreeMap::new();
    for cd in side.contract_data(vault) {
        if let ScVal::Vec(Some(v)) = &cd.key {
            if let [name, ScVal::Address(a)] = v.as_slice() {
                if *name == sym("Shares") {
                    out.insert(a.clone(), as_i128(&cd.val).unwrap_or(0));
                }
            }
        }
    }
    out
}

/// Share-vault solvency. Broken when either
/// 1. a holder who did not sign lost shares (someone redeemed for them), or
/// 2. value per share fell (`assets / total_shares`), i.e. holders were diluted.
///
/// Rounding in the vault's favour is allowed, so the price may stay level or rise.
pub fn solvency(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    let (sb, sa) = (shares(ctx.before, &spec.target), shares(ctx.after, &spec.target));
    for (holder, before) in &sb {
        let after = sa.get(holder).copied().unwrap_or(0);
        if after < *before && !ctx.signers.contains(holder) {
            return Ok(Verdict::Broken(BrokenReason::ForeignShares));
        }
    }

    let (tb, ta) = (total_shares(ctx.before, &spec.target)?, total_shares(ctx.after, &spec.target)?);
    let (ab, aa) = (vault_assets(ctx.before, spec)?, vault_assets(ctx.after, spec)?);
    if tb > 0 && ta > 0 {
        // aa/ta >= ab/tb, cross-multiplied
        let lhs = aa.checked_mul(tb).ok_or("overflow")?;
        let rhs = ab.checked_mul(ta).ok_or("overflow")?;
        if lhs < rhs {
            return Ok(Verdict::Broken(BrokenReason::PriceFell));
        }
    }
    Ok(Verdict::Holds)
}

/// How much the exploit drained, and what it was measured against.
/// Returns `(damage, reference)`: tokens that left the target, and the target's
/// holdings before the calls. Damage is zero if the vault ended with as much as it started with.
pub fn damage(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let (before, after) = (vault_assets(ctx.before, spec)?, vault_assets(ctx.after, spec)?);
    let reference = u128::try_from(before.max(0)).map_err(|_| "negative balance")?;
    let drained = u128::try_from((before - after).max(0)).map_err(|_| "negative drain")?;
    Ok((drained, reference))
}
