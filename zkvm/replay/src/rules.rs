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
    /// Token supply conservation, see [`supply_conservation`].
    SupplyConservation = 2,
    /// The target's admin never changes, see [`fixed_admin`].
    FixedAdmin = 3,
    /// No holder's tokens move without that holder signing, see [`no_transfer_without_auth`].
    NoTransferWithoutAuth = 4,
    /// Funds are never left with no one able to claim them, see [`no_locked_funds`].
    NoLockedFunds = 5,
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
    /// Balances changed by a different amount than the recorded supply.
    SupplyMismatch,
    /// The target's `Admin` entry changed.
    AdminChanged,
    /// A holder's tokens fell without that holder signing.
    UnauthorizedTransfer,
    /// The target holds tokens that no share holder can claim.
    FundsLocked,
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
        RuleId::SupplyConservation => supply_conservation(spec, ctx),
        RuleId::FixedAdmin => fixed_admin(spec, ctx),
        RuleId::NoTransferWithoutAuth => no_transfer_without_auth(spec, ctx),
        RuleId::NoLockedFunds => no_locked_funds(spec, ctx),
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
            return match &cd.val {
                ScVal::Map(Some(m)) => m
                    .iter()
                    .find(|e| e.key == sym("amount"))
                    .and_then(|e| as_i128(&e.val))
                    .ok_or_else(|| "balance entry has no amount".into()),
                // A token contract that stores the balance as a plain number.
                other => as_i128(other).ok_or_else(|| "balance entry is not a number".into()),
            };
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

/// A named value in a contract's instance storage (`Key::Name` in Soroban SDK enums).
fn instance_value(side: &Side, contract: &[u8; 32], name: &str) -> Result<Option<ScVal>, String> {
    let want = ScVal::Vec(Some(ScVec(vec![sym(name)].try_into().map_err(|_| "vec")?)));
    for cd in side.contract_data(contract) {
        if let (ScVal::LedgerKeyContractInstance, ScVal::ContractInstance(i)) = (&cd.key, &cd.val) {
            let Some(map) = &i.storage else { return Ok(None) };
            return Ok(map.iter().find(|e| e.key == want).map(|e| e.val.clone()));
        }
    }
    Err("contract instance not in snapshot".into())
}

/// Every `Balance(holder)` entry of a token contract. Reads both the stellar asset
/// contract layout (a map with `amount`) and a plain `i128` balance.
fn balances(side: &Side, token: &[u8; 32]) -> BTreeMap<ScAddress, i128> {
    let mut out = BTreeMap::new();
    for cd in side.contract_data(token) {
        let ScVal::Vec(Some(v)) = &cd.key else { continue };
        let [name, ScVal::Address(holder)] = v.as_slice() else { continue };
        if *name != sym("Balance") {
            continue;
        }
        let amount = match &cd.val {
            ScVal::Map(Some(m)) => m.iter().find(|e| e.key == sym("amount")).and_then(|e| as_i128(&e.val)),
            other => as_i128(other),
        };
        out.insert(holder.clone(), amount.unwrap_or(0));
    }
    out
}

/// Supply conservation. The target is a token contract that records `TotalSupply`.
/// Broken when the sum of all balances changed by a different amount than the
/// recorded supply, which means tokens were created or destroyed off the books.
pub fn supply_conservation(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    let supply = |side: &Side| -> Result<i128, String> {
        Ok(instance_value(side, &spec.target, "TotalSupply")?.as_ref().and_then(as_i128).unwrap_or(0))
    };
    let sum = |side: &Side| balances(side, &spec.target).values().try_fold(0i128, |a, b| a.checked_add(*b));
    let balance_change = sum(ctx.after).zip(sum(ctx.before)).map(|(a, b)| a.checked_sub(b)).flatten().ok_or("overflow")?;
    let supply_change = supply(ctx.after)?.checked_sub(supply(ctx.before)?).ok_or("overflow")?;
    Ok(if balance_change != supply_change { Verdict::Broken(BrokenReason::SupplyMismatch) } else { Verdict::Holds })
}

/// Fixed admin. Broken when the target's `Admin` entry is different afterwards.
pub fn fixed_admin(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    let (b, a) = (instance_value(ctx.before, &spec.target, "Admin")?, instance_value(ctx.after, &spec.target, "Admin")?);
    Ok(if b != a { Verdict::Broken(BrokenReason::AdminChanged) } else { Verdict::Holds })
}

/// No transfer without auth. Broken when any holder of `spec.token`, other than the
/// target itself, ends with fewer tokens and did not sign the transaction.
pub fn no_transfer_without_auth(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    let (before, after) = (balances(ctx.before, &spec.token), balances(ctx.after, &spec.token));
    let target = ScAddress::Contract(ContractId(Hash(spec.target)));
    for (holder, b) in &before {
        let a = after.get(holder).copied().unwrap_or(0);
        if a < *b && *holder != target && !ctx.signers.contains(holder) {
            return Ok(Verdict::Broken(BrokenReason::UnauthorizedTransfer));
        }
    }
    Ok(Verdict::Holds)
}

/// No locked funds. Broken when the calls leave the target holding tokens while no
/// shares exist, so nobody can ever redeem them. Not broken if it already was so before.
pub fn no_locked_funds(spec: &RuleSpec, ctx: &Context) -> Result<Verdict, String> {
    let orphaned = |side: &Side| -> Result<bool, String> {
        Ok(total_shares(side, &spec.target)? == 0 && vault_assets(side, spec)? > 0)
    };
    Ok(if !orphaned(ctx.before)? && orphaned(ctx.after)? { Verdict::Broken(BrokenReason::FundsLocked) } else { Verdict::Holds })
}

/// The two facts the contract re-checks against the target's live state: what the target
/// holds of the rule token, and its total shares (zero if it has none). Read from the snapshot.
pub fn anchors(spec: &RuleSpec, side: &Side) -> Result<(u128, u128), String> {
    let assets = u128::try_from(vault_assets(side, spec)?.max(0)).map_err(|_| "negative balance")?;
    let shares = u128::try_from(total_shares(side, &spec.target)?.max(0)).map_err(|_| "negative shares")?;
    Ok((assets, shares))
}

/// How much damage a broken rule did, and the measure it is a share of: `(damage, reference)`.
/// The bounty pays by `damage / reference`, so each rule measures what its own break puts at risk.
///
/// | rule | damage | measured against |
/// |---|---|---|
/// | solvency | tokens that left the target | what the target held before |
/// | supply conservation | tokens created or destroyed off the books | the supply before |
/// | fixed admin | everything the new admin now controls | the same (a takeover is total) |
/// | no transfer without auth | tokens lost by holders who did not sign | what those holders held |
/// | no locked funds | tokens left with no one able to claim them | what the target held |
pub fn damage(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    match spec.id {
        RuleId::Solvency => drained(spec, ctx),
        RuleId::SupplyConservation => supply_damage(spec, ctx),
        RuleId::FixedAdmin => admin_takeover_damage(spec, ctx),
        RuleId::NoTransferWithoutAuth => unauthorized_loss(spec, ctx),
        RuleId::NoLockedFunds => locked_damage(spec, ctx),
    }
}

fn unsigned(n: i128) -> Result<u128, String> {
    u128::try_from(n.max(0)).map_err(|_| "negative amount".into())
}

/// Tokens that left the target, against what it held before.
fn drained(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let (before, after) = (vault_assets(ctx.before, spec)?, vault_assets(ctx.after, spec)?);
    Ok((unsigned(before.checked_sub(after).ok_or("overflow")?)?, unsigned(before)?))
}

/// Tokens made or destroyed that the recorded supply does not explain.
fn supply_damage(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let supply = |side: &Side| -> Result<i128, String> {
        Ok(instance_value(side, &spec.target, "TotalSupply")?.as_ref().and_then(as_i128).unwrap_or(0))
    };
    let sum = |side: &Side| balances(side, &spec.target).values().try_fold(0i128, |a, b| a.checked_add(*b)).ok_or("overflow");
    let balance_change = sum(ctx.after)?.checked_sub(sum(ctx.before)?).ok_or("overflow")?;
    let supply_change = supply(ctx.after)?.checked_sub(supply(ctx.before)?).ok_or("overflow")?;
    let off_the_books = balance_change.checked_sub(supply_change).ok_or("overflow")?.unsigned_abs();
    let reference = match unsigned(supply(ctx.before)?)? {
        0 => unsigned(sum(ctx.before)?)?,
        s => s,
    };
    Ok((off_the_books, reference))
}

/// A new admin controls everything the target holds (or, for a token, everything in circulation).
fn admin_takeover_damage(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let held = unsigned(vault_assets(ctx.before, spec)?)?;
    let supply = unsigned(instance_value(ctx.before, &spec.target, "TotalSupply")?.as_ref().and_then(as_i128).unwrap_or(0))?;
    let at_risk = held.max(supply);
    Ok((at_risk, at_risk))
}

/// Tokens lost by holders who did not sign, against what those holders held.
fn unauthorized_loss(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let (before, after) = (balances(ctx.before, &spec.token), balances(ctx.after, &spec.token));
    let target = ScAddress::Contract(ContractId(Hash(spec.target)));
    let (mut lost, mut held) = (0u128, 0u128);
    for (holder, b) in &before {
        if *holder == target || ctx.signers.contains(holder) {
            continue;
        }
        held = held.checked_add(unsigned(*b)?).ok_or("overflow")?;
        let a = after.get(holder).copied().unwrap_or(0);
        lost = lost.checked_add(unsigned(b.checked_sub(a).ok_or("overflow")?)?).ok_or("overflow")?;
    }
    Ok((lost, held))
}

/// Tokens the calls left with no one able to claim them.
fn locked_damage(spec: &RuleSpec, ctx: &Context) -> Result<(u128, u128), String> {
    let (before, after) = (unsigned(vault_assets(ctx.before, spec)?)?, unsigned(vault_assets(ctx.after, spec)?)?);
    Ok((after, before.max(after)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: [u8; 32] = [1; 32];
    const TOKEN: [u8; 32] = [2; 32];

    fn i128v(n: i128) -> ScVal {
        ScVal::I128(Int128Parts { hi: (n >> 64) as i64, lo: n as u64 })
    }
    fn vecv(items: Vec<ScVal>) -> ScVal {
        ScVal::Vec(Some(ScVec(items.try_into().unwrap())))
    }
    fn user(n: u8) -> ScAddress {
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([n; 32]))))
    }
    fn entry(contract: [u8; 32], key: ScVal, val: ScVal) -> LedgerEntryData {
        LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash(contract))),
            key,
            durability: ContractDataDurability::Persistent,
            val,
        })
    }
    fn instance(contract: [u8; 32], fields: Vec<(&str, ScVal)>) -> LedgerEntryData {
        let map: Vec<ScMapEntry> = fields
            .into_iter()
            .map(|(k, v)| ScMapEntry { key: vecv(vec![sym(k)]), val: v })
            .collect();
        entry(
            contract,
            ScVal::LedgerKeyContractInstance,
            ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::Wasm(Hash([9; 32])),
                storage: Some(ScMap(map.try_into().unwrap())),
            }),
        )
    }
    fn balance(token: [u8; 32], holder: ScAddress, n: i128) -> LedgerEntryData {
        entry(token, vecv(vec![sym("Balance"), ScVal::Address(holder)]), i128v(n))
    }
    /// A balance in the stellar asset contract layout, which is what vaults hold.
    fn sac_balance(token: [u8; 32], holder: ScAddress, n: i128) -> LedgerEntryData {
        let m = ScMap(vec![ScMapEntry { key: sym("amount"), val: i128v(n) }].try_into().unwrap());
        entry(token, vecv(vec![sym("Balance"), ScVal::Address(holder)]), ScVal::Map(Some(m)))
    }
    fn side(entries: Vec<LedgerEntryData>) -> Side {
        Side::new(entries.into_iter().enumerate().map(|(i, e)| (vec![i as u8], e)).collect())
    }
    fn spec(id: RuleId) -> RuleSpec {
        RuleSpec { id, target: TARGET, token: TOKEN }
    }
    fn run(id: RuleId, before: Side, after: Side, signers: &[ScAddress]) -> Verdict {
        let signers: BTreeSet<ScAddress> = signers.iter().cloned().collect();
        check(&spec(id), &Context { before: &before, after: &after, signers: &signers }).unwrap()
    }

    #[test]
    fn supply_conservation_breaks_on_unrecorded_mint() {
        let t = |supply, a, b| side(vec![instance(TARGET, vec![("TotalSupply", i128v(supply))]), balance(TARGET, user(1), a), balance(TARGET, user(2), b)]);
        // 500 tokens appear on user 2 while the supply stays 1000.
        let v = run(RuleId::SupplyConservation, t(1000, 600, 400), t(1000, 600, 900), &[]);
        assert_eq!(v, Verdict::Broken(BrokenReason::SupplyMismatch));
    }

    #[test]
    fn supply_conservation_holds_for_a_recorded_mint_and_a_plain_transfer() {
        let t = |supply, a, b| side(vec![instance(TARGET, vec![("TotalSupply", i128v(supply))]), balance(TARGET, user(1), a), balance(TARGET, user(2), b)]);
        assert_eq!(run(RuleId::SupplyConservation, t(1000, 600, 400), t(1500, 600, 900), &[]), Verdict::Holds);
        assert_eq!(run(RuleId::SupplyConservation, t(1000, 600, 400), t(1000, 100, 900), &[]), Verdict::Holds);
    }

    #[test]
    fn fixed_admin_breaks_when_the_admin_changes() {
        let t = |admin: ScAddress| side(vec![instance(TARGET, vec![("Admin", ScVal::Address(admin))])]);
        assert_eq!(run(RuleId::FixedAdmin, t(user(1)), t(user(7)), &[]), Verdict::Broken(BrokenReason::AdminChanged));
    }

    #[test]
    fn fixed_admin_holds_when_it_stays_and_when_other_fields_change() {
        let t = |paused: bool| side(vec![instance(TARGET, vec![("Admin", ScVal::Address(user(1))), ("Paused", ScVal::Bool(paused))])]);
        assert_eq!(run(RuleId::FixedAdmin, t(false), t(true), &[]), Verdict::Holds);
    }

    #[test]
    fn no_transfer_without_auth_breaks_when_an_unsigned_holder_loses_tokens() {
        let t = |a, b| side(vec![balance(TOKEN, user(1), a), balance(TOKEN, user(2), b)]);
        let v = run(RuleId::NoTransferWithoutAuth, t(500, 0), t(0, 500), &[user(2)]);
        assert_eq!(v, Verdict::Broken(BrokenReason::UnauthorizedTransfer));
    }

    #[test]
    fn no_transfer_without_auth_holds_when_the_sender_signed_or_the_target_pays() {
        let t = |a, b| side(vec![balance(TOKEN, user(1), a), balance(TOKEN, user(2), b)]);
        assert_eq!(run(RuleId::NoTransferWithoutAuth, t(500, 0), t(0, 500), &[user(1)]), Verdict::Holds);
        let from_target = |a, b| side(vec![balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), a), balance(TOKEN, user(2), b)]);
        assert_eq!(run(RuleId::NoTransferWithoutAuth, from_target(500, 0), from_target(0, 500), &[]), Verdict::Holds);
    }

    #[test]
    fn no_locked_funds_breaks_when_assets_are_left_with_no_shares() {
        let t = |shares: i128, assets: i128| side(vec![instance(TARGET, vec![("TotalShares", i128v(shares))]), sac_balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), assets)]);
        let v = run(RuleId::NoLockedFunds, t(100, 1000), t(0, 1000), &[]);
        assert_eq!(v, Verdict::Broken(BrokenReason::FundsLocked));
    }

    #[test]
    fn no_locked_funds_holds_for_a_full_exit_and_normal_use() {
        let t = |shares: i128, assets: i128| side(vec![instance(TARGET, vec![("TotalShares", i128v(shares))]), sac_balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), assets)]);
        assert_eq!(run(RuleId::NoLockedFunds, t(100, 1000), t(0, 0), &[]), Verdict::Holds);
        assert_eq!(run(RuleId::NoLockedFunds, t(100, 1000), t(150, 1500), &[]), Verdict::Holds);
    }

    fn dmg(id: RuleId, before: Side, after: Side, signers: &[ScAddress]) -> (u128, u128) {
        let signers: BTreeSet<ScAddress> = signers.iter().cloned().collect();
        damage(&spec(id), &Context { before: &before, after: &after, signers: &signers }).unwrap()
    }

    #[test]
    fn an_unbacked_mint_is_measured_against_the_supply() {
        let t = |supply, a, b| side(vec![instance(TARGET, vec![("TotalSupply", i128v(supply))]), balance(TARGET, user(1), a), balance(TARGET, user(2), b)]);
        // 500 tokens appear while the supply stays at 1,000: half the supply.
        assert_eq!(dmg(RuleId::SupplyConservation, t(1000, 600, 400), t(1000, 600, 900), &[]), (500, 1000));
        // Supply grew by 100 but balances grew by 600: 500 are off the books.
        assert_eq!(dmg(RuleId::SupplyConservation, t(1000, 600, 400), t(1100, 600, 1000), &[]), (500, 1000));
    }

    #[test]
    fn an_admin_takeover_puts_everything_at_risk() {
        let t = |admin: ScAddress| side(vec![instance(TARGET, vec![("Admin", ScVal::Address(admin)), ("TotalSupply", i128v(4_000))])]);
        assert_eq!(dmg(RuleId::FixedAdmin, t(user(1)), t(user(7)), &[]), (4_000, 4_000));
        // A target that holds tokens: those are what the new admin controls.
        let held = |admin: ScAddress| side(vec![instance(TARGET, vec![("Admin", ScVal::Address(admin))]), sac_balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), 900)]);
        assert_eq!(dmg(RuleId::FixedAdmin, held(user(1)), held(user(7)), &[]), (900, 900));
    }

    #[test]
    fn an_unauthorized_transfer_is_the_share_of_unsigned_holdings_taken() {
        let t = |a, b, c| side(vec![balance(TOKEN, user(1), a), balance(TOKEN, user(2), b), balance(TOKEN, user(3), c)]);
        // user 1 and 3 did not sign; user 1 lost 300 of the 1,000 the two unsigned holders had.
        assert_eq!(dmg(RuleId::NoTransferWithoutAuth, t(500, 0, 500), t(200, 300, 500), &[user(2)]), (300, 1000));
        // The signer's own spending is not damage.
        assert_eq!(dmg(RuleId::NoTransferWithoutAuth, t(500, 0, 500), t(0, 500, 500), &[user(1)]), (0, 500));
    }

    #[test]
    fn locked_funds_are_the_tokens_nobody_can_claim() {
        let t = |shares: i128, assets: i128| side(vec![instance(TARGET, vec![("TotalShares", i128v(shares))]), sac_balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), assets)]);
        assert_eq!(dmg(RuleId::NoLockedFunds, t(100, 1000), t(0, 1000), &[]), (1000, 1000));
    }

    #[test]
    fn plain_number_balances_count_as_the_vaults_holdings_too() {
        let s = side(vec![instance(TARGET, vec![("TotalShares", i128v(10))]), balance(TOKEN, ScAddress::Contract(ContractId(Hash(TARGET))), 777)]);
        assert_eq!(anchors(&spec(RuleId::Solvency), &s).unwrap(), (777, 10));
    }
}
