//! Replays a hunter's call sequence against a snapshot with the real
//! soroban-env-host. Shared by the zkVM guest and the native cross-check.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snapshot::{Entry, Snapshot};
use soroban_env_host::budget::Budget;
use soroban_env_host::e2e_invoke::{invoke_host_function_in_recording_mode, RecordingInvocationAuthMode, RecordingInvocationAuthParams};
use soroban_env_host::storage::{EntryWithLiveUntil, SnapshotSource};
use soroban_env_host::xdr::{
    AccountId, HostFunction, LedgerEntry, LedgerEntryData, LedgerEntryExt, LedgerKey, LedgerKeyContractCode,
    Limits, ReadXdr, SorobanCredentials, WriteXdr,
};
use soroban_env_host::{HostError, LedgerInfo};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

#[cfg(feature = "callfile")]
pub mod callfile;
pub mod rules;

pub use rules::{BrokenReason, RuleId, RuleSpec, Verdict};

pub const CALLS_DOMAIN: &[u8] = b"breachproof.calls.v2";

// Network settings that only affect TTL/rent bookkeeping, not execution results.
const BASE_RESERVE: u32 = 5_000_000;
const MIN_TEMP_ENTRY_TTL: u32 = 16;
const MIN_PERSISTENT_ENTRY_TTL: u32 = 2_073_600;
const MAX_ENTRY_TTL: u32 = 6_312_000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// XDR of the `HostFunction` (an `InvokeContract`).
    #[serde(with = "hex::serde")]
    pub host_fn: Vec<u8>,
    /// XDR of the `AccountId` that signs the transaction.
    #[serde(with = "hex::serde")]
    pub source_account: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReplayInput {
    pub snapshot: Snapshot,
    /// Hash the claim was built against; the replay refuses a different snapshot.
    pub expected_snapshot_hash: [u8; 32],
    pub calls: Vec<Call>,
    pub rule: RuleSpec,
    /// sha256 of the encrypted report; committed so payment guarantees delivery.
    pub report_hash: [u8; 32],
    /// The hunter's secret salt. It is mixed into the committed call hash so nobody can
    /// guess an exploit and check the guess against the public hash. The fix proof must
    /// use the same salt, which is why it belongs in the report.
    pub salt: [u8; 32],
}

/// One ledger entry whose value differs after the replay.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: Vec<u8>,
    /// `LedgerEntryData` XDR before, `None` if the entry did not exist.
    pub before: Option<Vec<u8>>,
    /// `LedgerEntryData` XDR after, `None` if it was removed.
    pub after: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReplayOutput {
    pub snapshot_hash: [u8; 32],
    pub calls_hash: [u8; 32],
    pub ledger_seq: u32,
    pub network_id: [u8; 32],
    pub rule: RuleSpec,
    pub verdict: Verdict,
    /// Tokens the calls drained from the target; zero unless the rule broke.
    pub damage: u128,
    /// The target's holdings before the calls, which `damage` is measured against.
    pub damage_reference: u128,
    /// What the snapshot says the target holds and how many shares it has: facts the
    /// contract checks against the live target.
    pub anchor_assets: u128,
    pub anchor_shares: u128,
    pub target_wasm_hash: [u8; 32],
    /// Ed25519 key of the account that signed every call.
    pub hunter: [u8; 32],
    pub report_hash: [u8; 32],
    /// `ScVal` XDR returned by each call.
    pub results: Vec<Vec<u8>>,
    /// Calls the target refused (failed, or needed another address's signature). They changed nothing.
    pub reverted: u32,
    /// Entries whose data changed, sorted by key.
    pub changes: Vec<Change>,
}

/// Commitment to the call sequence: sha256 over the domain, the secret salt and every call.
pub fn calls_hash(salt: &[u8; 32], calls: &[Call]) -> [u8; 32] {
    let mut h = Sha256::new();
    let put = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    };
    put(&mut h, CALLS_DOMAIN);
    h.update(salt);
    h.update((calls.len() as u32).to_be_bytes());
    for c in calls {
        put(&mut h, &c.host_fn);
        put(&mut h, &c.source_account);
    }
    h.finalize().into()
}

/// Mutable ledger state the host reads through.
#[derive(Default)]
struct State {
    entries: RefCell<BTreeMap<Vec<u8>, (Rc<LedgerEntry>, Option<u32>)>>,
}

impl SnapshotSource for State {
    fn get(&self, key: &Rc<LedgerKey>) -> Result<Option<EntryWithLiveUntil>, HostError> {
        let k = key.to_xdr(Limits::none()).map_err(|_| HostError::from(soroban_env_host::Error::from_type_and_code(
            soroban_env_host::xdr::ScErrorType::Context,
            soroban_env_host::xdr::ScErrorCode::InternalError,
        )))?;
        Ok(self.entries.borrow().get(&k).cloned())
    }
}

fn entry_of(e: &Entry) -> Result<LedgerEntry, String> {
    Ok(LedgerEntry {
        last_modified_ledger_seq: e.last_modified,
        data: LedgerEntryData::from_xdr(&e.data, Limits::none()).map_err(|e| format!("bad entry data: {e}"))?,
        ext: LedgerEntryExt::V0,
    })
}

/// The one account that signs every call (the payout address).
fn single_source(calls: &[Call]) -> Result<[u8; 32], String> {
    let first = calls.first().ok_or("no calls")?;
    if calls.iter().any(|c| c.source_account != first.source_account) {
        return Err("all calls must share one source account".into());
    }
    match AccountId::from_xdr(&first.source_account, Limits::none()).map_err(|e| e.to_string())? {
        AccountId(soroban_env_host::xdr::PublicKey::PublicKeyTypeEd25519(k)) => Ok(k.0),
    }
}

/// Wasm hash of the target contract's code in the snapshot.
fn target_wasm_hash(snap: &Snapshot, target: &[u8; 32]) -> Result<[u8; 32], String> {
    for e in &snap.entries {
        if let LedgerEntryData::ContractData(cd) = LedgerEntryData::from_xdr(&e.data, Limits::none()).map_err(|e| e.to_string())? {
            let is_target = cd.contract == soroban_env_host::xdr::ScAddress::Contract(soroban_env_host::xdr::ContractId(soroban_env_host::xdr::Hash(*target)));
            if let (true, soroban_env_host::xdr::ScVal::ContractInstance(i)) = (is_target, &cd.val) {
                if let soroban_env_host::xdr::ContractExecutable::Wasm(h) = &i.executable {
                    return Ok(h.0);
                }
                return Err("target is not a wasm contract".into());
            }
        }
    }
    Err("target contract instance not in snapshot".into())
}

/// Every contract-code entry must hold the bytes its hash names, filed under its own key,
/// and the target's code must be in the snapshot. The journal commits the target's code hash,
/// so without this a forged snapshot could run different code under the real hash.
fn check_code(snap: &Snapshot, target_wasm_hash: &[u8; 32]) -> Result<(), String> {
    let mut target_code_present = false;
    for e in &snap.entries {
        let LedgerEntryData::ContractCode(cc) = LedgerEntryData::from_xdr(&e.data, Limits::none()).map_err(|e| format!("bad entry data: {e}"))? else {
            continue;
        };
        let digest: [u8; 32] = Sha256::digest(cc.code.as_slice()).into();
        if digest != cc.hash.0 {
            return Err("contract code does not match its hash".into());
        }
        let key = LedgerKey::ContractCode(LedgerKeyContractCode { hash: cc.hash.clone() })
            .to_xdr(Limits::none())
            .map_err(|e| e.to_string())?;
        if key != e.key {
            return Err("contract code is filed under a different key than its hash".into());
        }
        target_code_present |= cc.hash.0 == *target_wasm_hash;
    }
    if !target_code_present {
        return Err("target code is not in the snapshot".into());
    }
    Ok(())
}

impl ReplayOutput {
    /// The journal the guest commits.
    pub fn public(&self) -> public_result::PublicResult {
        use public_result::*;
        let (broken, reason) = match self.verdict {
            Verdict::Holds => (false, REASON_NONE),
            Verdict::Broken(BrokenReason::PriceFell) => (true, REASON_PRICE_FELL),
            Verdict::Broken(BrokenReason::ForeignShares) => (true, REASON_FOREIGN_SHARES),
            Verdict::Broken(BrokenReason::SupplyMismatch) => (true, REASON_SUPPLY_MISMATCH),
            Verdict::Broken(BrokenReason::AdminChanged) => (true, REASON_ADMIN_CHANGED),
            Verdict::Broken(BrokenReason::UnauthorizedTransfer) => (true, REASON_UNAUTHORIZED_TRANSFER),
            Verdict::Broken(BrokenReason::FundsLocked) => (true, REASON_FUNDS_LOCKED),
        };
        PublicResult {
            network_id: self.network_id,
            ledger_seq: self.ledger_seq,
            snapshot_hash: self.snapshot_hash,
            target_contract: self.rule.target,
            target_wasm_hash: self.target_wasm_hash,
            token_contract: self.rule.token,
            rule_id: self.rule.id as u32,
            broken,
            reason,
            hunter: self.hunter,
            calls_hash: self.calls_hash,
            report_hash: self.report_hash,
            damage: self.damage,
            damage_reference: self.damage_reference,
            anchor_assets: self.anchor_assets,
            anchor_shares: self.anchor_shares,
        }
    }
}

pub fn replay(input: &ReplayInput) -> Result<ReplayOutput, String> {
    let snap = &input.snapshot;
    if snap.hash() != input.expected_snapshot_hash {
        return Err("snapshot does not match the expected hash".into());
    }
    let hunter = single_source(&input.calls)?;
    let target_wasm_hash = target_wasm_hash(snap, &input.rule.target)?;
    check_code(snap, &target_wasm_hash)?;
    let state = Rc::new(State::default());
    let mut before: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for e in &snap.entries {
        let le = entry_of(e)?;
        before.insert(e.key.clone(), e.data.clone());
        state.entries.borrow_mut().insert(e.key.clone(), (Rc::new(le), e.live_until));
    }

    let ledger_info = LedgerInfo {
        protocol_version: snap.protocol_version,
        sequence_number: snap.ledger_seq,
        timestamp: snap.close_time,
        network_id: snap.network_id,
        base_reserve: BASE_RESERVE,
        min_temp_entry_ttl: MIN_TEMP_ENTRY_TTL,
        min_persistent_entry_ttl: MIN_PERSISTENT_ENTRY_TTL,
        max_entry_ttl: MAX_ENTRY_TTL,
    };

    let mut results = Vec::new();
    let mut reverted = 0u32;
    let mut signers = std::collections::BTreeSet::new();
    for (i, call) in input.calls.iter().enumerate() {
        let host_fn = HostFunction::from_xdr(&call.host_fn, Limits::none()).map_err(|e| format!("call {i}: {e}"))?;
        let source = AccountId::from_xdr(&call.source_account, Limits::none()).map_err(|e| format!("call {i}: {e}"))?;
        signers.insert(soroban_env_host::xdr::ScAddress::Account(source.clone()));
        let mut diag = Vec::new();
        let res = invoke_host_function_in_recording_mode(
            &Budget::default(),
            false,
            &host_fn,
            &source,
            RecordingInvocationAuthMode::Recording(RecordingInvocationAuthParams::new(false, false)),
            ledger_info.clone(),
            state.clone(),
            [0u8; 32],
            &mut diag,
        )
        .map_err(|e| format!("call {i}: host error: {e:?}"))?;

        // The hunter can only sign as the transaction source. A call that needs a
        // signature from any other address, or that fails, has no effect: the target
        // refused it. That is what a fixed contract does to an old exploit.
        let needs_other_signature = res.auth.iter().any(|a| !matches!(a.credentials, SorobanCredentials::SourceAccount));
        let value = match res.invoke_result {
            Ok(v) if !needs_other_signature => v,
            _ => {
                reverted += 1;
                results.push(Vec::new());
                continue;
            }
        };
        results.push(value.to_xdr(Limits::none()).map_err(|e| e.to_string())?);

        for ch in res.ledger_changes {
            if ch.read_only {
                continue;
            }
            let live_until_old = state.entries.borrow().get(&ch.encoded_key).and_then(|(_, l)| *l);
            match ch.encoded_new_value {
                Some(bytes) => {
                    let le = LedgerEntry::from_xdr(&bytes, Limits::none()).map_err(|e| e.to_string())?;
                    let live = ch.ttl_change.map(|t| t.new_live_until_ledger).or(live_until_old);
                    state.entries.borrow_mut().insert(ch.encoded_key, (Rc::new(le), live));
                }
                None => {
                    state.entries.borrow_mut().remove(&ch.encoded_key);
                }
            }
        }
    }

    let mut changes = Vec::new();
    let after = state.entries.borrow();
    let after_data = |le: &LedgerEntry| le.data.to_xdr(Limits::none()).unwrap_or_default();
    for (k, (le, _)) in after.iter() {
        let new = after_data(le);
        match before.get(k) {
            Some(old) if *old == new => {}
            old => changes.push(Change { key: k.clone(), before: old.cloned(), after: Some(new) }),
        }
    }
    for (k, old) in &before {
        if !after.contains_key(k) {
            changes.push(Change { key: k.clone(), before: Some(old.clone()), after: None });
        }
    }
    changes.sort_by(|a, b| a.key.cmp(&b.key));

    let side = |f: &mut dyn Iterator<Item = (Vec<u8>, LedgerEntryData)>| rules::Side::new(f.collect());
    let before_side = side(&mut snap.entries.iter().map(|e| {
        (e.key.clone(), LedgerEntryData::from_xdr(&e.data, Limits::none()).expect("validated above"))
    }));
    let after_side = side(&mut after.iter().map(|(k, (le, _))| (k.clone(), le.data.clone())));
    let ctx = rules::Context { before: &before_side, after: &after_side, signers: &signers };
    let verdict = rules::check(&input.rule, &ctx)?;
    let (damage, damage_reference) = match verdict {
        Verdict::Holds => (0, 0),
        Verdict::Broken(_) => rules::damage(&input.rule, &ctx)?,
    };

    let (anchor_assets, anchor_shares) = rules::anchors(&input.rule, &before_side)?;

    Ok(ReplayOutput {
        snapshot_hash: snap.hash(),
        calls_hash: calls_hash(&input.salt, &input.calls),
        ledger_seq: snap.ledger_seq,
        network_id: snap.network_id,
        rule: input.rule.clone(),
        verdict,
        damage,
        damage_reference,
        anchor_assets,
        anchor_shares,
        target_wasm_hash,
        hunter,
        report_hash: input.report_hash,
        results,
        reverted,
        changes,
    })
}

