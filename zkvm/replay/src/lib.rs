//! Replays a hunter's call sequence against a snapshot with the real
//! soroban-env-host. Shared by the zkVM guest and the native cross-check.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snapshot::{Entry, Snapshot};
use soroban_env_host::budget::Budget;
use soroban_env_host::e2e_invoke::{invoke_host_function_in_recording_mode, RecordingInvocationAuthMode, RecordingInvocationAuthParams};
use soroban_env_host::storage::{EntryWithLiveUntil, SnapshotSource};
use soroban_env_host::xdr::{
    AccountId, HostFunction, LedgerEntry, LedgerEntryData, LedgerEntryExt, LedgerKey,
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

pub const CALLS_DOMAIN: &[u8] = b"breachproof.calls.v1";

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
    /// `ScVal` XDR returned by each call.
    pub results: Vec<Vec<u8>>,
    /// Entries whose data changed, sorted by key.
    pub changes: Vec<Change>,
}

pub fn calls_hash(calls: &[Call]) -> [u8; 32] {
    let mut h = Sha256::new();
    let put = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u32).to_be_bytes());
        h.update(b);
    };
    put(&mut h, CALLS_DOMAIN);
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

pub fn replay(input: &ReplayInput) -> Result<ReplayOutput, String> {
    let snap = &input.snapshot;
    if snap.hash() != input.expected_snapshot_hash {
        return Err("snapshot does not match the expected hash".into());
    }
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

        // The hunter can only sign as the transaction source. Any other address
        // that had to authorize is a signature the exploit does not have.
        for a in &res.auth {
            if !matches!(a.credentials, SorobanCredentials::SourceAccount) {
                return Err(format!("call {i} needs a signature from another address"));
            }
        }
        let value = res.invoke_result.map_err(|e| format!("call {i} failed: {e:?}"))?;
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
    let verdict = rules::check(
        &input.rule,
        &rules::Context { before: &before_side, after: &after_side, signers: &signers },
    )?;

    Ok(ReplayOutput {
        snapshot_hash: snap.hash(),
        calls_hash: calls_hash(&input.calls),
        ledger_seq: snap.ledger_seq,
        network_id: snap.network_id,
        rule: input.rule.clone(),
        verdict,
        results,
        changes,
    })
}

