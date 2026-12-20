//! Deterministic snapshots of Soroban ledger state.
//!
//! A snapshot is the set of ledger entries a call sequence can touch, pinned
//! to a ledger number. Its hash is what the zkVM guest checks and commits.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(feature = "fetch")]
pub mod fetch;

pub const HASH_DOMAIN: &[u8] = b"breachproof.snapshot.v1";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// XDR of the `LedgerKey`.
    #[serde(with = "hex::serde")]
    pub key: Vec<u8>,
    /// XDR of the `LedgerEntryData`.
    #[serde(with = "hex::serde")]
    pub data: Vec<u8>,
    pub last_modified: u32,
    /// Absent for entries without a TTL (accounts, trustlines).
    pub live_until: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    #[serde(with = "hex::serde")]
    pub network_id: [u8; 32],
    pub ledger_seq: u32,
    /// Network protocol version at `ledger_seq`; the host must run the same one.
    pub protocol_version: u32,
    /// Ledger close time (unix seconds).
    pub close_time: u64,
    pub entries: Vec<Entry>,
}

fn put(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

impl Snapshot {
    /// Hash that does not depend on entry order, machine or encoding library:
    /// entries are sorted by key bytes and every field is length-prefixed.
    pub fn hash(&self) -> [u8; 32] {
        let mut entries: Vec<&Entry> = self.entries.iter().collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        let mut h = Sha256::new();
        put(&mut h, HASH_DOMAIN);
        h.update(self.network_id);
        h.update(self.ledger_seq.to_be_bytes());
        h.update(self.protocol_version.to_be_bytes());
        h.update(self.close_time.to_be_bytes());
        h.update((entries.len() as u32).to_be_bytes());
        for e in entries {
            put(&mut h, &e.key);
            put(&mut h, &e.data);
            h.update(e.last_modified.to_be_bytes());
            match e.live_until {
                Some(l) => {
                    h.update([1]);
                    h.update(l.to_be_bytes());
                }
                None => h.update([0]),
            }
        }
        h.finalize().into()
    }

    /// Entries only (ledger number ignored): true when the same state is
    /// still on chain, used to detect a stale snapshot.
    pub fn same_state(&self, other: &Snapshot) -> bool {
        let sorted = |s: &Snapshot| {
            let mut v = s.entries.clone();
            v.sort_by(|a, b| a.key.cmp(&b.key));
            v
        };
        self.network_id == other.network_id && sorted(self) == sorted(other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(k: u8, d: u8) -> Entry {
        Entry { key: vec![k], data: vec![d], last_modified: 7, live_until: Some(100) }
    }

    fn snap(entries: Vec<Entry>) -> Snapshot {
        Snapshot { network_id: [1; 32], ledger_seq: 50, protocol_version: 30, close_time: 1000, entries }
    }

    #[test]
    fn order_does_not_matter() {
        assert_eq!(snap(vec![entry(1, 1), entry(2, 2)]).hash(), snap(vec![entry(2, 2), entry(1, 1)]).hash());
    }

    #[test]
    fn every_field_matters() {
        let base = snap(vec![entry(1, 1), entry(2, 2)]);
        let h = base.hash();
        let mut s = base.clone();
        s.entries[0].data = vec![9];
        assert_ne!(s.hash(), h);
        let mut s = base.clone();
        s.entries[0].live_until = None;
        assert_ne!(s.hash(), h);
        let mut s = base.clone();
        s.entries[0].last_modified += 1;
        assert_ne!(s.hash(), h);
        let mut s = base.clone();
        s.ledger_seq += 1;
        assert_ne!(s.hash(), h);
        let mut s = base.clone();
        s.network_id = [2; 32];
        assert_ne!(s.hash(), h);
        let mut s = base.clone();
        s.entries.pop();
        assert_ne!(s.hash(), h);
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        // key|data split differently must not collide
        let a = snap(vec![Entry { key: vec![1, 2], data: vec![3], last_modified: 0, live_until: None }]);
        let b = snap(vec![Entry { key: vec![1], data: vec![2, 3], last_modified: 0, live_until: None }]);
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn json_roundtrip_keeps_hash() {
        let s = snap(vec![entry(1, 1), entry(2, 2)]);
        let back: Snapshot = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.hash(), s.hash());
    }
}
