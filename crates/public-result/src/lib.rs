//! The public result of an exploit proof: the zkVM guest's journal.
//!
//! Fixed-size, big-endian, no padding, so a Soroban contract can check fields
//! at known offsets after hashing the journal for the verifier. FROZEN: any
//! change bumps the magic (`BPR2` -> `BPR3`) and the guest's image ID.
//!
//! | offset | size | field |
//! |-------:|-----:|-------|
//! |      0 |    4 | magic `BPR2` |
//! |      4 |   32 | network id (sha256 of the network passphrase) |
//! |     36 |    4 | snapshot ledger number |
//! |     40 |   32 | snapshot hash (state the exploit ran against) |
//! |     72 |   32 | target contract id |
//! |    104 |   32 | target wasm hash (code the exploit ran against) |
//! |    136 |   32 | token contract id the rule reads |
//! |    168 |    4 | rule id |
//! |    172 |    1 | verdict: 0 rule holds, 1 rule broken |
//! |    173 |    1 | reason: 0 none, 1 price fell, 2 foreign shares |
//! |    174 |   32 | hunter: ed25519 key of the account that signed the calls |
//! |    206 |   32 | calls hash (identifies the exploit, blocks duplicate claims) |
//! |    238 |   32 | report hash (sha256 of the encrypted report) |
//! |    270 |   16 | damage: tokens the hunter extracted (u128) |
//! |    286 |   16 | damage reference: the measure the damage is a share of (u128) |
//! |    302 |   16 | anchor: the target's holdings of the rule token in the snapshot (u128) |
//! |    318 |   16 | anchor: the target's total shares in the snapshot (u128) |
#![no_std]

pub const MAGIC: [u8; 4] = *b"BPR2";
pub const LEN: usize = 334;

pub const VERDICT_HOLDS: u8 = 0;
pub const VERDICT_BROKEN: u8 = 1;

pub const REASON_NONE: u8 = 0;
pub const REASON_PRICE_FELL: u8 = 1;
pub const REASON_FOREIGN_SHARES: u8 = 2;
pub const REASON_SUPPLY_MISMATCH: u8 = 3;
pub const REASON_ADMIN_CHANGED: u8 = 4;
pub const REASON_UNAUTHORIZED_TRANSFER: u8 = 5;
pub const REASON_FUNDS_LOCKED: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicResult {
    pub network_id: [u8; 32],
    pub ledger_seq: u32,
    pub snapshot_hash: [u8; 32],
    pub target_contract: [u8; 32],
    pub target_wasm_hash: [u8; 32],
    pub token_contract: [u8; 32],
    pub rule_id: u32,
    pub broken: bool,
    pub reason: u8,
    pub hunter: [u8; 32],
    pub calls_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub damage: u128,
    pub damage_reference: u128,
    /// Facts about the snapshot the contract checks against the target's live state, so
    /// a fabricated snapshot has to match the real chain on these.
    pub anchor_assets: u128,
    pub anchor_shares: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    BadLength,
    BadMagic,
    BadVerdict,
    BadReason,
}

struct W<'a>(&'a mut [u8; LEN], usize);

impl W<'_> {
    fn put(&mut self, b: &[u8]) {
        self.0[self.1..self.1 + b.len()].copy_from_slice(b);
        self.1 += b.len();
    }
}

struct R<'a>(&'a [u8], usize);

impl R<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&self.0[self.1..self.1 + N]);
        self.1 += N;
        out
    }
}

impl PublicResult {
    pub fn encode(&self) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        let mut w = W(&mut out, 0);
        w.put(&MAGIC);
        w.put(&self.network_id);
        w.put(&self.ledger_seq.to_be_bytes());
        w.put(&self.snapshot_hash);
        w.put(&self.target_contract);
        w.put(&self.target_wasm_hash);
        w.put(&self.token_contract);
        w.put(&self.rule_id.to_be_bytes());
        w.put(&[if self.broken { VERDICT_BROKEN } else { VERDICT_HOLDS }]);
        w.put(&[self.reason]);
        w.put(&self.hunter);
        w.put(&self.calls_hash);
        w.put(&self.report_hash);
        w.put(&self.damage.to_be_bytes());
        w.put(&self.damage_reference.to_be_bytes());
        w.put(&self.anchor_assets.to_be_bytes());
        w.put(&self.anchor_shares.to_be_bytes());
        debug_assert_eq!(w.1, LEN);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != LEN {
            return Err(DecodeError::BadLength);
        }
        let mut r = R(bytes, 0);
        if r.take::<4>() != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        let network_id = r.take();
        let ledger_seq = u32::from_be_bytes(r.take());
        let snapshot_hash = r.take();
        let target_contract = r.take();
        let target_wasm_hash = r.take();
        let token_contract = r.take();
        let rule_id = u32::from_be_bytes(r.take());
        let broken = match r.take::<1>()[0] {
            VERDICT_HOLDS => false,
            VERDICT_BROKEN => true,
            _ => return Err(DecodeError::BadVerdict),
        };
        let reason = r.take::<1>()[0];
        if reason > REASON_FUNDS_LOCKED || (!broken && reason != REASON_NONE) || (broken && reason == REASON_NONE) {
            return Err(DecodeError::BadReason);
        }
        Ok(Self {
            network_id,
            ledger_seq,
            snapshot_hash,
            target_contract,
            target_wasm_hash,
            token_contract,
            rule_id,
            broken,
            reason,
            hunter: r.take(),
            calls_hash: r.take(),
            report_hash: r.take(),
            damage: u128::from_be_bytes(r.take()),
            damage_reference: u128::from_be_bytes(r.take()),
            anchor_assets: u128::from_be_bytes(r.take()),
            anchor_shares: u128::from_be_bytes(r.take()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PublicResult {
        PublicResult {
            network_id: [1; 32],
            ledger_seq: 0x0102_0304,
            snapshot_hash: [2; 32],
            target_contract: [3; 32],
            target_wasm_hash: [4; 32],
            token_contract: [5; 32],
            rule_id: 1,
            broken: true,
            reason: REASON_FOREIGN_SHARES,
            hunter: [6; 32],
            calls_hash: [7; 32],
            report_hash: [8; 32],
            damage: 800_000,
            damage_reference: 1_300_000,
            anchor_assets: 1_300_000,
            anchor_shares: 130_000,
        }
    }

    #[test]
    fn layout_matches_the_table() {
        let b = sample().encode();
        assert_eq!(b.len(), 334);
        assert_eq!(&b[0..4], b"BPR2");
        assert_eq!(&b[36..40], &[1, 2, 3, 4]);
        assert_eq!(b[172], 1);
        assert_eq!(b[173], 2);
        assert_eq!(&b[174..206], &[6; 32]);
        assert_eq!(&b[270..286], &800_000u128.to_be_bytes());
        assert_eq!(&b[286..302], &1_300_000u128.to_be_bytes());
        assert_eq!(&b[302..318], &1_300_000u128.to_be_bytes());
        assert_eq!(&b[318..334], &130_000u128.to_be_bytes());
    }

    #[test]
    fn roundtrip() {
        assert_eq!(PublicResult::decode(&sample().encode()), Ok(sample()));
    }

    #[test]
    fn rejects_malformed_input() {
        let good = sample().encode();
        assert_eq!(PublicResult::decode(&good[..333]), Err(DecodeError::BadLength));
        let mut b = good;
        b[0] = b'X';
        assert_eq!(PublicResult::decode(&b), Err(DecodeError::BadMagic));
        let mut b = good;
        b[172] = 2;
        assert_eq!(PublicResult::decode(&b), Err(DecodeError::BadVerdict));
        let mut b = good;
        b[173] = 9;
        assert_eq!(PublicResult::decode(&b), Err(DecodeError::BadReason));
        let mut b = good;
        b[172] = 0; // "holds" with a reason
        assert_eq!(PublicResult::decode(&b), Err(DecodeError::BadReason));
    }

    #[test]
    fn decodes_the_golden_sample_the_contract_also_decodes() {
        extern crate std;
        let expected: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/public-result-sample.json")).unwrap();
        let bytes = hex::decode(include_str!("../../../fixtures/public-result-sample.hex").trim()).unwrap();
        let r = PublicResult::decode(&bytes).unwrap();
        let h = |b: &[u8; 32]| hex::encode(b);
        assert_eq!(h(&r.network_id), expected["network_id"]);
        assert_eq!(r.ledger_seq as u64, expected["ledger_seq"].as_u64().unwrap());
        assert_eq!(h(&r.snapshot_hash), expected["snapshot_hash"]);
        assert_eq!(h(&r.target_contract), expected["target_contract"]);
        assert_eq!(h(&r.target_wasm_hash), expected["target_wasm_hash"]);
        assert_eq!(h(&r.token_contract), expected["token_contract"]);
        assert_eq!(r.rule_id as u64, expected["rule_id"].as_u64().unwrap());
        assert_eq!(r.broken, expected["broken"].as_bool().unwrap());
        assert_eq!(r.reason as u64, expected["reason"].as_u64().unwrap());
        assert_eq!(h(&r.calls_hash), expected["calls_hash"]);
        assert_eq!(h(&r.report_hash), expected["report_hash"]);
        assert_eq!(std::format!("{}", r.damage), expected["damage"].as_str().unwrap());
        assert_eq!(std::format!("{}", r.anchor_assets), expected["anchor_assets"].as_str().unwrap());
        assert_eq!(std::format!("{}", r.anchor_shares), expected["anchor_shares"].as_str().unwrap());
        assert_eq!(&r.encode()[..], &bytes[..], "re-encoding must reproduce the guest journal");
    }
}
