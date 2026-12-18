//! Types shared by the host and the zkVM guest.
extern crate alloc;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Everything `invoke_host_function` needs, as raw XDR bytes.
#[derive(Serialize, Deserialize)]
pub struct InvokeInput {
    pub host_fn: Vec<u8>,
    pub resources: Vec<u8>,
    pub source_account: Vec<u8>,
    pub auth_entries: Vec<Vec<u8>>,
    pub ledger_entries: Vec<Vec<u8>>,
    pub ttl_entries: Vec<Vec<u8>>,
    pub protocol_version: u32,
    pub sequence_number: u32,
    pub timestamp: u64,
    pub network_id: [u8; 32],
    pub base_reserve: u32,
    pub min_temp_entry_ttl: u32,
    pub min_persistent_entry_ttl: u32,
    pub max_entry_ttl: u32,
    pub prng_seed: [u8; 32],
}

/// Result of the invocation: encoded `ScVal` on success.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct InvokeOutput {
    pub result: Option<Vec<u8>>,
}
