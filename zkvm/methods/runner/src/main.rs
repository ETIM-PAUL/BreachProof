use risc0_zkvm::guest::env;
use shared::{InvokeInput, InvokeOutput};
use soroban_env_host::budget::Budget;
use soroban_env_host::e2e_invoke::invoke_host_function;
use soroban_env_host::LedgerInfo;

fn main() {
    let i: InvokeInput = env::read();
    let budget = Budget::default();
    let ledger_info = LedgerInfo {
        protocol_version: i.protocol_version,
        sequence_number: i.sequence_number,
        timestamp: i.timestamp,
        network_id: i.network_id,
        base_reserve: i.base_reserve,
        min_temp_entry_ttl: i.min_temp_entry_ttl,
        min_persistent_entry_ttl: i.min_persistent_entry_ttl,
        max_entry_ttl: i.max_entry_ttl,
    };
    let mut diag = Vec::new();
    let res = invoke_host_function(
        &budget,
        false,
        &i.host_fn,
        &i.resources,
        &[],
        &i.source_account,
        i.auth_entries.iter(),
        ledger_info,
        i.ledger_entries.iter(),
        i.ttl_entries.iter(),
        &i.prng_seed.to_vec(),
        &mut diag,
        None,
        None,
    )
    .expect("host error");
    env::commit(&InvokeOutput { result: res.encoded_invoke_result.ok() });
}
