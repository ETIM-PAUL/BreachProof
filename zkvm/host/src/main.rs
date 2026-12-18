use methods::{HELLO_GUEST_ELF, RUNNER_GUEST_ELF};
use risc0_zkvm::{default_executor, ExecutorEnv};
use shared::{InvokeInput, InvokeOutput};
use soroban_env_host::e2e_invoke::invoke_host_function;
use sha2::{Digest, Sha256};
use soroban_env_host::e2e_testutils::{default_ledger_info, CreateContractData};
use soroban_env_host::budget::Budget;
use soroban_env_host::xdr::{
    Hash, HostFunction, InvokeContractArgs, LedgerFootprint, LedgerKey,
    Limits, ScString, ScSymbol, ScVal, SorobanResources, TtlEntry, WriteXdr,
    AccountId, PublicKey, Uint256,
};

const HELLO_WASM: &[u8] =
    include_bytes!("../../../target/wasm32v1-none/release/hello.wasm");

fn xdr<T: WriteXdr>(v: &T) -> Vec<u8> {
    v.to_xdr(Limits::none()).unwrap()
}

fn build_input() -> InvokeInput {
    let c = CreateContractData::new([1; 32], HELLO_WASM);
    let host_fn = HostFunction::InvokeContract(InvokeContractArgs {
        contract_address: c.contract_address.clone(),
        function_name: ScSymbol("hello".try_into().unwrap()),
        args: vec![ScVal::String(ScString("Dev".try_into().unwrap()))].try_into().unwrap(),
    });
    let resources = SorobanResources {
        footprint: LedgerFootprint {
            read_only: vec![c.wasm_key.clone(), c.contract_key.clone()].try_into().unwrap(),
            read_write: Default::default(),
        },
        instructions: 100_000_000,
        disk_read_bytes: 100_000,
        write_bytes: 0,
    };
    let li = default_ledger_info();
    let live_until = li.sequence_number + 1000;
    let ttl = |k: &LedgerKey| {
        let digest: [u8; 32] = Sha256::digest(xdr(k)).into();
        TtlEntry { key_hash: Hash(digest), live_until_ledger_seq: live_until }
    };
    let source = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([123; 32])));
    InvokeInput {
        host_fn: xdr(&host_fn),
        resources: xdr(&resources),
        source_account: xdr(&source),
        auth_entries: vec![],
        ledger_entries: vec![xdr(&c.wasm_entry), xdr(&c.contract_entry)],
        ttl_entries: vec![xdr(&ttl(&c.wasm_key)), xdr(&ttl(&c.contract_key))],
        protocol_version: li.protocol_version,
        sequence_number: li.sequence_number,
        timestamp: li.timestamp,
        network_id: li.network_id,
        base_reserve: li.base_reserve,
        min_temp_entry_ttl: li.min_temp_entry_ttl,
        min_persistent_entry_ttl: li.min_persistent_entry_ttl,
        max_entry_ttl: li.max_entry_ttl,
        prng_seed: [0; 32],
    }
}

fn main() {
    // Hello guest still works.
    let env = ExecutorEnv::builder().write(&2u64).unwrap().write(&3u64).unwrap().build().unwrap();
    let s = default_executor().execute(env, HELLO_GUEST_ELF).unwrap();
    assert_eq!(s.journal.decode::<u64>().unwrap(), 5);

    let input = build_input();

    // Native reference run.
    let native = invoke_host_function(
        &Budget::default(), false, &input.host_fn, &input.resources, &[],
        &input.source_account, input.auth_entries.iter(),
        default_ledger_info(),
        input.ledger_entries.iter(),
        input.ttl_entries.iter(),
        &input.prng_seed.to_vec(), &mut vec![], None, None,
    ).unwrap().encoded_invoke_result.unwrap();

    // Same call inside the zkVM.
    let env = ExecutorEnv::builder().write(&input).unwrap().build().unwrap();
    let session = default_executor().execute(env, RUNNER_GUEST_ELF).unwrap();
    let out: InvokeOutput = session.journal.decode().unwrap();
    let zk = out.result.expect("guest invocation failed");
    assert_eq!(zk, native);
    println!("guest result matches native: {} bytes, {} cycles", zk.len(), session.cycles());
}
