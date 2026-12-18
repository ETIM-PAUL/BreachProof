use methods::HELLO_GUEST_ELF;
use risc0_zkvm::{default_executor, ExecutorEnv};

// Phase 1: execute-only. Proving (Groth16) is set up in phase 5.
fn main() {
    let env = ExecutorEnv::builder()
        .write(&2u64).unwrap()
        .write(&3u64).unwrap()
        .build()
        .unwrap();
    let session = default_executor().execute(env, HELLO_GUEST_ELF).unwrap();
    let sum: u64 = session.journal.decode().unwrap();
    assert_eq!(sum, 5);
    println!("guest committed {sum}");
}
