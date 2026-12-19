//! Produce a Groth16 receipt for a guest and write it in the format the
//! Soroban verifier expects (selector || proof, image id, journal digest).
use methods::{HELLO_GUEST_ELF, HELLO_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, InnerReceipt, ProverOpts, VerifierContext};
use sha2::{Digest, Sha256};
use std::time::Instant;

fn main() {
    let selector = std::env::var("VERIFIER_SELECTOR").expect("VERIFIER_SELECTOR (4 bytes hex)");
    let out = std::env::args().nth(1).unwrap_or_else(|| "out/receipt.json".into());

    let env = ExecutorEnv::builder().write(&2u64).unwrap().write(&3u64).unwrap().build().unwrap();
    let t = Instant::now();
    let info = default_prover()
        .prove_with_ctx(env, &VerifierContext::default(), HELLO_GUEST_ELF, &ProverOpts::groth16())
        .expect("proving failed");
    let secs = t.elapsed().as_secs_f64();

    let receipt = info.receipt;
    let InnerReceipt::Groth16(g) = &receipt.inner else { panic!("not a Groth16 receipt") };
    let mut seal = hex::decode(&selector).unwrap();
    seal.extend_from_slice(&g.seal);
    let image_id = risc0_zkvm::sha::Digest::from(HELLO_GUEST_ID);
    receipt.verify(image_id).expect("local verification failed");
    let json = serde_json::json!({
        "seal": hex::encode(&seal),
        "image_id": hex::encode(image_id.as_bytes()),
        "journal_sha256": hex::encode(Sha256::digest(&receipt.journal.bytes)),
        "prove_seconds": secs,
        "seal_bytes": seal.len(),
        "risc0_version": "3.2.0",
    });
    std::fs::create_dir_all(std::path::Path::new(&out).parent().unwrap()).unwrap();
    std::fs::write(&out, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    println!("{json}");
}
