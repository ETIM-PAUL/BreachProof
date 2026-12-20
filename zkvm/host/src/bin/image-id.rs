//! Print the image ID (hex) of the exploit guest: what a bounty registers.
use methods::EXPLOIT_GUEST_ID;

fn main() {
    println!("{}", hex::encode(risc0_zkvm::sha::Digest::from(EXPLOIT_GUEST_ID).as_bytes()));
}
