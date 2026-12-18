use risc0_zkvm::guest::env;

fn main() {
    let a: u64 = env::read();
    let b: u64 = env::read();
    env::commit(&(a + b));
}
