#!/usr/bin/env bash
# Toolchain smoke test: hello-world Soroban contract + hello-world zkVM guest.
set -euo pipefail
export PATH="$HOME/.risc0/bin:$PATH"
cd "$(dirname "$0")/.."
cargo test -p hello
cargo test -p vault
cargo test -p snapshot
cargo test -p public-result
cargo test -p bounty
cargo test -p replay --features callfile
cargo build -p hello --release --target wasm32v1-none
# Execute-only; skip Metal kernels (proving runs on x86/Docker).
RISC0_SKIP_BUILD_KERNELS=1 cargo run -p host --release --bin host -- fixtures/vault-snapshot.json fixtures/exploit-missing-auth.json fixtures/rule-solvency.json
