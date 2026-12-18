#!/usr/bin/env bash
# Build the Nethermind Groth16 verifier with RISC Zero 3.2.0 parameters and
# deploy it to testnet. Usage: scripts/deploy-verifier.sh <stellar-identity>
set -euo pipefail
source "$(dirname "$0")/../toolchain.env"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ID="${1:?stellar identity}"
WORK="${WORK:-$(mktemp -d)}"
git clone -q "$NETHERMIND_VERIFIER_REPO" "$WORK/verifier"
cd "$WORK/verifier" && git checkout -q "$NETHERMIND_VERIFIER_COMMIT"
cp "$ROOT/verifier/parameters.json" contracts/groth16-verifier/parameters.json
cargo update -p ethnum -q   # 1.5.2 does not build on current Rust
rustup target add wasm32v1-none >/dev/null
stellar contract build --package groth16-verifier
stellar contract deploy --wasm target/wasm32v1-none/release/groth16_verifier.wasm \
  --source "$ID" --network testnet
