#!/usr/bin/env bash
# Phase 1 exit test: hello-world Soroban contract + hello-world zkVM guest.
set -euo pipefail
export PATH="$HOME/.risc0/bin:$PATH"
cd "$(dirname "$0")/.."
cargo test -p hello
cargo build -p hello --release --target wasm32v1-none
# Execute-only; skip Metal kernels (proving is phase 5, on x86/Docker).
RISC0_SKIP_BUILD_KERNELS=1 cargo run -p host --release
