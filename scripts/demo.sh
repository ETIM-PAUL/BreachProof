#!/usr/bin/env bash
# The five-minute demo. No keys, no Docker, no proving, no network needed.
# Replays the two planted exploits against a recorded snapshot of the demo vault
# in the Soroban host, checks the solvency rule, shows the damage the bounty would
# pay on, then runs the contract and replay tests.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$PATH" RISC0_SKIP_BUILD_KERNELS=1
cargo build -q --release -p breachproof-cli
B=target/release/breachproof
run() { printf '\n--- %s\n' "$1"; shift; "$B" prove --snapshot fixtures/vault-snapshot.json --rule fixtures/rule-solvency.json --dry-run --calls "$@" 2>&1 | grep -E "native check|damage|refused|rule holds|warning" || true; }
echo "Breachproof demo: exploits replayed natively against a recorded snapshot of the demo vault"
run "missing auth: anyone can withdraw another holder's shares" fixtures/exploit-missing-auth.json
run "rounding: a deposit mints more shares than it paid for" fixtures/exploit-rounding.json
printf '\n--- normal use: the rule holds, so nothing could be claimed\n'
"$B" prove --snapshot fixtures/vault-snapshot.json --rule fixtures/rule-solvency.json --dry-run --calls fixtures/normal-use.json 2>&1 | grep -E "native check|there is nothing" || true
echo
echo "--- tests: contracts (incl. the negative suite), journal format, replay and rules"
cargo test -q -p bounty -p vault -p public-result 2>&1 | grep -E "^test result" | head -3
cargo test -q -p replay --features callfile 2>&1 | grep -E "^test result" | head -3
echo
echo "Proving the exploit for real (Groth16) takes hours on a laptop: see README, 'The full loop'."
