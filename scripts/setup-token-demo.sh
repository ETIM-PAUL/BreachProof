#!/usr/bin/env bash
# Deploy the second demo target (contracts/token) on testnet and seed it:
# the victim holds 6,000 tokens, the hunter 1,000, supply 7,000, admin is the deployer.
# Also builds the patched wasm into fixtures/token-patched.wasm.
# Needs the Stellar CLI identities breachproof-deployer, bp-victim and bp-hunter, funded on testnet.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$PATH"
N="--network testnet"; D=breachproof-deployer
ADMIN=$(stellar keys address $D); VICTIM=$(stellar keys address bp-victim); HUNTER=$(stellar keys address bp-hunter)
q() { grep -v -e dotenv -e '^$' -e 'settings' -e '^  +' || true; }

stellar contract build --package demo-token --features patched >/dev/null 2>&1
cp target/wasm32v1-none/release/demo_token.wasm fixtures/token-patched.wasm
stellar contract build --package demo-token >/dev/null 2>&1
TOKEN=$(stellar contract deploy --wasm target/wasm32v1-none/release/demo_token.wasm --source $D $N -- --admin "$ADMIN" 2>/dev/null | tail -1)
echo "token  $TOKEN"
tk() { local src=$1; shift; stellar contract invoke --id $TOKEN --source $src $N -- "$@" 2>&1 | q | tail -1; }
tk $D mint --to "$VICTIM" --amount 6000 >/dev/null
tk $D mint --to "$HUNTER" --amount 1000 >/dev/null
echo "supply $(tk $D total_supply)  victim $(tk $D balance --who "$VICTIM")  hunter $(tk $D balance --who "$HUNTER")  admin $(tk $D admin)"
cat > demo/token-keys.json <<JSON
{
  "contracts": ["$TOKEN"],
  "data": ["$TOKEN:Balance:$VICTIM", "$TOKEN:Balance:$HUNTER"],
  "trustlines": []
}
JSON
printf 'TOKEN=%s\nVICTIM=%s\nHUNTER=%s\nADMIN=%s\n' "$TOKEN" "$VICTIM" "$HUNTER" "$ADMIN" > /tmp/bp_token.env
echo "wrote demo/token-keys.json; next: breachproof snapshot --keys demo/token-keys.json --out fixtures/token-snapshot.json"
