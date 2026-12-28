#!/usr/bin/env bash
# Deploy the bounty contract and the demo vault on testnet and seed the vault.
# State afterwards: vault holds 1,300,000 BPT for 130,000 shares (price 10),
# the victim owns 80,000 shares, the hunter holds 50,000 BPT, and the bounty
# contract is the vault's guardian (so a paying claim can pause it).
# Needs the Stellar CLI identities breachproof-deployer (admin and BPT issuer),
# bp-victim and bp-hunter, all funded on testnet.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$PATH"
N="--network testnet"; D=breachproof-deployer
TOKEN=CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO
VERIFIER=$(awk '/^\[groth16-verifier\]/{f=1} f&&/^contract/{print;exit}' deployments/testnet.toml | cut -d'"' -f2)
ADMIN=$(stellar keys address $D); VICTIM=$(stellar keys address bp-victim); HUNTER=$(stellar keys address bp-hunter)
q() { grep -v -e dotenv -e '^$' -e 'settings' -e '^  +' || true; }

stellar contract build --package bounty >/dev/null 2>&1; stellar contract build --package vault >/dev/null 2>&1
BOUNTY=$(stellar contract deploy --wasm target/wasm32v1-none/release/bounty.wasm --source $D $N -- --verifier "$VERIFIER" --max_snapshot_age 17280 --image_id "${IMAGE_ID:?set IMAGE_ID to the official prover image id (from a container build)}" 2>/dev/null | tail -1)
VAULT=$(stellar contract deploy --wasm target/wasm32v1-none/release/vault.wasm --source $D $N -- --token $TOKEN --admin "$ADMIN" 2>/dev/null | tail -1)
echo "bounty $BOUNTY"; echo "vault  $VAULT"
tok() { stellar contract invoke --id $TOKEN --source $D $N -- "$@" 2>&1 | q | tail -1; }
vlt() { local src=$1; shift; stellar contract invoke --id $VAULT --source $src $N -- "$@" 2>&1 | q | tail -1; }

vlt $D set_guardian --guardian "$BOUNTY" >/dev/null
tok mint --to "$VICTIM" --amount 80000 >/dev/null
echo "deployer deposits 50000 -> shares $(vlt $D deposit --user "$ADMIN" --amount 50000)"
echo "victim deposits 80000   -> shares $(vlt bp-victim deposit --user "$VICTIM" --amount 80000)"
tok transfer --from "$ADMIN" --to "$VAULT" --amount 1170000 >/dev/null
HB=$(tok balance --id "$HUNTER" | tr -d '"'); [ "${HB:-0}" -ge 50000 ] || tok mint --to "$HUNTER" --amount $((50000 - ${HB:-0})) >/dev/null
echo "vault: assets $(vlt $D total_assets) shares $(vlt $D total_shares) paused $(vlt $D paused) guardian $(vlt $D guardian)"
echo "hunter BPT $(tok balance --id "$HUNTER")  victim shares $(vlt $D balance --user "$VICTIM")"
printf 'BOUNTY=%s\nVAULT=%s\nTOKEN=%s\n' "$BOUNTY" "$VAULT" "$TOKEN" > /tmp/bp_demo2.env
