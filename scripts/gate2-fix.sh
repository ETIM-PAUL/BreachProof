#!/usr/bin/env bash
# The fix half of the loop, after scripts/gate2.sh paid a claim:
#   resume vault -> restore the victim's shares -> exploit still works on the old code ->
#   patch (upgrade the vault) -> exploit now fails -> prove that -> "fix verified" on-chain.
# Usage: scripts/gate2-fix.sh <gate2-run-dir> <bounty-id>
# Env: RECEIPT=path.json reuse an existing fix receipt; STOP_BEFORE_PROVE=1 do the cheap steps only;
#      RESUME=1 skip the patch steps F1-F5 (vault already patched, <run>/fix/after.json already taken and still fresh).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$PATH"
W=${1:?gate2 run dir}; ID=${2:?bounty id}
HUNTER=${HUNTER:-bp-hunter}; OWNER=${OWNER:-breachproof-deployer}; VICTIM=${VICTIM:-bp-victim}; NET=testnet
B=target/release/breachproof
BOUNTY=$(awk '/^\[bounty-final\]/{f=1} f&&/^contract/{print;exit}' deployments/testnet.toml | cut -d'"' -f2)
VAULT=$(awk '/^\[demo-vault-final\]/{f=1} f&&/^vault/{print;exit}' deployments/testnet.toml | cut -d'"' -f2)
TOKEN=CC36I4F5O7XRTYHRFCV3AVWHU5XUF74M553Z6KQRVN6LNIFHKL2QBONO
q() { grep -v -e dotenv -e '^$' -e 'settings' -e '^  +' || true; }
inv() { stellar contract invoke --id "$BOUNTY" --network $NET "$@" 2>&1 | q; }
vlt() { local s=$1; shift; stellar contract invoke --id $VAULT --source "$s" --network $NET -- "$@" 2>&1 | q | tail -1 | tr -d '"'; }
tok() { stellar contract invoke --id $TOKEN --source $OWNER --network $NET -- "$@" 2>&1 | q | tail -1 | tr -d '"'; }
step() { printf '\n== %s\n' "$*"; }
FIXDIR="$W/fix"; mkdir -p "$FIXDIR"
VICTIM_ADDR=$(stellar keys address $VICTIM)
SHARES=80000   # what demo/exploit-missing-auth.json redeems

if [ -z "${RESUME:-}" ]; then
step "F1. the protocol resumes the vault the claim paused"
[ "$(vlt $HUNTER paused)" = false ] || vlt $OWNER unpause >/dev/null
echo "paused: $(vlt $HUNTER paused)"

step "F2. restore the state the exploit needs (the victim holds $SHARES shares again)"
HAVE=$(vlt $HUNTER balance --user "$VICTIM_ADDR")
if [ "$HAVE" -lt "$SHARES" ]; then
  A=$(vlt $HUNTER total_assets); T=$(vlt $HUNTER total_shares)
  NEED=$(( (SHARES - HAVE) * A / T ))
  echo "victim deposits $NEED for $((SHARES - HAVE)) shares"
  tok mint --to "$VICTIM_ADDR" --amount "$NEED" >/dev/null
  vlt $VICTIM deposit --user "$VICTIM_ADDR" --amount "$NEED" >/dev/null
fi
[ "$(vlt $HUNTER balance --user "$VICTIM_ADDR")" -ge "$SHARES" ] || { echo "FAIL: could not restore the victim's shares"; exit 1; }
echo "victim shares $(vlt $HUNTER balance --user "$VICTIM_ADDR"); vault assets $(vlt $HUNTER total_assets), shares $(vlt $HUNTER total_shares)"

step "F3. on the OLD code the exploit still works"
$B snapshot --keys demo/vault-keys.json --out "$FIXDIR/before.json"
$B prove --snapshot "$FIXDIR/before.json" --calls demo/exploit-missing-auth.json --rule demo/rule-solvency.json --dry-run | tee "$FIXDIR/before.txt"
grep -q "Broken" "$FIXDIR/before.txt" || { echo "FAIL: the exploit does not work before the patch, so a fix proof would mean nothing"; exit 1; }

step "F4. the protocol patches: upload the fixed code and upgrade the vault"
NEWHASH=$(stellar contract upload --wasm fixtures/vault-patched.wasm --source $OWNER --network $NET 2>&1 | q | tail -1)
echo "patched code hash $NEWHASH"
vlt $OWNER upgrade --new_wasm_hash "$NEWHASH" >/dev/null
echo "upgraded"

step "F5. hunter replays the same exploit on the patched vault"
$B snapshot --keys demo/vault-keys.json --out "$FIXDIR/after.json"
$B prove --fix --snapshot "$FIXDIR/after.json" --calls demo/exploit-missing-auth.json --rule demo/rule-solvency.json --salt "$W/salt.txt" --dry-run | tee "$FIXDIR/after.txt"
grep -q "Holds" "$FIXDIR/after.txt" || { echo "FAIL: the exploit still works after the patch"; exit 1; }
[ -z "${STOP_BEFORE_PROVE:-}" ] || { echo; echo "stopped before proving (STOP_BEFORE_PROVE)"; exit 0; }

else
  NEWHASH=$(shasum -a 256 fixtures/vault-patched.wasm | cut -d" " -f1)
  [ -f "$FIXDIR/after.json" ] || { echo "RESUME needs $FIXDIR/after.json"; exit 1; }
  echo "resuming with the snapshot $FIXDIR/after.json and patched code $NEWHASH"
fi

step "F6. hunter proves the fix (Groth16)"
[ -f "$W/salt.txt" ] || { echo "FAIL: $W/salt.txt is missing; the fix proof must use the same salt as the exploit proof"; exit 1; }
SALT=$(cat "$W/salt.txt"); export SALT
if [ -n "${RECEIPT:-}" ]; then cp "$RECEIPT" "$FIXDIR/receipt.json"
else docker/prove-exploit.sh "$FIXDIR/after.json" demo/exploit-missing-auth.json demo/rule-solvency.json "$FIXDIR/receipt.json"; fi

step "F7. submit the fix proof"
$B submit --fix --contract "$BOUNTY" --id "$ID" --receipt "$FIXDIR/receipt.json" --source $HUNTER

step "F8. check the chain"
inv --source $HUNTER -- get_fix --id "$ID" | tee "$FIXDIR/fix.json"
grep -q "$NEWHASH" "$FIXDIR/fix.json" || { echo "FAIL: the recorded fix is not the patched code"; exit 1; }
inv --source $HUNTER -- disclosure --id "$ID" | tee "$FIXDIR/disclosure.json"
grep -q '"fixed":true' "$FIXDIR/disclosure.json" || { echo "FAIL: the bounty is not marked fixed"; exit 1; }
grep -q '"publishable":true' "$FIXDIR/disclosure.json" || { echo "FAIL: the hunter may not publish after a fix"; exit 1; }
inv --source $HUNTER -- hunter_record --hunter "$(stellar keys address $HUNTER)" | tee "$FIXDIR/hunter.json"
grep -q '"fixes":[1-9]' "$FIXDIR/hunter.json" || { echo "FAIL: the hunter record shows no verified fix"; exit 1; }
printf '\nFIX PROVEN ON-CHAIN  (bounty %s, patched code %s)\n' "$ID" "$NEWHASH"
