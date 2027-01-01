#!/usr/bin/env bash
# The whole loop on a fresh demo token, ending in a verified fix:
#   deploy token -> exploit proof -> bounty -> claim -> protocol upgrades the token to the patched
#   build -> same exploit proven to fail (same salt) -> verify_fix -> "fixed" on-chain.
# The rule is 4, no transfer without auth (the unsigned transfer).
# Env: STOP_BEFORE_PROVE=1 does every cheap step (deploy, dry runs, upgrade) and stops.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:$PATH" RISC0_SKIP_BUILD_KERNELS=1
HUNTER=${HUNTER:-bp-hunter}; OWNER=${OWNER:-breachproof-deployer}; VICTIM=${VICTIM:-bp-victim}; NET=testnet
B=target/release/breachproof; [ -x "$B" ] || cargo build --release -p breachproof-cli
sec() { awk -v s="[$1]" '$0==s{f=1;next} /^\[/{f=0} f&&$1==k{print $3;exit}' k="$2" deployments/testnet.toml | tr -d '"'; }
BOUNTY=$(sec bounty-v2-final contract); IMAGE=$(sec bounty-v2-final image_id)
XLM=CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC
W=out/live-token-fix/$(date +%Y%m%d-%H%M%S); mkdir -p "$W"
q() { grep -v -e dotenv -e '^$' -e 'settings' -e '^  +' || true; }
step() { printf '\n== %s\n' "$*"; }
hex32() { python3 -c "import base64,sys;s=sys.argv[1];print(base64.b32decode(s+'='*((8-len(s)%8)%8))[1:33].hex())" "$1"; }
inv() { stellar contract invoke --id "$BOUNTY" --network $NET "$@" 2> >(grep -v dotenv >&2); }
ADMIN=$(stellar keys address $OWNER); VADDR=$(stellar keys address $VICTIM); HADDR=$(stellar keys address $HUNTER)
echo "bounty contract $BOUNTY  image $IMAGE  workdir $W"
[ "$(inv --source "$HUNTER" -- image_id | tr -d '"')" = "$IMAGE" ] || { echo "FAIL: the deployed bounty does not hold this image id"; exit 1; }

step "1. build both token versions and deploy a fresh token"
stellar contract build --package demo-token >/dev/null 2>&1; cp target/wasm32v1-none/release/demo_token.wasm "$W/token-buggy.wasm"
stellar contract build --package demo-token --features patched >/dev/null 2>&1; cp target/wasm32v1-none/release/demo_token.wasm "$W/token-patched.wasm"
TOKEN=$(stellar contract deploy --wasm "$W/token-buggy.wasm" --source $OWNER --network $NET -- --admin "$ADMIN" 2>/dev/null | tail -1)
echo "token $TOKEN"
tk() { local s=$1; shift; stellar contract invoke --id $TOKEN --source "$s" --network $NET -- "$@" 2>&1 | q | tail -1 | tr -d '"'; }
tk $OWNER mint --to "$VADDR" --amount 6000 >/dev/null; tk $OWNER mint --to "$HADDR" --amount 1000 >/dev/null
echo "supply $(tk $HUNTER total_supply), victim $(tk $HUNTER balance --who "$VADDR"), hunter $(tk $HUNTER balance --who "$HADDR")"
cat > "$W/keys.json" <<JSON
{ "contracts": ["$TOKEN"], "data": ["$TOKEN:Balance:$VADDR", "$TOKEN:Balance:$HADDR"], "trustlines": [] }
JSON
cat > "$W/calls.json" <<JSON
{ "source": "$HADDR", "calls": [ { "contract": "$TOKEN", "function": "transfer", "args": ["address:$VADDR", "address:$HADDR", "i128:5000"] } ] }
JSON
printf '{ "rule": "no-transfer-without-auth", "target": "%s", "token": "%s" }\n' $TOKEN $TOKEN > "$W/rule.json"

step "2. protocol key, encrypted report, salt"
$B report keygen --secret-out "$W/protocol.key" > "$W/keygen.txt"; KEY=$(sed -n 's/.*: //p' "$W/keygen.txt" | tail -1)
printf 'Live fix run\ntransfer() never checks that the sender signed.\n' > "$W/report.txt"
$B report encrypt --report "$W/report.txt" --key "$KEY" --out "$W/report.enc" > "$W/enc.txt"
REPORT_HASH=$(sed -n 's/^report hash: //p' "$W/enc.txt"); export REPORT_HASH
SALT=$(openssl rand -hex 32); export SALT; printf %s "$SALT" > "$W/salt.txt"

step "3. snapshot the live token; the exploit must break the rule"
$B snapshot --keys "$W/keys.json" --out "$W/before.json"
$B prove --snapshot "$W/before.json" --calls "$W/calls.json" --rule "$W/rule.json" --report "$W/report.enc" --salt "$W/salt.txt" --dry-run | tee "$W/before.txt"
grep -q Broken "$W/before.txt" || { echo "FAIL: the exploit does not work"; exit 1; }

if [ -n "${STOP_BEFORE_PROVE:-}" ]; then
  step "4-5. (cheap check) patch and replay now; the bounty, claim and proofs are skipped"
else
  step "4. hunter proves the exploit (Groth16)"
  docker/prove-exploit.sh "$W/before.json" "$W/calls.json" "$W/rule.json" "$W/receipt.json"
  [ "$(python3 -c "import json;print(json.load(open('$W/receipt.json'))['image_id'])")" = "$IMAGE" ] || { echo "FAIL: wrong program"; exit 1; }
  WASM=$(shasum -a 256 "$W/token-buggy.wasm" | cut -d' ' -f1)
  ID=$(inv --source "$OWNER" -- create_bounty --owner "$OWNER" --reward_token $XLM --reward 50000000 \
    --target_contract "$(hex32 $TOKEN)" --target_wasm_hash "$WASM" --rule_id 4 --rule_token "$(hex32 $TOKEN)" \
    --image_id "$IMAGE" --report_key "$KEY" --pause_on_claim false --patch_window 17280 --anchor_tolerance_bps 1000 | tail -1 | tr -d '"')
  echo "bounty id $ID" | tee "$W/bounty-id.txt"
  $B submit --contract "$BOUNTY" --id "$ID" --source "$HUNTER" --report "$W/report.enc" --receipt "$W/receipt.json" | tee "$W/claim.txt"
  inv --source "$HUNTER" -- get_bounty --id "$ID" | grep -q '"status":"Paid"' || { echo "FAIL: not paid"; exit 1; }
  echo "claim paid"
  step "5. the protocol patches: upload the fixed build and upgrade the token"
fi
NEWHASH=$(stellar contract upload --wasm "$W/token-patched.wasm" --source $OWNER --network $NET 2>&1 | q | tail -1)
echo "patched code hash $NEWHASH"
tk $OWNER upgrade --new_wasm_hash "$NEWHASH" >/dev/null
echo "upgraded"

step "6. hunter replays the same exploit on the patched token (same salt); the rule must hold"
$B snapshot --keys "$W/keys.json" --out "$W/after.json"
$B prove --fix --snapshot "$W/after.json" --calls "$W/calls.json" --rule "$W/rule.json" --salt "$W/salt.txt" --dry-run | tee "$W/after.txt"
grep -q Holds "$W/after.txt" || { echo "FAIL: the exploit still works after the patch"; exit 1; }
[ -z "${STOP_BEFORE_PROVE:-}" ] || { echo; echo "stopped before proving (STOP_BEFORE_PROVE); token $TOKEN is upgraded and not reusable for a real run"; exit 0; }

step "7. hunter proves the fix (Groth16)"
docker/prove-exploit.sh "$W/after.json" "$W/calls.json" "$W/rule.json" "$W/fix-receipt.json"
step "8. submit the fix proof and check the chain"
$B submit --fix --contract "$BOUNTY" --id "$ID" --receipt "$W/fix-receipt.json" --source "$HUNTER" | tee "$W/fix.txt"
inv --source "$HUNTER" -- get_fix --id "$ID" | tee "$W/fix.json"
grep -q "$NEWHASH" "$W/fix.json" || { echo "FAIL: the recorded fix is not the patched code"; exit 1; }
inv --source "$HUNTER" -- disclosure --id "$ID" | tee "$W/disclosure.json"
grep -q '"fixed":true' "$W/disclosure.json" || { echo "FAIL: not marked fixed"; exit 1; }
printf '\nFIX PROVEN ON-CHAIN (bounty %s, token %s, patched code %s)\n' "$ID" "$TOKEN" "$NEWHASH"
